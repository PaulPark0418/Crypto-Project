// Wildcat ZeroPoll server: one Express app that serves the website, the circuit
// files and the API. The API matches zkvote-frontend/js/api.js exactly.
//
//   npm start            → http://localhost:3000
//
// Sign-in codes are emailed through Brevo when BREVO_API_KEY and MAIL_FROM are
// set (see README "Deploy to Railway"). Without them (local testing), codes are
// printed in this console instead.
//
// Data lives in MySQL: set MYSQL_URL (see backend/database.mjs).

import express from 'express'
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { groth16 } from 'snarkjs'

import { initDatabase, q, one, tx, isDuplicate } from './database.mjs'
import { PoseidonMerkleTree, createPoseidonHasher } from './poseidon-merkle.mjs'

// --------------------------------------------------
// SETTINGS (SHARED values must match the circuit and the frontend)
// --------------------------------------------------

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(__dirname, '..')
const FRONTEND_DIR = path.join(ROOT, 'zkvote-frontend')
const BUILD_DIR = path.join(ROOT, 'build')
const WASM_PATH = path.join(BUILD_DIR, 'Voting_js', 'Voting.wasm')
const ZKEY_PATH = path.join(BUILD_DIR, 'Voting_final.zkey')
const VKEY_PATH = path.join(BUILD_DIR, 'verification_key.json')

const PORT = Number(process.env.PORT || 3000)
const DEPTH = 10                 // SHARED: Voting(10) in Voting.circom
const MAX_OPTIONS = 10           // SHARED: Voting(10, 10) accepts votes 0..9
const EMAIL_DOMAIN = 'davidson.edu'
const SESSION_COOKIE = 'zkvote_session'
const SESSION_MS = 7 * 24 * 60 * 60 * 1000
const CODE_MS = 10 * 60 * 1000
const CODE_COOLDOWN_MS = 60 * 1000   // one code per email per minute (free plan: 300 emails/day)
const BREVO_API_KEY = process.env.BREVO_API_KEY || ''
const MAIL_FROM = process.env.MAIL_FROM || ''
const EMAIL_ENABLED = Boolean(BREVO_API_KEY && MAIL_FROM)
const FIELD_P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n

// SHARED: order of publicSignals = public inputs of Voting.circom
const SIG = { merkleRoot: 0, electionId: 1, nullifier: 2, ballotCommitment: 3 }

// Verification key from `npm run zk:setup`. Without it the site still runs,
// but votes are refused with ZK_NOT_READY instead of crashing at startup.
let verificationKey = null
if (fs.existsSync(VKEY_PATH)) {
    verificationKey = JSON.parse(fs.readFileSync(VKEY_PATH, 'utf8'))
} else {
    console.warn(`[warn] ${VKEY_PATH} not found. Run "npm run zk:setup". Votes will be refused until then.`)
}

// Poseidon from circomlibjs (same as the circuit)
const hasher = await createPoseidonHasher()

// Create missing tables before taking requests
await initDatabase()

// --------------------------------------------------
// HELPERS
// --------------------------------------------------

const fail = (res, status, code, error) => res.status(status).json({ error, code })
const sha256 = (text) => crypto.createHash('sha256').update(text).digest('hex')
const isFieldString = (v) => typeof v === 'string' && /^\d{1,78}$/.test(v) && BigInt(v) < FIELD_P

// Sends the sign-in code with Brevo's HTTPS API. (Railway blocks SMTP on
// Free/Trial/Hobby plans, so an HTTPS email API is required there.)
async function sendLoginCode(email, code) {
    if (!EMAIL_ENABLED) {
        console.log(`[login] code for ${email}: ${code}  (email not configured)`)
        return
    }
    const res = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: { 'api-key': BREVO_API_KEY, 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
            sender: { name: 'Wildcat ZeroPoll', email: MAIL_FROM },
            to: [{ email }],
            subject: `Your Wildcat ZeroPoll code: ${code}`,
            textContent:
                `Your Wildcat ZeroPoll sign-in code is ${code}.\n\n` +
                `It expires in 10 minutes. If you did not ask for it, you can ignore this email.`,
            htmlContent:
                `<p>Your Wildcat ZeroPoll sign-in code is</p>` +
                `<p style="font-size:28px;font-weight:700;letter-spacing:4px">${code}</p>` +
                `<p>It expires in 10 minutes. If you did not ask for it, you can ignore this email.</p>`,
        }),
    })
    if (!res.ok) {
        const detail = await res.text().catch(() => '')
        throw new Error(`Brevo ${res.status}: ${detail.slice(0, 300)}`)
    }
}

// Secure cookies on https (Railway), plain cookies on http://localhost
function sessionCookie(req, token, maxAgeSeconds) {
    const secure = req.secure ? '; Secure' : ''
    return `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}${secure}`
}

function parseCookies(req) {
    const out = {}
    for (const part of (req.headers.cookie || '').split(';')) {
        const i = part.indexOf('=')
        if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim())
    }
    return out
}

function publicKeyOf(user) {
    return user.pk_x ? { x: user.pk_x, y: user.pk_y } : null
}

// Express 4 does not catch errors thrown by async handlers: pass them on
// to the error handler at the bottom instead of crashing the request.
const route = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next)

async function currentUser(req) {
    const token = parseCookies(req)[SESSION_COOKIE]
    if (!token) return null
    return one(`
        SELECT u.* FROM sessions s JOIN users u ON u.user_id = s.user_id
        WHERE s.token_hash = ? AND s.expires_at > ?
    `, [sha256(token), Date.now()])
}

const requireUser = route(async (req, res, next) => {
    const user = await currentUser(req)
    if (!user) return fail(res, 401, 'UNAUTHENTICATED', 'Please sign in.')
    req.user = user
    next()
})

// Closes elections whose time has passed, then returns the fresh row
async function loadElection(id) {
    const electionId = Number(id)
    if (!Number.isInteger(electionId) || electionId < 1) return null
    const election = await one('SELECT * FROM elections WHERE election_id = ?', [electionId])
    if (election && election.status === 'open' && election.closes_at && Date.parse(election.closes_at) <= Date.now()) {
        await q(`UPDATE elections SET status = 'closed' WHERE election_id = ?`, [electionId])
        return { ...election, status: 'closed' }
    }
    return election
}

// Users with a registered key who may vote in this election
async function eligibleUsers(election, conn) {
    const all = await q('SELECT * FROM users WHERE pk_x IS NOT NULL ORDER BY user_id', [], conn)
    if (election.eligibility === 'all') return all
    const allowed = new Set(JSON.parse(election.eligible_emails))
    return all.filter((u) => allowed.has(u.email))
}

// Adds every eligible user with a key who is not yet in this election's tree,
// then saves the new root. Used when a poll opens AND whenever someone
// registers a key while a poll is open, so late sign-ups can still vote.
// Leaves are only appended (never moved or removed), so every older root
// stays a valid subset and is kept in election_roots.
// Must run inside tx(); the row lock serialises concurrent updates.
async function syncVoters(conn, electionId) {
    const e = await one('SELECT * FROM elections WHERE election_id = ? FOR UPDATE', [electionId], conn)
    if (!e || e.status === 'closed') return { added: 0, root: e?.merkle_root ?? null }

    const current = await q('SELECT pk_x, pk_y FROM voters WHERE election_id = ? ORDER BY leaf_index', [electionId], conn)
    const inTree = new Set(current.map((v) => `${v.pk_x},${v.pk_y}`))
    const missing = (await eligibleUsers(e, conn)).filter((u) => !inTree.has(`${u.pk_x},${u.pk_y}`))
    const room = 2 ** DEPTH - current.length
    if (missing.length > room) console.warn(`[tree] election ${electionId} is full; ${missing.length - room} voter(s) left out`)
    const toAdd = missing.slice(0, Math.max(room, 0))
    if (toAdd.length === 0 && e.merkle_root) return { added: 0, root: e.merkle_root }

    // Rebuild the tree with the old leaves first, in the same order, then the new ones
    const all = [...current, ...toAdd]
    const tree = new PoseidonMerkleTree(DEPTH, hasher)
    for (const v of all) tree.append({ x: v.pk_x, y: v.pk_y })
    tree.finalize()
    const root = tree.getRoot().toString()

    for (let i = current.length; i < all.length; i++) {
        await q('INSERT INTO voters (election_id, leaf_index, pk_x, pk_y, leaf) VALUES (?, ?, ?, ?, ?)',
            [electionId, i, all[i].pk_x, all[i].pk_y, tree.leaves[i].toString()], conn)
    }
    await q('UPDATE elections SET merkle_root = ? WHERE election_id = ?', [root, electionId], conn)
    await q('INSERT IGNORE INTO election_roots (election_id, root) VALUES (?, ?)', [electionId, root], conn)
    return { added: toAdd.length, root }
}

// Brings every open election's tree up to date (after a key registration, and at startup)
async function syncOpenElections() {
    const open = await q(`SELECT election_id FROM elections WHERE status = 'open' ORDER BY election_id`)
    for (const { election_id } of open) {
        const { added } = await tx((conn) => syncVoters(conn, election_id))
        if (added) console.log(`[tree] election ${election_id}: added ${added} voter(s)`)
    }
}

// Shape that zkvote-frontend/js/api.js expects for a poll
async function pollSummary(e, user) {
    const memberCount = e.status === 'draft'
        ? (await eligibleUsers(e)).length
        : Number((await one('SELECT COUNT(*) AS n FROM voters WHERE election_id = ?', [e.election_id])).n)
    const ballotCount = Number((await one('SELECT COUNT(*) AS n FROM ballots WHERE election_id = ?', [e.election_id])).n)
    return {
        id: e.election_id,
        title: e.election_name,
        description: e.description,
        options: JSON.parse(e.options),
        status: e.status,
        root: e.merkle_root,
        depth: DEPTH,
        closesAt: e.closes_at,
        memberCount,
        ballotCount,
        isCreator: Boolean(user) && e.creator_id === user.user_id,
    }
}

// --------------------------------------------------
// APP + STATIC FILES
// --------------------------------------------------

const app = express()
app.disable('x-powered-by')
// Railway (and most hosts) put a proxy in front: trust it so req.secure works.
app.set('trust proxy', 1)
app.use(express.json({ limit: '64kb' }))

// The website
app.use(express.static(FRONTEND_DIR))

// Circuit files the browser needs to make a proof (CONFIG.CIRCUIT in config.js)
app.get('/zk/Voting.wasm', (req, res) => res.sendFile(WASM_PATH))
app.get('/zk/Voting_final.zkey', (req, res) => {
    if (!fs.existsSync(ZKEY_PATH)) return fail(res, 503, 'ZK_NOT_READY', 'Proving key missing. Run "npm run zk:setup".')
    res.sendFile(ZKEY_PATH)
})

const api = express.Router()

// --------------------------------------------------
// SIGN IN (email code → session cookie)
// --------------------------------------------------

api.post('/auth/request-code', route(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase()
    if (!/^[^@\s]+@[^@\s]+$/.test(email) || !email.endsWith('@' + EMAIL_DOMAIN)) {
        return fail(res, 400, 'BAD_EMAIL', `Use your @${EMAIL_DOMAIN} email.`)
    }
    // Cooldown: protects the inbox and the daily email quota
    const previous = await one('SELECT expires_at FROM login_codes WHERE email = ?', [email])
    if (previous && Date.now() - (Number(previous.expires_at) - CODE_MS) < CODE_COOLDOWN_MS) {
        return fail(res, 429, 'TOO_SOON', 'A code was just sent. Check your inbox (and spam), or try again in a minute.')
    }
    const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0')
    const codeHash = sha256(`${email}:${code}`)
    const expiresAt = Date.now() + CODE_MS
    await q(`
        INSERT INTO login_codes (email, code_hash, expires_at, attempts) VALUES (?, ?, ?, 0)
        ON DUPLICATE KEY UPDATE code_hash = ?, expires_at = ?, attempts = 0
    `, [email, codeHash, expiresAt, codeHash, expiresAt])

    try {
        await sendLoginCode(email, code)
    } catch (error) {
        console.error('[email]', error.message)
        await q('DELETE FROM login_codes WHERE email = ?', [email])
        return fail(res, 502, 'EMAIL_FAILED', 'We could not send the email. Try again in a moment.')
    }
    res.json({ ok: true })
}))

api.post('/auth/verify', route(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase()
    const code = String(req.body?.code || '').trim()
    const row = await one('SELECT * FROM login_codes WHERE email = ?', [email])
    if (!row || Number(row.expires_at) < Date.now() || row.attempts >= 5) {
        return fail(res, 400, 'BAD_CODE', 'That code has expired. Ask for a new one.')
    }
    const ok = crypto.timingSafeEqual(Buffer.from(sha256(`${email}:${code}`)), Buffer.from(row.code_hash))
    if (!ok) {
        await q('UPDATE login_codes SET attempts = attempts + 1 WHERE email = ?', [email])
        return fail(res, 400, 'BAD_CODE', 'That code is not right.')
    }
    await q('DELETE FROM login_codes WHERE email = ?', [email])
    await q('INSERT IGNORE INTO users (email) VALUES (?)', [email])
    const user = await one('SELECT * FROM users WHERE email = ?', [email])

    const token = crypto.randomBytes(32).toString('hex')
    await q('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)',
        [sha256(token), user.user_id, Date.now() + SESSION_MS])
    res.setHeader('Set-Cookie', sessionCookie(req, token, SESSION_MS / 1000))
    res.json({ email: user.email, pubkey: publicKeyOf(user) })
}))

api.get('/auth/me', requireUser, (req, res) => {
    res.json({ email: req.user.email, pubkey: publicKeyOf(req.user) })
})

api.post('/auth/logout', route(async (req, res) => {
    const token = parseCookies(req)[SESSION_COOKIE]
    if (token) await q('DELETE FROM sessions WHERE token_hash = ?', [sha256(token)])
    res.setHeader('Set-Cookie', sessionCookie(req, '', 0))
    res.json({ ok: true })
}))

// --------------------------------------------------
// REGISTER PUBLIC KEY (one per email = first defence of one person, one vote)
// --------------------------------------------------

api.post('/identity', requireUser, route(async (req, res) => {
    const pk = req.body?.pubkey
    if (!pk || !isFieldString(pk.x) || !isFieldString(pk.y)) {
        return fail(res, 400, 'BAD_KEY', 'Public key must be { x, y } as decimal strings.')
    }
    if (req.user.pk_x) {
        if (req.user.pk_x === pk.x && req.user.pk_y === pk.y) return res.json({ ok: true })
        return fail(res, 409, 'HAS_KEY', 'This account already has a voting key.')
    }
    try {
        await q('UPDATE users SET pk_x = ?, pk_y = ? WHERE user_id = ?', [pk.x, pk.y, req.user.user_id])
    } catch (error) {
        if (isDuplicate(error)) return fail(res, 409, 'KEY_TAKEN', 'That key belongs to another account.')
        throw error
    }
    // Join every open poll this person is eligible for (late sign-ups can vote too)
    await syncOpenElections()
    res.json({ ok: true })
}))

// --------------------------------------------------
// POLLS (= elections)
// --------------------------------------------------

api.get('/polls', requireUser, route(async (req, res) => {
    const rows = await q(`
        SELECT election_id FROM elections WHERE status != 'draft' OR creator_id = ?
        ORDER BY election_id DESC
    `, [req.user.user_id])
    const polls = []
    for (const r of rows) polls.push(await pollSummary(await loadElection(r.election_id), req.user))
    res.json(polls)
}))

api.post('/polls', requireUser, route(async (req, res) => {
    const b = req.body || {}
    const title = String(b.title || '').trim()
    const description = String(b.description || '').trim()
    const options = Array.isArray(b.options) ? b.options.map((o) => String(o).trim()).filter(Boolean) : []
    const eligibility = b.eligibility === 'list' ? 'list' : 'all'
    const emails = Array.isArray(b.emails) ? b.emails.map((e) => String(e).trim().toLowerCase()) : []

    if (!title || title.length > 140) return fail(res, 400, 'BAD_POLL', 'Write a question (up to 140 characters).')
    if (options.length < 2 || options.length > MAX_OPTIONS) {
        return fail(res, 400, 'BAD_POLL', `A poll needs 2 to ${MAX_OPTIONS} choices.`)
    }
    if (new Set(options.map((o) => o.toLowerCase())).size !== options.length) {
        return fail(res, 400, 'BAD_POLL', 'Each choice must be different.')
    }
    if (eligibility === 'list' && (!emails.length || emails.some((e) => !e.endsWith('@' + EMAIL_DOMAIN)))) {
        return fail(res, 400, 'BAD_POLL', `List at least one @${EMAIL_DOMAIN} email.`)
    }
    if (!b.closesAt || !(Date.parse(b.closesAt) > Date.now())) {
        return fail(res, 400, 'BAD_POLL', 'Pick a closing time in the future.')
    }

    const info = await q(`
        INSERT INTO elections (election_name, description, options, creator_id, eligibility, eligible_emails, closes_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    `, [title, description, JSON.stringify(options), req.user.user_id, eligibility,
        JSON.stringify(emails), new Date(b.closesAt).toISOString()])
    res.status(201).json({ id: Number(info.insertId) })
}))

api.get('/polls/:id', requireUser, route(async (req, res) => {
    const e = await loadElection(req.params.id)
    if (!e || (e.status === 'draft' && e.creator_id !== req.user.user_id)) {
        return fail(res, 404, 'NOT_FOUND', 'Poll not found.')
    }
    res.json(await pollSummary(e, req.user))
}))

// Open the poll: build the Merkle tree from everyone eligible who has a key and
// publish its root. People who register a key later are added (new root).
api.post('/polls/:id/open', requireUser, route(async (req, res) => {
    const e = await loadElection(req.params.id)
    if (!e) return fail(res, 404, 'NOT_FOUND', 'Poll not found.')
    if (e.creator_id !== req.user.user_id) return fail(res, 403, 'FORBIDDEN', 'Only the creator can open this poll.')
    if (e.status !== 'draft') return fail(res, 400, 'NOT_DRAFT', 'This poll is already open or closed.')
    if ((await eligibleUsers(e)).length === 0) return fail(res, 400, 'NO_VOTERS', 'Nobody eligible has a voting key yet.')

    const { root } = await tx(async (conn) => {
        await q(`UPDATE elections SET status = 'open' WHERE election_id = ?`, [e.election_id], conn)
        return syncVoters(conn, e.election_id)
    })
    res.json({ root })
}))

api.post('/polls/:id/close', requireUser, route(async (req, res) => {
    const e = await loadElection(req.params.id)
    if (!e) return fail(res, 404, 'NOT_FOUND', 'Poll not found.')
    if (e.creator_id !== req.user.user_id) return fail(res, 403, 'FORBIDDEN', 'Only the creator can close this poll.')
    await q(`UPDATE elections SET status = 'closed' WHERE election_id = ? AND status = 'open'`, [e.election_id])
    res.json({ ok: true })
}))

// ALL leaves, to everyone. Never offer "the path for my key": that request
// alone would tell the server who is about to vote.
// Root and leaves are read in one transaction so they always match each other.
api.get('/polls/:id/tree', requireUser, route(async (req, res) => {
    const e = await loadElection(req.params.id)
    if (!e || e.status === 'draft') return fail(res, 404, 'NOT_FOUND', 'Poll is not open.')
    const tree = await tx(async (conn) => {
        const row = await one('SELECT merkle_root FROM elections WHERE election_id = ? LOCK IN SHARE MODE', [e.election_id], conn)
        const leaves = (await q('SELECT leaf FROM voters WHERE election_id = ? ORDER BY leaf_index', [e.election_id], conn))
            .map((r) => r.leaf)
        return { root: row.merkle_root, depth: DEPTH, leaves }
    })
    res.json(tree)
}))

// --------------------------------------------------
// SUBMIT VOTE: no session on purpose (the browser sends no cookies here)
// --------------------------------------------------

api.post('/polls/:id/vote', async (req, res) => {
    try {
        const { proof, publicSignals, ballot } = req.body || {}

        if (!verificationKey) return fail(res, 503, 'ZK_NOT_READY', 'Server has no verification key yet.')
        if (!proof || !Array.isArray(publicSignals) || publicSignals.length !== 4 || !publicSignals.every(isFieldString)) {
            return fail(res, 400, 'BAD_PROOF', 'Malformed proof.')
        }

        // 1. Verify the zero-knowledge proof
        const valid = await groth16.verify(verificationKey, publicSignals, proof)
        if (!valid) return fail(res, 400, 'BAD_PROOF', 'Invalid zero-knowledge proof.')

        // 2. The poll exists and is open
        const e = await loadElection(req.params.id)
        if (!e) return fail(res, 404, 'NOT_FOUND', 'Poll not found.')
        if (e.status !== 'open') return fail(res, 403, 'POLL_CLOSED', 'This poll is not open.')

        // 3. The proof is for this poll
        if (publicSignals[SIG.electionId] !== String(e.election_id)) {
            return fail(res, 400, 'BAD_PROOF', 'Proof is for a different poll.')
        }

        // 4. The proof uses this poll's voter list: the current root or an
        //    earlier one (the list only grows, so earlier roots hold fewer, valid voters)
        const knownRoot = await one('SELECT 1 AS ok FROM election_roots WHERE election_id = ? AND root = ?',
            [e.election_id, publicSignals[SIG.merkleRoot]])
        if (!knownRoot) {
            return fail(res, 400, 'ROOT_MISMATCH', 'Proof was made for a different voter list.')
        }

        // 5. Design choice A: the opened ballot must match the proven commitment
        //    Poseidon(vote, salt, electionId) === publicSignals[ballotCommitment]
        const options = JSON.parse(e.options)
        const vote = Number(ballot?.vote)
        if (!Number.isInteger(vote) || vote < 0 || vote >= options.length || !isFieldString(String(ballot?.salt))) {
            return fail(res, 400, 'BAD_BALLOT', 'Invalid ballot.')
        }
        const commitment = hasher([BigInt(vote), BigInt(ballot.salt), BigInt(e.election_id)]).toString()
        if (commitment !== publicSignals[SIG.ballotCommitment]) {
            return fail(res, 400, 'BAD_BALLOT', 'Ballot does not match its commitment.')
        }

        // 6. Nullifier unused → store. One transaction, so a duplicate stores nothing.
        const nullifier = publicSignals[SIG.nullifier]
        await tx(async (conn) => {
            await q('INSERT INTO nullifiers (election_id, nullifier) VALUES (?, ?)', [e.election_id, nullifier], conn)
            await q('INSERT INTO ballots (election_id, nullifier, vote, ballot_commitment) VALUES (?, ?, ?, ?)',
                [e.election_id, nullifier, vote, commitment], conn)
        })

        res.status(201).json({ ok: true })
    } catch (error) {
        // The UNIQUE (election_id, nullifier) key catches duplicate votes
        if (isDuplicate(error)) {
            return fail(res, 409, 'NULLIFIER_USED', 'A ballot from this voter is already counted.')
        }
        console.error(error)
        fail(res, 500, 'SERVER_ERROR', 'Voting submission failed.')
    }
})

// --------------------------------------------------
// RESULTS
// --------------------------------------------------

api.get('/polls/:id/results', requireUser, route(async (req, res) => {
    const e = await loadElection(req.params.id)
    if (!e || e.status === 'draft') return fail(res, 404, 'NOT_FOUND', 'Poll not found.')
    const options = JSON.parse(e.options)
    const counts = options.map(() => 0)
    // Ordered by nullifier, NOT arrival time: arrival order could link
    // "who just voted" to a row of the public log.
    const ballots = await q(`
        SELECT nullifier, vote AS choice FROM ballots WHERE election_id = ? ORDER BY nullifier
    `, [e.election_id])
    for (const b of ballots) counts[b.choice] += 1
    res.json({ counts, total: ballots.length, ballots })
}))

// Health check for the host
api.get('/health', (req, res) => res.json({ ok: true, zk: Boolean(verificationKey), email: EMAIL_ENABLED }))

app.use('/api', api)

// Unknown API route → JSON 404 (other paths fall through to the static site)
app.use('/api', (req, res) => fail(res, 404, 'NOT_FOUND', 'No such API route.'))

// Any error thrown by a route → JSON 500 (details stay in the server log)
app.use((error, req, res, next) => {
    console.error(error)
    if (res.headersSent) return next(error)
    fail(res, 500, 'SERVER_ERROR', 'Something went wrong on the server.')
})

// --------------------------------------------------
// START SERVER
// --------------------------------------------------

// Catch up open polls with anyone who registered a key while the server was down
await syncOpenElections()

app.listen(PORT, () => {
    console.log(`Wildcat ZeroPoll running on http://localhost:${PORT}`)
    console.log(EMAIL_ENABLED
        ? `Sign-in codes are emailed from ${MAIL_FROM} via Brevo.`
        : 'Email is not configured: sign-in codes are printed here.')
})
