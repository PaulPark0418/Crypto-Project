// Wildcat ZeroPoll server: one Express app that serves the website, the circuit
// files and the API. The API matches zkvote-frontend/js/api.js exactly.
//
//   npm start            → http://localhost:3000
//
// Sign-in codes are emailed through Brevo when BREVO_API_KEY and MAIL_FROM are
// set (see README "Deploy to Railway"). Without them (local testing), codes are
// printed in this console instead.

import express from 'express'
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { groth16 } from 'snarkjs'

import db from './database.mjs'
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

function currentUser(req) {
    const token = parseCookies(req)[SESSION_COOKIE]
    if (!token) return null
    return db.prepare(`
        SELECT u.* FROM sessions s JOIN users u ON u.user_id = s.user_id
        WHERE s.token_hash = ? AND s.expires_at > ?
    `).get(sha256(token), Date.now()) || null
}

function requireUser(req, res, next) {
    const user = currentUser(req)
    if (!user) return fail(res, 401, 'UNAUTHENTICATED', 'Please sign in.')
    req.user = user
    next()
}

// Closes elections whose time has passed, then returns the fresh row
function loadElection(id) {
    const electionId = Number(id)
    if (!Number.isInteger(electionId) || electionId < 1) return null
    let election = db.prepare('SELECT * FROM elections WHERE election_id = ?').get(electionId)
    if (election && election.status === 'open' && election.closes_at && Date.parse(election.closes_at) <= Date.now()) {
        db.prepare(`UPDATE elections SET status = 'closed' WHERE election_id = ?`).run(electionId)
        election = { ...election, status: 'closed' }
    }
    return election || null
}

// Users with a registered key who may vote in this election (used while it is a draft)
function eligibleUsers(election) {
    const all = db.prepare('SELECT * FROM users WHERE pk_x IS NOT NULL ORDER BY user_id').all()
    if (election.eligibility === 'all') return all
    const allowed = new Set(JSON.parse(election.eligible_emails))
    return all.filter((u) => allowed.has(u.email))
}

// Shape that zkvote-frontend/js/api.js expects for a poll
function pollSummary(e, user) {
    const memberCount = e.status === 'draft'
        ? eligibleUsers(e).length
        : db.prepare('SELECT COUNT(*) AS n FROM voters WHERE election_id = ?').get(e.election_id).n
    const ballotCount = db.prepare('SELECT COUNT(*) AS n FROM ballots WHERE election_id = ?').get(e.election_id).n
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

api.post('/auth/request-code', async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase()
    if (!/^[^@\s]+@[^@\s]+$/.test(email) || !email.endsWith('@' + EMAIL_DOMAIN)) {
        return fail(res, 400, 'BAD_EMAIL', `Use your @${EMAIL_DOMAIN} email.`)
    }
    // Cooldown: protects the inbox and the daily email quota
    const previous = db.prepare('SELECT expires_at FROM login_codes WHERE email = ?').get(email)
    if (previous && Date.now() - (previous.expires_at - CODE_MS) < CODE_COOLDOWN_MS) {
        return fail(res, 429, 'TOO_SOON', 'A code was just sent. Check your inbox (and spam), or try again in a minute.')
    }
    const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0')
    db.prepare(`
        INSERT INTO login_codes (email, code_hash, expires_at, attempts) VALUES (?, ?, ?, 0)
        ON CONFLICT(email) DO UPDATE SET code_hash = excluded.code_hash,
            expires_at = excluded.expires_at, attempts = 0
    `).run(email, sha256(`${email}:${code}`), Date.now() + CODE_MS)

    try {
        await sendLoginCode(email, code)
    } catch (error) {
        console.error('[email]', error.message)
        db.prepare('DELETE FROM login_codes WHERE email = ?').run(email)
        return fail(res, 502, 'EMAIL_FAILED', 'We could not send the email. Try again in a moment.')
    }
    res.json({ ok: true })
})

api.post('/auth/verify', (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase()
    const code = String(req.body?.code || '').trim()
    const row = db.prepare('SELECT * FROM login_codes WHERE email = ?').get(email)
    if (!row || row.expires_at < Date.now() || row.attempts >= 5) {
        return fail(res, 400, 'BAD_CODE', 'That code has expired. Ask for a new one.')
    }
    const ok = crypto.timingSafeEqual(Buffer.from(sha256(`${email}:${code}`)), Buffer.from(row.code_hash))
    if (!ok) {
        db.prepare('UPDATE login_codes SET attempts = attempts + 1 WHERE email = ?').run(email)
        return fail(res, 400, 'BAD_CODE', 'That code is not right.')
    }
    db.prepare('DELETE FROM login_codes WHERE email = ?').run(email)
    db.prepare('INSERT OR IGNORE INTO users (email) VALUES (?)').run(email)
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email)

    const token = crypto.randomBytes(32).toString('hex')
    db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
        .run(sha256(token), user.user_id, Date.now() + SESSION_MS)
    res.setHeader('Set-Cookie', sessionCookie(req, token, SESSION_MS / 1000))
    res.json({ email: user.email, pubkey: publicKeyOf(user) })
})

api.get('/auth/me', requireUser, (req, res) => {
    res.json({ email: req.user.email, pubkey: publicKeyOf(req.user) })
})

api.post('/auth/logout', (req, res) => {
    const token = parseCookies(req)[SESSION_COOKIE]
    if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(token))
    res.setHeader('Set-Cookie', sessionCookie(req, '', 0))
    res.json({ ok: true })
})

// --------------------------------------------------
// REGISTER PUBLIC KEY (one per email = first defence of one person, one vote)
// --------------------------------------------------

api.post('/identity', requireUser, (req, res) => {
    const pk = req.body?.pubkey
    if (!pk || !isFieldString(pk.x) || !isFieldString(pk.y)) {
        return fail(res, 400, 'BAD_KEY', 'Public key must be { x, y } as decimal strings.')
    }
    if (req.user.pk_x) {
        if (req.user.pk_x === pk.x && req.user.pk_y === pk.y) return res.json({ ok: true })
        return fail(res, 409, 'HAS_KEY', 'This account already has a voting key.')
    }
    try {
        db.prepare('UPDATE users SET pk_x = ?, pk_y = ? WHERE user_id = ?').run(pk.x, pk.y, req.user.user_id)
    } catch (error) {
        if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
            return fail(res, 409, 'KEY_TAKEN', 'That key belongs to another account.')
        }
        throw error
    }
    res.json({ ok: true })
})

// --------------------------------------------------
// POLLS (= elections)
// --------------------------------------------------

api.get('/polls', requireUser, (req, res) => {
    const rows = db.prepare(`
        SELECT * FROM elections WHERE status != 'draft' OR creator_id = ?
        ORDER BY election_id DESC
    `).all(req.user.user_id)
    res.json(rows.map((e) => pollSummary(loadElection(e.election_id), req.user)))
})

api.post('/polls', requireUser, (req, res) => {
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

    const info = db.prepare(`
        INSERT INTO elections (election_name, description, options, creator_id, eligibility, eligible_emails, closes_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(title, description, JSON.stringify(options), req.user.user_id, eligibility,
        JSON.stringify(emails), new Date(b.closesAt).toISOString())
    res.status(201).json({ id: Number(info.lastInsertRowid) })
})

api.get('/polls/:id', requireUser, (req, res) => {
    const e = loadElection(req.params.id)
    if (!e || (e.status === 'draft' && e.creator_id !== req.user.user_id)) {
        return fail(res, 404, 'NOT_FOUND', 'Poll not found.')
    }
    res.json(pollSummary(e, req.user))
})

// Freeze the voter list and compute the Merkle root. After this, nobody can be added.
api.post('/polls/:id/open', requireUser, (req, res) => {
    const e = loadElection(req.params.id)
    if (!e) return fail(res, 404, 'NOT_FOUND', 'Poll not found.')
    if (e.creator_id !== req.user.user_id) return fail(res, 403, 'FORBIDDEN', 'Only the creator can open this poll.')
    if (e.status !== 'draft') return fail(res, 400, 'NOT_DRAFT', 'This poll is already open or closed.')

    const voters = eligibleUsers(e)
    if (voters.length === 0) return fail(res, 400, 'NO_VOTERS', 'Nobody eligible has a voting key yet.')
    if (voters.length > 2 ** DEPTH) return fail(res, 400, 'TOO_MANY_VOTERS', `At most ${2 ** DEPTH} voters.`)

    const tree = new PoseidonMerkleTree(DEPTH, hasher)
    for (const v of voters) tree.append({ x: v.pk_x, y: v.pk_y })
    tree.finalize()
    const root = tree.getRoot().toString()

    db.transaction(() => {
        const insert = db.prepare(`
            INSERT INTO voters (election_id, leaf_index, pk_x, pk_y, leaf) VALUES (?, ?, ?, ?, ?)
        `)
        voters.forEach((v, i) => insert.run(e.election_id, i, v.pk_x, v.pk_y, tree.leaves[i].toString()))
        db.prepare(`UPDATE elections SET status = 'open', merkle_root = ? WHERE election_id = ?`)
            .run(root, e.election_id)
    })()

    res.json({ root })
})

api.post('/polls/:id/close', requireUser, (req, res) => {
    const e = loadElection(req.params.id)
    if (!e) return fail(res, 404, 'NOT_FOUND', 'Poll not found.')
    if (e.creator_id !== req.user.user_id) return fail(res, 403, 'FORBIDDEN', 'Only the creator can close this poll.')
    db.prepare(`UPDATE elections SET status = 'closed' WHERE election_id = ? AND status = 'open'`).run(e.election_id)
    res.json({ ok: true })
})

// ALL leaves, to everyone. Never offer "the path for my key": that request
// alone would tell the server who is about to vote.
api.get('/polls/:id/tree', requireUser, (req, res) => {
    const e = loadElection(req.params.id)
    if (!e || e.status === 'draft') return fail(res, 404, 'NOT_FOUND', 'Poll is not open.')
    const leaves = db.prepare('SELECT leaf FROM voters WHERE election_id = ? ORDER BY leaf_index')
        .all(e.election_id).map((r) => r.leaf)
    res.json({ root: e.merkle_root, depth: DEPTH, leaves })
})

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
        const e = loadElection(req.params.id)
        if (!e) return fail(res, 404, 'NOT_FOUND', 'Poll not found.')
        if (e.status !== 'open') return fail(res, 403, 'POLL_CLOSED', 'This poll is not open.')

        // 3. The proof is for this poll
        if (publicSignals[SIG.electionId] !== String(e.election_id)) {
            return fail(res, 400, 'BAD_PROOF', 'Proof is for a different poll.')
        }

        // 4. The proof uses the voter list frozen when the poll opened
        if (publicSignals[SIG.merkleRoot] !== String(e.merkle_root)) {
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
        db.transaction(() => {
            db.prepare('INSERT INTO nullifiers (election_id, nullifier) VALUES (?, ?)')
                .run(e.election_id, nullifier)
            db.prepare(`
                INSERT INTO ballots (election_id, nullifier, vote, ballot_commitment) VALUES (?, ?, ?, ?)
            `).run(e.election_id, nullifier, vote, commitment)
        })()

        res.status(201).json({ ok: true })
    } catch (error) {
        // SQLite UNIQUE constraint catches duplicate votes
        if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
            return fail(res, 409, 'NULLIFIER_USED', 'A ballot from this voter is already counted.')
        }
        console.error(error)
        fail(res, 500, 'SERVER_ERROR', 'Voting submission failed.')
    }
})

// --------------------------------------------------
// RESULTS
// --------------------------------------------------

api.get('/polls/:id/results', requireUser, (req, res) => {
    const e = loadElection(req.params.id)
    if (!e || e.status === 'draft') return fail(res, 404, 'NOT_FOUND', 'Poll not found.')
    const options = JSON.parse(e.options)
    const counts = options.map(() => 0)
    // Ordered by nullifier, NOT arrival time: arrival order could link
    // "who just voted" to a row of the public log.
    const ballots = db.prepare(`
        SELECT nullifier, vote AS choice FROM ballots WHERE election_id = ? ORDER BY nullifier
    `).all(e.election_id)
    for (const b of ballots) counts[b.choice] += 1
    res.json({ counts, total: ballots.length, ballots })
})

// Health check for the host
api.get('/health', (req, res) => res.json({ ok: true, zk: Boolean(verificationKey), email: EMAIL_ENABLED }))

app.use('/api', api)

// Unknown API route → JSON 404 (other paths fall through to the static site)
app.use('/api', (req, res) => fail(res, 404, 'NOT_FOUND', 'No such API route.'))

// --------------------------------------------------
// START SERVER
// --------------------------------------------------

app.listen(PORT, () => {
    console.log(`Wildcat ZeroPoll running on http://localhost:${PORT}`)
    console.log(EMAIL_ENABLED
        ? `Sign-in codes are emailed from ${MAIL_FROM} via Brevo.`
        : 'Email is not configured: sign-in codes are printed here.')
})
