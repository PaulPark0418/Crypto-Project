// End-to-end test against a running server, with a REAL Groth16 proof.
//
//   terminal 1:  npm start
//   terminal 2:  npm run test:e2e
//
// Both terminals need the same MYSQL_URL. There is no email service here, so
// the test signs in by writing a code it knows into the database the server
// uses (the way a person reads their email).
//
// Needs `npm run zk:setup` to have been run (Voting_final.zkey + verification_key.json).
// Shows what the project must demonstrate:
//   - a tampered ballot is refused (commitment check, design A)
//   - one person, one vote (second ballot refused by the nullifier)
//   - someone who sets up a key AFTER the poll opened can still vote,
//     and a proof made before they joined (older root) is still accepted

import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { groth16 } from 'snarkjs'
import { poseidon2, poseidon3 } from 'poseidon-lite'

import { derivePublicKey, leafOf } from '../../zkvote-frontend/js/crypto/babyjub.js'
import { merkleProof } from '../../zkvote-frontend/js/crypto/merkle.js'
import { randomPrivateKey, randomFieldElement } from '../../zkvote-frontend/js/crypto/field.js'
import { q, pool } from '../database.mjs'

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const BASE = process.env.BASE_URL || 'http://localhost:3000'
const rand = (n) => new Uint8Array(crypto.randomBytes(n))

// One "browser" = one cookie jar
function browser() {
    let cookie = ''
    return async function call(route, { method = 'GET', body, withCookie = true } = {}) {
        const res = await fetch(BASE + '/api' + route, {
            method,
            headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), ...(withCookie && cookie ? { Cookie: cookie } : {}) },
            body: body ? JSON.stringify(body) : undefined,
        })
        const setCookie = res.headers.get('set-cookie')
        if (setCookie) cookie = setCookie.split(';')[0]
        return { status: res.status, data: await res.json().catch(() => ({})) }
    }
}

async function signIn(call, email) {
    assert.equal((await call('/auth/request-code', { method: 'POST', body: { email } })).status, 200,
        'Server not reachable: start it with "npm start".')
    const code = '424242'
    await q('UPDATE login_codes SET code_hash = ? WHERE email = ?',
        [crypto.createHash('sha256').update(`${email}:${code}`).digest('hex'), email])
    const login = await call('/auth/verify', { method: 'POST', body: { email, code } })
    assert.equal(login.status, 200, JSON.stringify(login.data))
}

// What keystore.js does in the browser
async function registerKey(call) {
    const sk = randomPrivateKey(rand)
    const pk = derivePublicKey(sk)
    assert.equal((await call('/identity', { method: 'POST', body: { pubkey: pk } })).status, 200)
    return { sk, pk }
}

// What vote.js + prover.worker.js do in the browser
async function makeBallot(call, pollId, { sk, pk }, choice) {
    const tree = (await call(`/polls/${pollId}/tree`)).data
    const leaves = tree.leaves.map(BigInt)
    const index = leaves.findIndex((l) => l === leafOf(pk))
    assert.ok(index >= 0, 'my leaf is not in the tree')
    const { root, pathElements, pathIndices } = merkleProof(leaves, index, tree.depth)
    assert.equal(root.toString(), tree.root, 'local root differs from server root')

    const electionId = BigInt(pollId)
    const vote = BigInt(choice)
    const salt = randomFieldElement(rand)
    const input = {
        merkleRoot: root.toString(),
        electionId: electionId.toString(),
        nullifier: poseidon2([sk, electionId]).toString(),
        ballotCommitment: poseidon3([vote, salt, electionId]).toString(),
        privateKey: sk.toString(),
        merklePathElements: pathElements.map(String),
        merklePathIndices: pathIndices,
        vote: vote.toString(),
        ballotSalt: salt.toString(),
    }
    console.log('... proving (a few seconds)')
    const { proof, publicSignals } = await groth16.fullProve(input,
        path.join(ROOT, 'build', 'Voting_js', 'Voting.wasm'), path.join(ROOT, 'build', 'Voting_final.zkey'))
    return { proof, publicSignals, ballot: { vote: vote.toString(), salt: salt.toString() }, root: tree.root }
}

const tag = crypto.randomBytes(4).toString('hex')
const alice = browser()
const bob = browser()
const aliceEmail = `e2e-a-${tag}@davidson.edu`
const bobEmail = `e2e-b-${tag}@davidson.edu`

// 1. Alice signs in and registers a key
await signIn(alice, aliceEmail)
const aliceKey = await registerKey(alice)
console.log('ok  alice signed in and registered a key')

// 2. Alice creates a poll for Alice and Bob, and opens it. Bob has no key yet.
const created = await alice('/polls', { method: 'POST', body: {
    title: 'E2E test poll', description: '', options: ['A', 'B', 'C'],
    eligibility: 'list', emails: [aliceEmail, bobEmail], closesAt: new Date(Date.now() + 3600e3).toISOString(),
} })
assert.equal(created.status, 201, JSON.stringify(created.data))
const pollId = created.data.id
const opened = await alice(`/polls/${pollId}/open`, { method: 'POST' })
assert.equal(opened.status, 200, JSON.stringify(opened.data))
assert.equal((await alice(`/polls/${pollId}`)).data.memberCount, 1)
console.log('ok  poll', pollId, 'opened with 1 voter')

// 3. Alice builds her ballot against the first root (before Bob joins)
const aliceBallot = await makeBallot(alice, pollId, aliceKey, 1)
console.log('ok  alice proof generated')

// 4. Bob signs in and registers AFTER the poll opened: he joins the tree, the root changes
await signIn(bob, bobEmail)
const bobKey = await registerKey(bob)
const afterJoin = (await bob(`/polls/${pollId}`)).data
assert.equal(afterJoin.memberCount, 2, 'late sign-up was not added to the open poll')
assert.notEqual(afterJoin.root, aliceBallot.root, 'root did not change after Bob joined')
console.log('ok  bob registered late and was added (new root)')

// 5. A tampered ballot (claims vote 2, proof committed to vote 1) is refused
const tampered = await alice(`/polls/${pollId}/vote`, { method: 'POST', withCookie: false,
    body: { ...aliceBallot, ballot: { ...aliceBallot.ballot, vote: '2' } } })
assert.equal(tampered.data.code, 'BAD_BALLOT', JSON.stringify(tampered.data))
console.log('ok  tampered ballot refused (BAD_BALLOT)')

// 6. Alice's ballot, proven against the OLDER root, is accepted — sent WITHOUT the session cookie
const first = await alice(`/polls/${pollId}/vote`, { method: 'POST', withCookie: false, body: aliceBallot })
assert.equal(first.status, 201, JSON.stringify(first.data))
console.log('ok  alice ballot accepted (made before Bob joined)')

// 7. Voting again is refused by the nullifier
const second = await alice(`/polls/${pollId}/vote`, { method: 'POST', withCookie: false, body: aliceBallot })
assert.equal(second.data.code, 'NULLIFIER_USED', JSON.stringify(second.data))
console.log('ok  second ballot refused (NULLIFIER_USED)')

// 8. Bob, who joined late, votes
const bobBallot = await makeBallot(bob, pollId, bobKey, 2)
const bobVote = await bob(`/polls/${pollId}/vote`, { method: 'POST', withCookie: false, body: bobBallot })
assert.equal(bobVote.status, 201, JSON.stringify(bobVote.data))
console.log('ok  bob (late sign-up) ballot accepted')

// 9. The tally counts each once, and the log holds no identity
const results = (await alice(`/polls/${pollId}/results`)).data
assert.deepEqual(results.counts, [0, 1, 1])
assert.deepEqual(Object.keys(results.ballots[0]).sort(), ['choice', 'nullifier'])
console.log('ok  results', results.counts)

console.log('\nEnd-to-end test passed.')
await pool.end()
process.exit(0)
