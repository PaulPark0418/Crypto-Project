// End-to-end test against a running server, with a REAL Groth16 proof.
//
//   terminal 1:  npm start
//   terminal 2:  npm run test:e2e
//
// There is no email service, so the test signs in by writing a code it knows
// into the same database the server uses (the way a person reads their email).
//
// Needs `npm run zk:setup` to have been run (Voting_final.zkey + verification_key.json).
// Proves the two things the project must demonstrate:
//   - a tampered ballot is refused (commitment check, design A)
//   - one person, one vote (second ballot refused by the nullifier)

import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { groth16 } from 'snarkjs'
import { poseidon2, poseidon3 } from 'poseidon-lite'

import { derivePublicKey, leafOf } from '../../zkvote-frontend/js/crypto/babyjub.js'
import { merkleProof } from '../../zkvote-frontend/js/crypto/merkle.js'
import { randomPrivateKey, randomFieldElement } from '../../zkvote-frontend/js/crypto/field.js'
import db from '../database.mjs'

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const BASE = process.env.BASE_URL || 'http://localhost:3000'
const rand = (n) => new Uint8Array(crypto.randomBytes(n))

let cookie = ''
async function call(route, { method = 'GET', body, withCookie = true } = {}) {
    const res = await fetch(BASE + '/api' + route, {
        method,
        headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), ...(withCookie && cookie ? { Cookie: cookie } : {}) },
        body: body ? JSON.stringify(body) : undefined,
    })
    const setCookie = res.headers.get('set-cookie')
    if (setCookie) cookie = setCookie.split(';')[0]
    return { status: res.status, data: await res.json().catch(() => ({})) }
}

// 1. Sign in
const email = `e2e-${crypto.randomBytes(4).toString('hex')}@davidson.edu`
assert.equal((await call('/auth/request-code', { method: 'POST', body: { email } })).status, 200,
    'Server not reachable: start it with "npm start".')
const code = '424242'
db.prepare('UPDATE login_codes SET code_hash = ? WHERE email = ?')
    .run(crypto.createHash('sha256').update(`${email}:${code}`).digest('hex'), email)
const login = await call('/auth/verify', { method: 'POST', body: { email, code } })
assert.equal(login.status, 200, JSON.stringify(login.data))
console.log('ok  signed in as', email)

// 2. Make and register a key (what keystore.js does in the browser)
const sk = randomPrivateKey(rand)
const pk = derivePublicKey(sk)
assert.equal((await call('/identity', { method: 'POST', body: { pubkey: pk } })).status, 200)
console.log('ok  registered public key')

// 3. Create a poll only this user can vote in, and open it
const created = await call('/polls', { method: 'POST', body: {
    title: 'E2E test poll', description: '', options: ['A', 'B', 'C'],
    eligibility: 'list', emails: [email], closesAt: new Date(Date.now() + 3600e3).toISOString(),
} })
assert.equal(created.status, 201, JSON.stringify(created.data))
const pollId = created.data.id
const opened = await call(`/polls/${pollId}/open`, { method: 'POST' })
assert.equal(opened.status, 200, JSON.stringify(opened.data))
console.log('ok  poll', pollId, 'opened, root', opened.data.root.slice(0, 12) + '…')

// 4. Build the proof (what vote.js + prover.worker.js do in the browser)
const tree = (await call(`/polls/${pollId}/tree`)).data
const leaves = tree.leaves.map(BigInt)
const index = leaves.findIndex((l) => l === leafOf(pk))
assert.ok(index >= 0, 'my leaf is not in the tree')
const { root, pathElements, pathIndices } = merkleProof(leaves, index, tree.depth)
assert.equal(root.toString(), tree.root, 'local root differs from server root')

const electionId = BigInt(pollId)
const vote = 1n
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
console.log('ok  proof generated')

// 5. A tampered ballot (claims vote 2, proof committed to vote 1) is refused
const tampered = await call(`/polls/${pollId}/vote`, { method: 'POST', withCookie: false,
    body: { proof, publicSignals, ballot: { vote: '2', salt: salt.toString() } } })
assert.equal(tampered.data.code, 'BAD_BALLOT', JSON.stringify(tampered.data))
console.log('ok  tampered ballot refused (BAD_BALLOT)')

// 6. The real ballot is accepted — sent WITHOUT the session cookie
const first = await call(`/polls/${pollId}/vote`, { method: 'POST', withCookie: false,
    body: { proof, publicSignals, ballot: { vote: '1', salt: salt.toString() } } })
assert.equal(first.status, 201, JSON.stringify(first.data))
console.log('ok  ballot accepted')

// 7. Voting again is refused by the nullifier
const second = await call(`/polls/${pollId}/vote`, { method: 'POST', withCookie: false,
    body: { proof, publicSignals, ballot: { vote: '1', salt: salt.toString() } } })
assert.equal(second.data.code, 'NULLIFIER_USED', JSON.stringify(second.data))
console.log('ok  second ballot refused (NULLIFIER_USED)')

// 8. The tally counts it once, and the log holds no identity
const results = (await call(`/polls/${pollId}/results`)).data
assert.deepEqual(results.counts, [0, 1, 0])
assert.deepEqual(Object.keys(results.ballots[0]).sort(), ['choice', 'nullifier'])
console.log('ok  results', results.counts)

console.log('\nEnd-to-end test passed.')
process.exit(0)
