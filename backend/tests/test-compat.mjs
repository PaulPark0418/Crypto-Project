// Checks that the browser code and the backend/circuit code compute the SAME values.
// If any of these fail, real votes will be rejected.
//
//   npm run test:compat
//
// Uses build/voting-input.json, a circuit input made with circomlibjs by
// test-voting-witness.mjs (one registered voter at leaf 0) that the circuit accepted.

import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'

import { buildBabyjub, buildPoseidon } from 'circomlibjs'
import { poseidon2, poseidon3 } from 'poseidon-lite'

import { derivePublicKey, leafOf } from '../../zkvote-frontend/js/crypto/babyjub.js'
import { merkleProof, computeRoot } from '../../zkvote-frontend/js/crypto/merkle.js'
import { randomPrivateKey } from '../../zkvote-frontend/js/crypto/field.js'
import { PoseidonMerkleTree, createPoseidonHasher } from '../poseidon-merkle.mjs'

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const input = JSON.parse(fs.readFileSync(path.join(ROOT, 'build', 'voting-input.json'), 'utf8'))

const babyJub = await buildBabyjub()
const poseidon = await buildPoseidon()
const circomlibHash = (xs) => poseidon.F.toObject(poseidon(xs))
const hasher = await createPoseidonHasher()

const sk = BigInt(input.privateKey)
const electionId = BigInt(input.electionId)

// 1. Public key: browser (noble Baby Jubjub) vs circomlibjs
const point = babyJub.mulPointEscalar(babyJub.Base8, sk)
const expectedPk = { x: babyJub.F.toObject(point[0]).toString(), y: babyJub.F.toObject(point[1]).toString() }
assert.deepEqual(derivePublicKey(sk), expectedPk, 'public key differs')
console.log('ok  public key (Baby Jubjub) matches circomlibjs')

// 2. Leaf: poseidon-lite vs circomlibjs
const leaf = leafOf(expectedPk)
assert.equal(leaf, circomlibHash([BigInt(expectedPk.x), BigInt(expectedPk.y)]), 'leaf differs')
console.log('ok  leaf Poseidon(x, y) matches circomlibjs')

// 3. Merkle root and path for the voter at index 0 match the accepted circuit input
const { root, pathElements, pathIndices } = merkleProof([leaf], 0, 10)
assert.equal(root.toString(), input.merkleRoot, 'merkle root differs')
assert.deepEqual(pathElements.map(String), input.merklePathElements, 'merkle path differs')
assert.deepEqual(pathIndices, input.merklePathIndices, 'path indices differ')
console.log('ok  Merkle root and path match the circuit input')

// 4. Nullifier and ballot commitment
assert.equal(poseidon2([sk, electionId]).toString(), input.nullifier, 'nullifier differs')
assert.equal(
    poseidon3([BigInt(input.vote), BigInt(input.ballotSalt), electionId]).toString(),
    input.ballotCommitment, 'ballot commitment differs')
console.log('ok  nullifier and ballot commitment match')

// 5. Backend tree (circomlibjs, full padding) == frontend tree (poseidon-lite, zero hashes)
const keys = Array.from({ length: 7 }, () => derivePublicKey(randomPrivateKey((n) => new Uint8Array(crypto.randomBytes(n)))))
const tree = new PoseidonMerkleTree(10, hasher)
keys.forEach((k) => tree.append(k))
tree.finalize()
const leaves = keys.map(leafOf)
assert.equal(computeRoot(leaves, 10), tree.getRoot(), 'backend and frontend roots differ')
for (let i = 0; i < keys.length; i++) {
    const a = merkleProof(leaves, i, 10)
    const b = tree.getProof(i)
    assert.deepEqual(a.pathElements, b.pathElements, `path ${i} differs`)
    assert.deepEqual(a.pathIndices, b.pathIndices, `indices ${i} differ`)
}
console.log('ok  backend PoseidonMerkleTree == frontend merkle.js for 7 voters')

console.log('\nAll compatibility checks passed.')
process.exit(0)
