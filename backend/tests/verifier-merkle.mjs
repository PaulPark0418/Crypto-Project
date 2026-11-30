import assert from 'node:assert/strict'

import {
    PoseidonMerkleTree,
    createPoseidonHasher
} from '../poseidon-merkle.mjs'

const hasher = await createPoseidonHasher()

// Independently reconstruct the Merkle root
function verifyMerkleProof(leafHash, proof) {

    let currentHash = leafHash

    for (let i = 0; i < proof.pathElements.length; i++) {

        const sibling = proof.pathElements[i]
        const direction = proof.pathIndices[i]

        if (direction === 0) {
            currentHash = hasher([currentHash, sibling])
        } else {
            currentHash = hasher([sibling, currentHash])
        }
    }

    return currentHash
}

// Test different numbers of registered voters
for (const count of [1, 3, 8, 16]) {

    const tree = new PoseidonMerkleTree(10, hasher)
    const voters = []

    for (let i = 0; i < count; i++) {

        const publicKey = {
            x: BigInt(i + 1),
            y: BigInt(i + 100)
        }

        voters.push(publicKey)
        tree.append(publicKey)
    }

    tree.finalize()

    const root = tree.getRoot()

    // Verify every registered voter
    for (let i = 0; i < count; i++) {

        const leafHash = hasher([
            voters[i].x,
            voters[i].y
        ])

        const proof = tree.getProof(i)

        const reconstructedRoot =
            verifyMerkleProof(leafHash, proof)

        assert.equal(
            reconstructedRoot,
            root,
            `Voter ${i} failed verification`
        )
    }

    console.log(`All ${count} registered voters verified!`)
}

// Test an unauthorized voter
const tree = new PoseidonMerkleTree(4, hasher)

// tree.append below will be replaced with Baby Jubjub public keys:
tree.append({ x: 1n, y: 101n })
tree.append({ x: 2n, y: 102n })

tree.finalize()

const unauthorizedLeaf = hasher([999n, 888n])
const proof = tree.getProof(0)

const unauthorizedRoot =
    verifyMerkleProof(unauthorizedLeaf, proof)

assert.notEqual(
    unauthorizedRoot,
    tree.getRoot(),
    "Unauthorized voter should not pass verification"
)

console.log("Unauthorized voter correctly rejected!")

console.log("\nAll Merkle verification tests passed!")