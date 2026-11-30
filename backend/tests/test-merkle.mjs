import {
    PoseidonMerkleTree,
    createPoseidonHasher
} from '../poseidon-merkle.mjs'

// Initialize Poseidon
const hasher = await createPoseidonHasher()

// Create temporary public keys for testing
const publicKey1 = { x: 1n, y: 101n }
const publicKey2 = { x: 2n, y: 102n }
const publicKey3 = { x: 3n, y: 103n }

// Create Merkle tree with capacity for 16 voters
const merkleTree = new PoseidonMerkleTree(4, hasher)

// Register voters
merkleTree.append(publicKey1)
merkleTree.append(publicKey2)
merkleTree.append(publicKey3)

// Close registration
merkleTree.finalize()

// Retrieve root
const root = merkleTree.getRoot()

console.log("Merkle Root:", root.toString())

// Retrieve proof for voter 2
const proof = merkleTree.getProof(1)

console.log("Proof elements:", proof.pathElements)
console.log("Proof indices:", proof.pathIndices)