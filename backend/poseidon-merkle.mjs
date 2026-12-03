import { buildPoseidon } from 'circomlibjs'

export class PoseidonMerkleTree {

    constructor(bottomLevel, hasher) {

        this.bottomLevel = bottomLevel
        this.hasher = hasher

        this.capacity = Math.pow(2, bottomLevel)

        this.leaves = []
        this.levels = []

        this.finalized = false
    }

    // Add a voter's public key
    append(publicKey) {

        if (this.finalized) {
            throw new Error("Tree has already been finalized")
        }

        if (this.leaves.length >= this.capacity) {
            throw new Error("Merkle tree is full")
        }

        // Hash public key coordinates into a leaf
        const leafHash = this.hasher([
            BigInt(publicKey.x),
            BigInt(publicKey.y)
        ])

        this.leaves.push(leafHash)
    }

    // Calculate the complete Merkle tree
    finalize() {

        if (this.finalized) {
            return
        }

        // Fill unused leaves with zero
        let currentLevel = [...this.leaves]

        while (currentLevel.length < this.capacity) {
            currentLevel.push(0n)
        }

        this.levels = [currentLevel]

        // Calculate internal nodes
        while (currentLevel.length > 1) {

            let nextLevel = []

            for (let i = 0; i < currentLevel.length; i += 2) {

                let parentHash = this.hasher([
                    currentLevel[i],
                    currentLevel[i + 1]
                ])

                nextLevel.push(parentHash)
            }

            this.levels.push(nextLevel)

            currentLevel = nextLevel
        }

        this.finalized = true
    }

    // Retrieve Merkle root
    getRoot() {

        if (!this.finalized) {
            throw new Error("Tree has not been finalized")
        }

        return this.levels[this.levels.length - 1][0]
    }

    // Retrieve authentication path
    getProof(bottomIndex) {

        if (!this.finalized) {
            throw new Error("Tree has not been finalized")
        }

        if (
            !Number.isInteger(bottomIndex) ||
            bottomIndex < 0 ||
            bottomIndex >= this.leaves.length
        ) {
            throw new Error("Invalid bottom index")
        }

        let pathElements = []
        let pathIndices = []

        let currentIndex = bottomIndex

        for (let level = 0; level < this.bottomLevel; level++) {

            // Determine sibling
            let siblingIndex = currentIndex ^ 1

            pathElements.push(
                this.levels[level][siblingIndex]
            )

            // 0 = current node is left
            // 1 = current node is right
            pathIndices.push(currentIndex % 2)

            currentIndex = Math.floor(currentIndex / 2)
        }

        return {
            pathElements: pathElements,
            pathIndices: pathIndices
        }
    }

    
}

// CONNECTING THE TREE TO POSEIDON:

export async function createPoseidonHasher() {

    const poseidon = await buildPoseidon()

    return (inputs) => {
        return poseidon.F.toObject(poseidon(inputs))
    }
}