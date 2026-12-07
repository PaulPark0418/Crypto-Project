// Poseidon Merkle tree, matching the circuit's MerkleTreeInclusionProof.
//
// SHARED conventions (frontend, backend and circuit must all agree):
//   leaf          = Poseidon(pk.x, pk.y)  (see babyjub.js; decimal string on the wire)
//   empty leaf    = 0
//   parent        = Poseidon(left, right)
//   pathIndices[i] = 0 if the current node is the LEFT child at level i, 1 if RIGHT
//   leaves are ordered by leaf_index, from the voters table
//   (backend/poseidon-merkle.mjs builds the identical tree with circomlibjs)
//
// The backend can import this same file in Node to compute roots.

import { poseidon2 } from 'poseidon-lite';

const zeroCache = new Map();

export function zeroHashes(depth) {
  if (!zeroCache.has(depth)) {
    const z = [0n];
    for (let i = 0; i < depth; i++) z.push(poseidon2([z[i], z[i]]));
    zeroCache.set(depth, z);
  }
  return zeroCache.get(depth);
}

// Returns the root plus the path the circuit needs for leaves[index].
export function merkleProof(leaves, index, depth) {
  if (leaves.length > 2 ** depth) throw new Error('Too many leaves for this tree depth.');
  if (index < 0 || index >= leaves.length) throw new Error('Leaf index out of range.');
  const zeros = zeroHashes(depth);
  let level = leaves.map(BigInt);
  let idx = index;
  const pathElements = [];
  const pathIndices = [];
  for (let d = 0; d < depth; d++) {
    const isRight = idx & 1;
    const sibling = isRight ? idx - 1 : idx + 1;
    pathElements.push(sibling < level.length ? level[sibling] : zeros[d]);
    pathIndices.push(isRight);
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const right = i + 1 < level.length ? level[i + 1] : zeros[d];
      next.push(poseidon2([level[i], right]));
    }
    level = next;
    idx >>= 1;
  }
  return { root: level[0], pathElements, pathIndices };
}

export function computeRoot(leaves, depth) {
  if (leaves.length === 0) return zeroHashes(depth)[depth];
  return merkleProof(leaves, 0, depth).root;
}
