// Baby Jubjub public keys, exactly as circuits/Voting.circom derives them.
//
//   circuit:  pbk = BabyPbk(privateKey)            -> (Ax, Ay) = privateKey * Base8
//             leaf = Poseidon(Ax, Ay)              -> the Merkle leaf
//   here:     derivePublicKey(sk) and leafOf(pk)   -> the same two values
//
// The curve parameters are the ones circomlib uses (same as the old
// backend/merkle.mjs from class). G below is circomlib's Base8.
// The backend can import this file in Node as well.

import { edwards } from '@noble/curves/abstract/edwards.js';
import { poseidon2 } from 'poseidon-lite';
import { FIELD_P, BABYJUB_SUBORDER } from './field.js';

const BabyJubjub = edwards({
  p: FIELD_P,
  n: BABYJUB_SUBORDER,
  h: 8n,
  a: 168700n,
  d: 168696n,
  Gx: 5299619240641551281634865583518297030282874472190772894086521144482721001553n,
  Gy: 16950150798460657717958625567821834550301663161624707787222815936182638968203n,
});

// sk (BigInt, 1 <= sk < BABYJUB_SUBORDER) -> { x, y } as decimal strings
export function derivePublicKey(sk) {
  const point = BabyJubjub.BASE.multiply(sk).toAffine();
  return { x: point.x.toString(), y: point.y.toString() };
}

// SHARED: the Merkle leaf for a public key = Poseidon(x, y)
export function leafOf(pk) {
  return poseidon2([BigInt(pk.x), BigInt(pk.y)]);
}

export function samePublicKey(a, b) {
  return Boolean(a && b) && String(a.x) === String(b.x) && String(a.y) === String(b.y);
}
