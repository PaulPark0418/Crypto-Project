// Helpers for BN254 scalar-field numbers, the numbers Circom circuits work with.

// SHARED: the field Circom and snarkjs use (BN254 / alt_bn128 scalar field).
export const FIELD_P =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export function bytesToBigInt(bytes) {
  let x = 0n;
  for (const b of bytes) x = (x << 8n) | BigInt(b);
  return x;
}

export function bigIntToBytes(x, length = 32) {
  const out = new Uint8Array(length);
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

// Uniform random element of [1, p). Rejection sampling avoids modulo bias.
export function randomFieldElement(randomBytes) {
  for (;;) {
    const buf = randomBytes(32);
    buf[0] &= 0x3f; // keep 254 bits; p is just under 2^254
    const x = bytesToBigInt(buf);
    buf.fill(0);
    if (x > 0n && x < FIELD_P) return x;
  }
}

// Short, readable fingerprint for showing a key or nullifier in the UI.
export function fingerprint(value) {
  const hex = BigInt(value).toString(16).padStart(64, '0');
  return `${hex.slice(0, 6)}…${hex.slice(-4)}`;
}
