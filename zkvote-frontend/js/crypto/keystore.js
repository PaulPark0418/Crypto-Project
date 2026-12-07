// The voter's identity, kept only in this browser.
//
//   sk  private key: random scalar below the Baby Jubjub subgroup order.
//       Never leaves the browser.
//   pk  public key:  { x, y } = sk * Base8 on Baby Jubjub (same as the circuit's
//       BabyPbk). Sent to the server once, at registration.
//
// sk is stored encrypted with AES-256-GCM under a key derived from the user's
// password with scrypt. It is decrypted only inside withSecretKey(), and the
// byte buffers are overwritten with zeros right after use.

import { scryptAsync } from '@noble/hashes/scrypt.js';
import { randomBytes, bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { gcm } from '@noble/ciphers/aes.js';
import { CONFIG } from '../config.js';
import { bytesToBigInt, bigIntToBytes, randomPrivateKey } from './field.js';
import { derivePublicKey, samePublicKey } from './babyjub.js';

// v2: Baby Jubjub keys. (v1 keys from the first prototype used Poseidon(sk) and
// cannot vote with the real circuit, so they are simply ignored.)
const STORAGE_KEY = 'zkvote.identity.v2';
const encoder = new TextEncoder();

export class WrongPasswordError extends Error {
  constructor() { super('That password does not unlock your voting key.'); }
}

export class WeakPasswordError extends Error {}

export function checkPassword(password) {
  if (typeof password !== 'string' || password.length < CONFIG.MIN_PASSWORD_LENGTH) {
    throw new WeakPasswordError(`Use at least ${CONFIG.MIN_PASSWORD_LENGTH} characters.`);
  }
}

// AAD binds the ciphertext to its public key, so blobs cannot be swapped.
function aad(pk) {
  return encoder.encode(`zkvote-identity-v2:${pk.x}:${pk.y}`);
}

async function deriveKey(password, salt, params, onProgress) {
  return scryptAsync(password, salt, { ...params, onProgress });
}

function readBlob() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function writeBlob(blob) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(blob));
}

export function hasIdentity() {
  return readBlob() !== null;
}

// The public key { x, y } as decimal strings, or null.
export function getPublicKey() {
  return readBlob()?.pk ?? null;
}

export function getCreatedAt() {
  return readBlob()?.createdAt ?? null;
}

// Makes a new key pair, encrypts sk, and stores it. Returns only pk.
export async function createIdentity(password, onProgress) {
  checkPassword(password);
  const sk = randomPrivateKey(randomBytes);
  const pk = derivePublicKey(sk);
  const skBytes = bigIntToBytes(sk);
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = await deriveKey(password, salt, CONFIG.SCRYPT, onProgress);
  try {
    const ct = gcm(key, nonce, aad(pk)).encrypt(skBytes);
    writeBlob({
      v: 2,
      pk,
      kdf: { name: 'scrypt', N: CONFIG.SCRYPT.N, r: CONFIG.SCRYPT.r, p: CONFIG.SCRYPT.p },
      salt: bytesToHex(salt),
      nonce: bytesToHex(nonce),
      ct: bytesToHex(ct),
      createdAt: new Date().toISOString(),
    });
    return { pk };
  } finally {
    key.fill(0);
    skBytes.fill(0);
  }
}

// Decrypts sk, hands it to fn, and wipes the buffers whatever happens.
// Note: JavaScript BigInts and strings cannot be overwritten, so sk is
// passed as a BigInt for the shortest possible time and never stored.
export async function withSecretKey(password, fn, onProgress) {
  const blob = readBlob();
  if (!blob) throw new Error('No voting key in this browser.');
  return unlockBlob(blob, password, fn, onProgress);
}

async function unlockBlob(blob, password, fn, onProgress) {
  const { N, r, p } = blob.kdf;
  const key = await deriveKey(password, hexToBytes(blob.salt), { N, r, p, dkLen: 32 }, onProgress);
  let skBytes;
  try {
    skBytes = gcm(key, hexToBytes(blob.nonce), aad(blob.pk)).decrypt(hexToBytes(blob.ct));
  } catch {
    throw new WrongPasswordError();
  } finally {
    key.fill(0);
  }
  try {
    const sk = bytesToBigInt(skBytes);
    if (!samePublicKey(derivePublicKey(sk), blob.pk)) throw new Error('Stored key is corrupted.');
    return await fn(sk);
  } finally {
    skBytes.fill(0);
  }
}

// Backup = the encrypted blob. It is useless without the password.
export function exportBackup() {
  const blob = readBlob();
  if (!blob) throw new Error('No voting key to back up.');
  return JSON.stringify(blob);
}

// Checks the password against the backup before replacing anything.
export async function importBackup(json, password) {
  let blob;
  try {
    blob = JSON.parse(json);
  } catch {
    throw new Error('That is not a valid backup.');
  }
  if (blob?.v !== 2 || !blob.pk?.x || !blob.pk?.y || !blob.ct) throw new Error('That is not a valid backup.');
  await unlockBlob(blob, password, async () => true);
  writeBlob(blob);
  return { pk: blob.pk };
}

export function deleteIdentity() {
  localStorage.removeItem(STORAGE_KEY);
}
