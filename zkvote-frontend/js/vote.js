// The whole voting flow, from the browser's side.
//
//   1. Download every leaf of the poll's tree (not just "my path", which would
//      tell the server who is about to vote) and find my leaf Poseidon(pk.x, pk.y).
//   2. Rebuild the root locally and check it matches the server's root.
//   3. Pick a random ballot salt and compute
//         ballotCommitment = Poseidon(vote, ballotSalt, electionId)
//   4. Unlock sk, compute nullifier = Poseidon(sk, electionId), prove.
//   5. Submit proof + publicSignals + the opened ballot { vote, salt }, with NO cookies.
//      The server recomputes the commitment from { vote, salt } and checks it
//      matches publicSignals[ballotCommitment] (design choice A).

import { randomBytes } from '@noble/hashes/utils.js';
import { poseidon2, poseidon3 } from 'poseidon-lite';
import { CONFIG } from './config.js';
import { api } from './api.js';
import { getPublicKey, withSecretKey } from './crypto/keystore.js';
import { leafOf } from './crypto/babyjub.js';
import { merkleProof } from './crypto/merkle.js';
import { proveVote } from './crypto/prover.js';
import { randomFieldElement } from './crypto/field.js';

export class NotEligibleError extends Error {
  constructor() { super('Your voting key is not on the voter list for this poll.'); }
}

const VOTED_KEY = 'zkvote.voted.v1';

// Remembers locally which polls this browser voted in (for the UI only;
// the server enforces one vote per person through the nullifier).
export function votedReceipt(pollId) {
  try {
    return JSON.parse(localStorage.getItem(VOTED_KEY) || '{}')[pollId] ?? null;
  } catch {
    return null;
  }
}

function forgetVote(pollId) {
  try {
    const all = JSON.parse(localStorage.getItem(VOTED_KEY) || '{}');
    delete all[pollId];
    localStorage.setItem(VOTED_KEY, JSON.stringify(all));
  } catch { /* storage unavailable */ }
}

// The local note is keyed only by poll number, and numbers can repeat (for
// example after the database is reset). So a note only counts if its receipt
// code (nullifier) is really in this poll's public ballot log; otherwise it
// belongs to an older poll with the same number and is deleted.
export async function checkedReceipt(api, poll) {
  const receipt = votedReceipt(poll.id);
  if (!receipt) return null;
  if (poll.status === 'draft' || poll.ballotCount === 0) {
    forgetVote(poll.id);
    return null;
  }
  try {
    const { ballots } = await api.getResults(poll.id);
    if (ballots.some((b) => b.nullifier === receipt.nullifier)) return receipt;
    forgetVote(poll.id);
    return null;
  } catch {
    return receipt; // network trouble: keep the note, the server still blocks double votes
  }
}

function rememberVote(pollId, nullifier) {
  try {
    const all = JSON.parse(localStorage.getItem(VOTED_KEY) || '{}');
    all[pollId] = { nullifier, at: new Date().toISOString() };
    localStorage.setItem(VOTED_KEY, JSON.stringify(all));
  } catch { /* storage unavailable: the server still blocks a second vote */ }
}

// onStage(name) is called with: 'tree', 'unlock', 'prove', 'submit'.
export async function castVote({ poll, choice, password }, onStage = () => {}) {
  const S = CONFIG.SIGNALS;
  const I = CONFIG.INPUTS;
  const pk = getPublicKey();
  if (!pk) throw new Error('No voting key in this browser.');
  if (!Number.isInteger(choice) || choice < 0 || choice >= Math.min(poll.options.length, CONFIG.MAX_OPTIONS)) {
    throw new Error('Invalid choice.');
  }

  onStage('tree');
  const tree = await api.getTree(poll.id);
  const leaves = tree.leaves.map(BigInt);
  const myLeaf = leafOf(pk);
  const index = leaves.findIndex((leaf) => leaf === myLeaf);
  if (index < 0) throw new NotEligibleError();
  const { root, pathElements, pathIndices } = merkleProof(leaves, index, tree.depth);
  if (root.toString() !== String(tree.root)) {
    // Either the hash settings differ between frontend and backend, or the
    // server sent a voter list that does not match the root it committed to.
    throw new Error('The voter list does not match this poll’s published root.');
  }

  const electionId = BigInt(poll.id);
  const vote = BigInt(choice);
  const ballotSalt = randomFieldElement(randomBytes);
  const ballotCommitment = poseidon3([vote, ballotSalt, electionId]);

  onStage('unlock');
  const { proof, publicSignals } = await withSecretKey(password, (sk) => {
    onStage('prove');
    const nullifier = poseidon2([sk, electionId]);
    return proveVote({
      [I.merkleRoot]: root.toString(),
      [I.electionId]: electionId.toString(),
      [I.nullifier]: nullifier.toString(),
      [I.ballotCommitment]: ballotCommitment.toString(),
      [I.privateKey]: sk.toString(),
      [I.merklePathElements]: pathElements.map(String),
      [I.merklePathIndices]: pathIndices,
      [I.vote]: vote.toString(),
      [I.ballotSalt]: ballotSalt.toString(),
    });
  });

  // Catch signal-order mistakes here instead of as a vague server error.
  if (
    publicSignals[S.merkleRoot] !== root.toString() ||
    publicSignals[S.electionId] !== electionId.toString() ||
    publicSignals[S.ballotCommitment] !== ballotCommitment.toString()
  ) {
    throw new Error('Public signals are not in the expected order. Check CONFIG.SIGNALS.');
  }

  onStage('submit');
  const result = await api.submitVote(poll.id, {
    proof,
    publicSignals,
    ballot: { vote: vote.toString(), salt: ballotSalt.toString() },
  });
  const nullifier = publicSignals[S.nullifier];
  rememberVote(poll.id, nullifier);
  return { ...result, nullifier };
}
