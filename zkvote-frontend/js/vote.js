// The whole voting flow, from the browser's side.
//
//   1. Download every leaf of the poll's tree (not just "my path", which would
//      tell the server who is about to vote) and find my pk among them.
//   2. Rebuild the root locally and check it matches the server's root.
//   3. Unlock sk with the password, build the circuit input, prove.
//   4. Submit proof + publicSignals with NO cookies (api.submitVote).

import { CONFIG } from './config.js';
import { api } from './api-client.js';
import { getPublicKey, withSecretKey } from './crypto/keystore.js';
import { merkleProof } from './crypto/merkle.js';
import { proveVote } from './crypto/prover.js';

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

  onStage('tree');
  const tree = await api.getTree(poll.id);
  const leaves = tree.leaves.map(BigInt);
  const index = leaves.findIndex((leaf) => leaf === BigInt(pk));
  if (index < 0) throw new NotEligibleError();
  const { root, pathElements, pathIndices } = merkleProof(leaves, index, tree.depth);
  if (root.toString() !== String(tree.root)) {
    // Either the hash settings differ between frontend and backend, or the
    // server sent a voter list that does not match the root it committed to.
    throw new Error('The voter list does not match this poll’s published root.');
  }

  onStage('unlock');
  const { proof, publicSignals } = await withSecretKey(password, (sk) => {
    onStage('prove');
    return proveVote({
      [I.sk]: sk.toString(),
      [I.pathElements]: pathElements.map(String),
      [I.pathIndices]: pathIndices,
      [I.root]: root.toString(),
      [I.pollId]: String(poll.id),
      [I.choice]: String(choice),
    });
  });

  // Catch signal-order mistakes here instead of as a vague server error.
  if (publicSignals[S.root] !== root.toString() || publicSignals[S.choice] !== String(choice)) {
    throw new Error('Public signals are not in the expected order. Check CONFIG.SIGNALS.');
  }

  onStage('submit');
  const result = await api.submitVote(poll.id, { proof, publicSignals });
  const nullifier = publicSignals[S.nullifier];
  rememberVote(poll.id, nullifier);
  return { ...result, nullifier };
}
