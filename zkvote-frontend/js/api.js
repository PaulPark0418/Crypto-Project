// Calls to the Express backend. This file IS the API contract on the frontend
// side: every endpoint, what it sends and what it expects back.
//
// Errors: the backend answers non-2xx with JSON { error: "message", code: "CODE" }.
// Vote error codes the UI understands:
//   NULLIFIER_USED  409  this voter already voted in this poll
//   BAD_PROOF       400  proof did not verify
//   ROOT_MISMATCH   400  proof was made against a different voter list
//   BAD_BALLOT      400  { vote, salt } does not open publicSignals[ballotCommitment]
//   POLL_CLOSED     403  poll is not open

import { CONFIG } from './config.js';

export class ApiError extends Error {
  constructor(message, status, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function request(path, { method = 'GET', body, credentials = 'same-origin' } = {}) {
  const res = await fetch(CONFIG.API_BASE + path, {
    method,
    credentials,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(data.error || res.statusText, res.status, data.code);
  return data;
}

export const api = {
  // → { email, pubkey: { x, y } | null }   or 401 when not signed in
  me: () => request('/auth/me'),

  // → { ok: true }   server emails a 6-digit code
  requestCode: (email) => request('/auth/request-code', { method: 'POST', body: { email } }),

  // → { email, pubkey: { x, y } | null }   sets the session cookie
  verifyCode: (email, code) => request('/auth/verify', { method: 'POST', body: { email, code } }),

  logout: () => request('/auth/logout', { method: 'POST' }),

  // Needs session. pubkey = { x, y } (Baby Jubjub point, decimal strings).
  // → { ok: true }. 409 HAS_KEY if this email already has a different key.
  registerIdentity: (pubkey) => request('/identity', { method: 'POST', body: { pubkey } }),

  // → [{ id, title, status: 'draft'|'open'|'closed', closesAt, ballotCount, memberCount, isCreator }]
  listPolls: () => request('/polls'),

  // body: { title, description, options: string[], eligibility: 'all'|'list', emails: string[], closesAt }
  // → { id }
  createPoll: (poll) => request('/polls', { method: 'POST', body: poll }),

  // → { id, title, description, options, status, root, depth, closesAt, memberCount, ballotCount, isCreator }
  getPoll: (id) => request(`/polls/${id}`),

  // Creator only. Freezes the voter list and the Merkle root. → { root }
  openPoll: (id) => request(`/polls/${id}/open`, { method: 'POST' }),

  // Creator only. → { ok: true }
  closePoll: (id) => request(`/polls/${id}/close`, { method: 'POST' }),

  // → { root, depth, leaves: string[] }   leaves = Poseidon(pk.x, pk.y), in leaf_index order
  getTree: (id) => request(`/polls/${id}/tree`),

  // IMPORTANT: credentials 'omit'. The session cookie must never travel with
  // a ballot, or the server could link the vote to the signed-in person.
  // body: { proof, publicSignals: [merkleRoot, electionId, nullifier, ballotCommitment],
  //         ballot: { vote, salt } }  → { ok: true }
  submitVote: (id, { proof, publicSignals, ballot }) =>
    request(`/polls/${id}/vote`, { method: 'POST', body: { proof, publicSignals, ballot }, credentials: 'omit' }),

  // → { counts: number[], total, ballots: [{ nullifier, choice }] }
  getResults: (id) => request(`/polls/${id}/results`),
};
