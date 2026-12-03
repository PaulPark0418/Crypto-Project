// DEMO ONLY: a fake backend that lives in this browser's localStorage.
// It follows the same contract as api.js and runs the same checks the real
// server must run (root, pollId, choice range, nullifier not used before),
// except proof verification, because there is no circuit in the demo.
// The backend team can read it as a reference for the Express routes.

import { randomBytes } from '@noble/hashes/utils.js';
import { ApiError } from './api.js';
import { CONFIG } from './config.js';
import { computeRoot } from './crypto/merkle.js';
import { randomFieldElement } from './crypto/field.js';

const DB_KEY = 'zkvote.mockdb.v1';
const DEPTH = 10; // up to 1024 voters per poll
const S = CONFIG.SIGNALS;

const wait = (ms = 250) => new Promise((r) => setTimeout(r, ms));
const fakeKey = () => randomFieldElement(randomBytes).toString();
const inDays = (d) => new Date(Date.now() + d * 864e5).toISOString();

function seed() {
  const poll = (id, title, description, options, status, members, votes, closesAt) => {
    const leaves = Array.from({ length: members }, fakeKey);
    return {
      id, title, description, options, status, closesAt,
      creator: 'mendes@davidson.edu', eligibility: 'all', emails: [],
      members: leaves,
      root: status === 'draft' ? null : computeRoot(leaves, DEPTH).toString(),
      ballots: votes.flatMap((n, choice) => Array.from({ length: n }, () => ({ nullifier: fakeKey(), choice }))),
    };
  };
  return {
    session: null,
    users: {},
    nextId: 4,
    polls: [
      poll(1, 'Final project format for CSC 354',
        'Pick how teams present their applied-crypto projects in the last week of class.',
        ['Live demo in class', 'Recorded video + Q&A', 'Poster session'], 'open', 24, [4, 2, 3], inDays(3)),
      poll(2, 'Best late-night study spot on campus',
        'Settling the argument once and for all.',
        ['Library 24-hour room', 'Union Café', 'Chambers lounges', 'Wall Center atrium'], 'open', 40, [6, 5, 2, 4], inDays(6)),
      poll(3, 'Should Commons add a Sunday brunch station?', '',
        ['Yes', 'No', 'No opinion'], 'closed', 31, [19, 6, 3], inDays(-2)),
    ],
  };
}

function load() {
  try {
    const raw = localStorage.getItem(DB_KEY);
    if (raw) return JSON.parse(raw);
  } catch { /* fall through */ }
  const db = seed();
  save(db);
  return db;
}

function save(db) {
  try { localStorage.setItem(DB_KEY, JSON.stringify(db)); } catch { /* memory only */ }
}

let db = load();
const commit = () => save(db);

function sessionUser() {
  if (!db.session) throw new ApiError('Please sign in.', 401, 'UNAUTHENTICATED');
  return { email: db.session, pubkey: db.users[db.session]?.pubkey ?? null };
}

function findPoll(id) {
  const poll = db.polls.find((p) => p.id === Number(id));
  if (!poll) throw new ApiError('Poll not found.', 404, 'NOT_FOUND');
  return poll;
}

function membersFor(poll) {
  if (poll.eligibility === 'all') {
    return Object.values(db.users).map((u) => u.pubkey).filter(Boolean);
  }
  return poll.emails.map((e) => db.users[e]?.pubkey).filter(Boolean);
}

function summary(p, email) {
  return {
    id: p.id, title: p.title, description: p.description, options: p.options,
    status: p.status, root: p.root, depth: DEPTH, closesAt: p.closesAt,
    memberCount: p.status === 'draft' ? membersFor(p).length : p.members.length,
    ballotCount: p.ballots.length,
    isCreator: p.creator === email,
  };
}

export const mockApi = {
  async me() {
    await wait(60);
    return sessionUser();
  },

  async requestCode(email) {
    await wait();
    if (!email.toLowerCase().endsWith('@' + CONFIG.EMAIL_DOMAIN)) {
      throw new ApiError(`Use your @${CONFIG.EMAIL_DOMAIN} email.`, 400, 'BAD_EMAIL');
    }
    return { ok: true, demoCode: '123456' };
  },

  async verifyCode(email, code) {
    await wait();
    if (code !== '123456') throw new ApiError('That code is not right.', 400, 'BAD_CODE');
    db.session = email.toLowerCase();
    db.users[db.session] ??= { pubkey: null };
    commit();
    return sessionUser();
  },

  async logout() {
    db.session = null;
    commit();
    return { ok: true };
  },

  async registerIdentity(pubkey) {
    await wait();
    const me = sessionUser();
    if (me.pubkey && me.pubkey !== pubkey) {
      throw new ApiError('This account already has a voting key.', 409, 'HAS_KEY');
    }
    db.users[me.email].pubkey = pubkey;
    // DEMO SHORTCUT: add the new key to open "everyone" polls so you can try
    // voting right away. A real server freezes the list when a poll opens.
    for (const p of db.polls) {
      if (p.status === 'open' && p.eligibility === 'all' && !p.members.includes(pubkey)) {
        p.members.push(pubkey);
        p.root = computeRoot(p.members, DEPTH).toString();
      }
    }
    commit();
    return { ok: true };
  },

  async listPolls() {
    await wait(120);
    const email = db.session;
    return db.polls.slice().reverse().map((p) => summary(p, email));
  },

  async createPoll({ title, description, options, eligibility, emails, closesAt }) {
    await wait();
    const me = sessionUser();
    const p = {
      id: db.nextId++, title, description, options, status: 'draft', closesAt,
      creator: me.email, eligibility, emails: emails.map((e) => e.toLowerCase()),
      members: [], root: null, ballots: [],
    };
    db.polls.push(p);
    commit();
    return { id: p.id };
  },

  async getPoll(id) {
    await wait(100);
    return summary(findPoll(id), db.session);
  },

  async openPoll(id) {
    await wait();
    const p = findPoll(id);
    if (p.creator !== db.session) throw new ApiError('Only the creator can open this poll.', 403);
    p.members = membersFor(p);
    p.root = computeRoot(p.members, DEPTH).toString();
    p.status = 'open';
    commit();
    return { root: p.root };
  },

  async closePoll(id) {
    await wait();
    const p = findPoll(id);
    if (p.creator !== db.session) throw new ApiError('Only the creator can close this poll.', 403);
    p.status = 'closed';
    commit();
    return { ok: true };
  },

  async getTree(id) {
    await wait(150);
    const p = findPoll(id);
    return { root: p.root, depth: DEPTH, leaves: p.members };
  },

  // The checks a real server makes, in order (step 1 is skipped in the demo):
  // 1 verify proof  2 poll open  3 root  4 pollId  5 choice range  6 nullifier unused
  async submitVote(id, { publicSignals }) {
    await wait(400);
    const p = findPoll(id);
    if (p.status !== 'open') throw new ApiError('This poll is not open.', 403, 'POLL_CLOSED');
    if (publicSignals[S.root] !== p.root) {
      throw new ApiError('Proof was made for a different voter list.', 400, 'ROOT_MISMATCH');
    }
    if (publicSignals[S.pollId] !== String(p.id)) throw new ApiError('Wrong poll.', 400, 'BAD_PROOF');
    const choice = Number(publicSignals[S.choice]);
    if (!Number.isInteger(choice) || choice < 0 || choice >= p.options.length) {
      throw new ApiError('Invalid choice.', 400, 'BAD_PROOF');
    }
    const nullifier = publicSignals[S.nullifier];
    if (p.ballots.some((b) => b.nullifier === nullifier)) {
      throw new ApiError('A ballot from this voter is already counted.', 409, 'NULLIFIER_USED');
    }
    p.ballots.push({ nullifier, choice });
    commit();
    return { ok: true };
  },

  async getResults(id) {
    await wait(120);
    const p = findPoll(id);
    const counts = p.options.map((_, i) => p.ballots.filter((b) => b.choice === i).length);
    // Sorted by nullifier, NOT by arrival time: listing ballots in the order
    // they came in would let someone match "who just voted" to a row.
    const ballots = p.ballots.slice().sort((a, b) => (BigInt(a.nullifier) < BigInt(b.nullifier) ? -1 : 1));
    return { counts, total: p.ballots.length, ballots };
  },

  // Demo helper: start over.
  reset() {
    db = seed();
    commit();
  },
};
