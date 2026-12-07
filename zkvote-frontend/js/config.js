// Shared settings for the browser app.
// Anything the backend or the circuit also depends on is marked SHARED:
// change it only after the whole team agrees.

export const CONFIG = {
  API_BASE: '/api',
  EMAIL_DOMAIN: 'davidson.edu',

  // SHARED (circuit): Voting(10, 10) accepts votes 0..9, so up to 10 choices.
  MAX_OPTIONS: 10,

  // Password that encrypts the private key in this browser.
  MIN_PASSWORD_LENGTH: 12,
  // scrypt cost: 2^16 is about 64 MB of RAM and well under a second on a laptop.
  SCRYPT: { N: 2 ** 16, r: 8, p: 1, dkLen: 32 },

  // SHARED (circuit): files produced by `npm run zk:setup`, served by Express at /zk.
  CIRCUIT: { wasm: 'zk/Voting.wasm', zkey: 'zk/Voting_final.zkey' },
  SNARKJS_URL: 'https://cdn.jsdelivr.net/npm/snarkjs@0.7.5/build/snarkjs.min.js',

  // SHARED: index of each value inside publicSignals.
  // Voting.circom has no outputs; its public inputs are declared as
  // component main {public [merkleRoot, electionId, nullifier, ballotCommitment]}.
  SIGNALS: { merkleRoot: 0, electionId: 1, nullifier: 2, ballotCommitment: 3 },

  // SHARED: circuit input names. They must match the signal names in Voting.circom.
  INPUTS: {
    merkleRoot: 'merkleRoot',
    electionId: 'electionId',
    nullifier: 'nullifier',
    ballotCommitment: 'ballotCommitment',
    privateKey: 'privateKey',
    merklePathElements: 'merklePathElements',
    merklePathIndices: 'merklePathIndices',
    vote: 'vote',
    ballotSalt: 'ballotSalt',
  },
};
