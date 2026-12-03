// Shared settings for the browser app.
// Anything the backend or the circuit also depends on is marked SHARED:
// change it only after the whole team agrees.

export const CONFIG = {
  // Demo mode uses an in-browser fake server (api.mock.js) and a fake prover,
  // so the site can be clicked through before the backend and circuit exist.
  // Turn it on with ?demo in the URL or window.ZKVOTE_DEMO = true in index.html.
  DEMO: window.ZKVOTE_DEMO === true || new URLSearchParams(location.search).has('demo'),

  API_BASE: '/api',
  EMAIL_DOMAIN: 'davidson.edu',

  // Password that encrypts the private key in this browser.
  MIN_PASSWORD_LENGTH: 12,
  // scrypt cost: 2^16 is about 64 MB of RAM and well under a second on a laptop.
  SCRYPT: { N: 2 ** 16, r: 8, p: 1, dkLen: 32 },

  // SHARED (circuit owner): precompiled circuit files, served from /zk.
  CIRCUIT: { wasm: 'zk/vote.wasm', zkey: 'zk/vote_final.zkey' },
  SNARKJS_URL: 'https://cdn.jsdelivr.net/npm/snarkjs@0.7.5/build/snarkjs.min.js',

  // SHARED: index of each value inside publicSignals.
  // snarkjs puts circuit outputs first, then public inputs in the order the
  // circuit declares them: component main {public [root, pollId, choice]}.
  SIGNALS: { nullifier: 0, root: 1, pollId: 2, choice: 3 },

  // SHARED: circuit input names. They must match the signal names in vote.circom.
  INPUTS: {
    sk: 'sk',
    pathElements: 'pathElements',
    pathIndices: 'pathIndices',
    root: 'root',
    pollId: 'pollId',
    choice: 'choice',
  },
};
