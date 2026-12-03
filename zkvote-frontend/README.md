# QuietBallot: frontend

Anonymous one-person-one-vote polls for Davidson. Plain HTML, CSS and ES modules, with no build step.
Express serves this folder as static files.

## Run it

```bash
# demo: fake server + fake proofs, no backend needed
python3 -m http.server 8080        # then open http://localhost:8080/?demo

# real: from the backend
app.use(express.static('frontend'))
```

The sign-in code in demo mode is `123456`. **Reset demo** in the top bar starts over.

## Files

| File | What it does |
|---|---|
| `js/config.js` | Settings. Everything marked **SHARED** must match the backend and the circuit. |
| `js/crypto/keystore.js` | Makes `sk`, computes `pk = Poseidon(sk)`, and encrypts `sk` with AES-256-GCM. The key comes from the password via scrypt. Buffers are zeroed after use. |
| `js/crypto/merkle.js` | Poseidon Merkle tree: root and path. The backend can import this same file in Node. |
| `js/crypto/prover.js`, `prover.worker.js` | Runs `snarkjs.groth16.fullProve` in a Web Worker. |
| `js/vote.js` | The full voting flow: fetch the tree, find my leaf, check the root, unlock, prove, submit. |
| `js/api.js` | Every backend endpoint. **This file is the API contract.** |
| `js/api.mock.js` | Demo backend in localStorage. It runs the same checks the real server must run, so use it as a reference. |
| `js/views.js`, `js/main.js`, `js/ui.js` | Pages and routing (`#home`, `#poll-3`, `#results-3`, …). |

## What the backend must match

- The endpoints and response shapes are listed in `js/api.js`.
- `POST /api/polls/:id/vote` arrives **without cookies**. Don't require a session on it, and don't log IPs next to ballots.
- Vote checks, in order:
  1. `groth16.verify(vkey, publicSignals, proof)`
  2. The poll is open.
  3. `root` equals the root frozen when the poll opened.
  4. `pollId` matches.
  5. `choice` is less than the number of options.
  6. The nullifier is unused: insert it with `UNIQUE(poll_id, nullifier)`, inside a transaction.

  Error codes: `NULLIFIER_USED`, `BAD_PROOF`, `ROOT_MISMATCH`, `POLL_CLOSED`.
- `GET /results` must **not** list ballots in arrival order. Sort them by nullifier.
- Poll ids are integers, because they go into the circuit as a field element.
- `GET /tree` returns **all** leaves (`pk` strings in `leaf_index` order). Never offer a "path for my pk" endpoint: that request alone would reveal who is about to vote.

## What the circuit must match (`vote.circom`)

```
private: sk, pathElements[DEPTH], pathIndices[DEPTH]
public:  root, pollId, choice          component main {public [root, pollId, choice]}
output:  nullifier = Poseidon(sk, pollId)
checks:  Poseidon(sk) is a leaf under root (parent = Poseidon(left, right), pathIndices 0 = left)
         choice is used in a constraint (e.g. choice * choice) so it is bound to the proof
```

`publicSignals` order is then `[nullifier, root, pollId, choice]`. If yours differs, change `CONFIG.SIGNALS`.
Put `vote.wasm` and `vote_final.zkey` in `frontend/zk/`.

Use a Poseidon implementation that matches circomlib (`poseidon-lite` or `circomlibjs`) everywhere. A mismatch shows up as "The voter list does not match this poll's published root."

## Security notes for the presentation

- `sk` is decrypted only inside `withSecretKey()`. The byte buffers are zeroed afterwards, but JavaScript BigInts and strings cannot be wiped, so `sk` lives in memory only briefly.
- The server knows who registered. It cannot link a pk to a nullifier.
- It does not hide network metadata: the IP address and the timing of a vote.
- The browser trusts the site's JavaScript. A malicious server could ship code that leaks `sk`.
