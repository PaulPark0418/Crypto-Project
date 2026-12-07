# Wildcat ZeroPoll: frontend

Plain HTML, CSS and ES modules, no build step. The Express server in `../backend`
serves this folder. See the root `README.md` for setup and the shared rules.

## Run it

```bash
npm start                           # from the project root: http://localhost:3000
```

The pages need the backend: opening `index.html` on its own will not work.

## Files

| File | What it does |
|---|---|
| `js/config.js` | Settings. **SHARED** values must match the circuit and the backend |
| `js/crypto/babyjub.js` | `pk = sk·Base8` (Baby Jubjub, like the circuit's `BabyPbk`); `leafOf(pk) = Poseidon(x, y)` |
| `js/crypto/keystore.js` | Makes `sk`, encrypts it with AES-256-GCM (key from the password via scrypt), unlocks it only to prove |
| `js/crypto/merkle.js` | Poseidon Merkle tree: root and path. Same tree as `backend/poseidon-merkle.mjs` |
| `js/crypto/prover.js`, `prover.worker.js` | `snarkjs.groth16.fullProve` in a Web Worker |
| `js/vote.js` | Whole vote: tree → leaf → root check → nullifier + commitment → proof → submit without cookies |
| `js/api.js` | Every backend endpoint. **This file is the API contract** |
| `js/views.js`, `js/main.js`, `js/ui.js` | Pages and routing (`#home`, `#poll-3`, `#results-3`, …) |
| `package.json` | Only marks this folder as ES modules for Node; browsers ignore it |

## Circuit inputs built in `vote.js`

```
public:  merkleRoot, electionId, nullifier = Poseidon(sk, electionId),
         ballotCommitment = Poseidon(vote, ballotSalt, electionId)
private: privateKey, merklePathElements[10], merklePathIndices[10], vote, ballotSalt
```

`publicSignals = [merkleRoot, electionId, nullifier, ballotCommitment]`. The vote request also
carries `ballot: { vote, salt }`, and the server checks it opens `ballotCommitment`.
