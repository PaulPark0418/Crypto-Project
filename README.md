# Wildcat ZeroPoll

Anonymous, one-person-one-vote polls for Davidson College.

Anyone with an `@davidson.edu` email can create a poll and vote in one. The server checks that
every ballot comes from an eligible person who has not voted yet, **without ever learning who cast
which ballot**. This works with a zero-knowledge proof that the voter's browser makes on its own.

Live site: <https://crypto-project-production.up.railway.app>
Course: CSC 354 Applied Cryptography, Davidson College

## What a voter sees

1. **Sign in** with a Davidson email and a 6-digit code sent to that inbox.
2. **Set up a voting key** with a password (12+ characters). This happens once per account.
3. **Create a poll** (2 to 10 choices, open to everyone or to a list of emails), or **vote** in an open one.
4. **Check the results**: a count per choice and a public log of ballots. Each voter can find their own
   receipt code in the log; nobody else knows which code is theirs.

The cryptography stays out of sight: voting is a password and one button.

## How it works

### 1. A key that never leaves the browser
The browser picks a random secret key `sk` and computes the public key `pk = sk·G` on the
Baby Jubjub curve. Only `pk` is sent to the server, tied to the email. `sk` is encrypted with the
user's password (scrypt → AES-256-GCM) and kept in the browser's localStorage. It is decrypted
only while a proof is being made, and the buffers are overwritten with zeros right after.

### 2. The voter list is a Merkle tree
When a poll opens, the server puts the public key of every eligible person into a Poseidon
Merkle tree (depth 10, up to 1,024 voters) and publishes its **root**: one number that stands for
the whole list. If someone eligible sets up a key while the poll is open, their key is added and a
new root is published. Keys are never removed, so every earlier root is still valid.

### 3. The browser proves it may vote
To vote, the browser downloads the whole list, finds its own leaf and the path to the root, and
makes a Groth16 proof with the circuit `circuits/Voting.circom`. The proof says:

> "I know the secret key of one of the public keys in this list. This nullifier comes from that key
> and this poll. My vote is a valid choice and matches this sealed commitment."

It does **not** say which key. The values the proof makes public are:

| Public signal | Meaning |
|---|---|
| `merkleRoot` | the voter list the proof was made against |
| `electionId` | the poll |
| `nullifier = Poseidon(sk, electionId)` | a one-time code: the same person in the same poll always gets the same one |
| `ballotCommitment = Poseidon(vote, salt, electionId)` | the sealed vote, so the vote cannot be swapped after the proof is made |

### 4. The server checks and counts
The ballot `{proof, publicSignals, ballot: {vote, salt}}` is sent **without the login cookie**, so
the server cannot tell which account sent it. The server then checks, in order:

1. the Groth16 proof is valid,
2. the poll is open and the proof is for this poll,
3. the root is one of this poll's roots,
4. `Poseidon(vote, salt, electionId)` equals the commitment in the proof,
5. the nullifier has not been used in this poll.

The nullifier and the ballot are then saved in one transaction. A second vote by the same person
has the same nullifier and is refused by a `UNIQUE` constraint.

## Who knows what

| | Knows | Never learns |
|---|---|---|
| **Server and database** | each email and its public key; which keys are on each poll's list; every ballot's choice and nullifier | the secret key or password; which public key cast which ballot |
| **Voter's browser** | the secret key (encrypted at rest), its own receipt code | other voters' secrets |
| **Anyone viewing results** | counts per choice and the list of nullifiers | who any nullifier belongs to |

## What it protects against

| Attempt | Stopped by | Server answer |
|---|---|---|
| Voting twice | same nullifier → `UNIQUE(election_id, nullifier)` | `409 NULLIFIER_USED` |
| Voting without being on the list | no Merkle path to the root → no valid proof | — |
| Voting with someone else's public key | needs their secret key → no valid proof | — |
| Changing the vote after the proof | commitment recomputed by the server | `400 BAD_BALLOT` |
| Changing the commitment too | public signals no longer match the proof | `400 BAD_PROOF` |
| Reusing a proof from another poll | `electionId` inside the proof, nullifier and commitment | `400 BAD_PROOF` |
| A proof against a made-up list | root must be one of the poll's roots | `400 ROOT_MISMATCH` |
| A choice out of range (e.g. 10, or p−1) | `Num2Bits` + `LessThan` in the circuit, range check on the server | — / `400 BAD_BALLOT` |
| Stealing the browser's storage | secret key is encrypted with scrypt + AES-256-GCM | — |
| Guessing a sign-in code | 10-minute expiry, 5 attempts, 60 s resend limit, constant-time compare | `400 BAD_CODE` |

## Project layout

```
circuits/Voting.circom      the voting circuit (the rules a ballot must satisfy)
scripts/zk-setup.mjs        Groth16 trusted setup
build/                      compiled circuit: Voting.wasm, Voting_final.zkey, verification_key.json
zkvote-frontend/            the website (runs in the voter's browser)
  js/main.js, views.js      routing and the screens
  js/api.js                 the only file that talks to the server
  js/vote.js                one vote, end to end
  js/config.js              shared settings (limits, circuit paths, signal order)
  js/crypto/                field.js, babyjub.js, keystore.js, merkle.js, prover.js (+ worker)
backend/
  server.mjs                Express: website, API, proof verification, voter-list updates
  database.mjs              MySQL connection and tables
  poseidon-merkle.mjs       Poseidon Merkle tree used when a poll's list is built
  tests/                    crypto compatibility, circuit, and end-to-end tests
```

## Shared rules

These must be identical in the circuit, the browser and the server.

| Rule | Value |
|---|---|
| Public key | Baby Jubjub, `pk = sk·Base8`, `1 ≤ sk < subgroup order` |
| Merkle leaf | `Poseidon(pk.x, pk.y)` |
| Tree | depth 10, empty leaf 0, parent `Poseidon(left, right)`, path index 0 = left |
| Nullifier | `Poseidon(sk, electionId)` |
| Commitment | `Poseidon(vote, salt, electionId)` |
| Choices | 2 to 10 (`Voting(10, 10)` accepts votes 0..9) |
| Poll id | an integer; it is the circuit's `electionId` |
| Public signals | `[merkleRoot, electionId, nullifier, ballotCommitment]`, in this order |

## Data

All data is in MySQL. No table links a ballot to a person.

| Table | Holds |
|---|---|
| `users` | email, public key |
| `login_codes`, `sessions` | hashes of sign-in codes and session tokens (never the raw values) |
| `elections` | polls: question, choices, eligibility, closing time, current root, status |
| `voters` | each poll's Merkle leaves |
| `election_roots` | every root each poll's list has had |
| `nullifiers` | used nullifiers, unique per poll |
| `ballots` | nullifier, vote, commitment: no user, no public key, no time |

## Run it locally

Needs Node 22 and a MySQL database. The server reads the database address from `MYSQL_URL`
(`mysql://user:password@host:3306/database`) and creates the tables itself.

```bash
npm install
export MYSQL_URL='mysql://...'      # Windows PowerShell: $env:MYSQL_URL='mysql://...'
npm start                           # http://localhost:3000
```

Without Brevo settings, sign-in codes are printed in the server console. To try several voters on
one computer, use a different browser or a private window for each.

To use Railway's MySQL from your computer, take `MYSQL_PUBLIC_URL` from the MySQL service and also set
`MYSQL_ALLOW_PUBLIC_KEY_RETRIEVAL=true` (MySQL 8 login over a link without TLS; only on a network you trust).

### Changing the circuit
Install the circom 2 compiler, then run `npm run zk:compile` and `npm run zk:setup`, and commit the
new files in `build/`. Old keys do not verify proofs from a changed circuit.

## Tests

| Command | Checks |
|---|---|
| `npm run test:merkle` | the Merkle tree implementation |
| `npm run test:compat` | browser crypto gives the same keys, leaves, nullifiers and commitments as circomlibjs |
| `npm run test:witness` | a valid input satisfies the circuit |
| `npm run test:invalid` | invalid inputs (vote 10, vote p−1) are rejected |
| `npm run test:e2e` | against a running server (same `MYSQL_URL`), with real proofs: a tampered ballot is refused, a vote counts, a second vote is refused, a person who signs up after the poll opened can vote, and a proof made against an older root is accepted |

## Deploy to Railway

1. Commit `build/Voting_js/Voting.wasm`, `build/Voting_final.zkey` and `build/verification_key.json`.
   The server does not run the trusted setup.
2. Railway: **New Project → Deploy from GitHub repo**, then **+ Create → Database → MySQL**.
3. App service → **Variables**:

| Variable | Value |
|---|---|
| `MYSQL_URL` | `${{MySQL.MYSQL_URL}}` (Railway's private network) |
| `BREVO_API_KEY` | API key from Brevo (SMTP & API → API Keys). Never commit it |
| `MAIL_FROM` | a sender email verified in Brevo |

4. **Settings → Networking → Generate Domain**. `/api/health` should return
   `{"ok":true,"zk":true,"email":true}`.

Email goes through Brevo's HTTPS API because Railway blocks SMTP ports on Free, Trial and Hobby plans.

## Known limits

- The server knows who registered (email ↔ public key), though not which ballot a key cast.
- Small polls give weak anonymity: with 3 voters, a ballot is only hidden among 3 people.
- Network metadata (IP address, timing) is not hidden. Someone with the server's request logs could
  try to match a ballot to a recent sign-in by time; the database also keeps ballots in arrival order.
- The voter list can grow while a poll is open. A proof against an older root shows the voter was
  among the people on the list at that time. The browser always uses the newest root.
- The server sees each vote in plain text (just not whose it is), so it can see a running tally.
- The browser trusts the JavaScript the site sends.
- The Groth16 trusted setup was done by one person; a real deployment would use a multi-party ceremony.
- JavaScript BigInts cannot be wiped from memory, so `sk` exists as one only for the few seconds of proving.
- A lost key cannot be recovered without its backup, and an account cannot register a second key.

## Built with

Circom 2 and circomlib (Poseidon, Baby Jubjub, comparators) · snarkjs (Groth16) ·
Noble (curves, ciphers, hashes) · poseidon-lite · Node.js 22 and Express · MySQL (mysql2) ·
Railway · Brevo
