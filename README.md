# Wildcat ZeroPoll

Anonymous, one-person-one-vote polls for Davidson. One Express server serves
the website, the circuit files and the API; votes are Groth16 proofs from
`circuits/Voting.circom`, made in the voter's browser.

## Run it

The data lives in **MySQL**. The server reads its address from `MYSQL_URL`
(format `mysql://user:password@host:3306/database`) and creates the tables itself.
Locally you can use your own MySQL, or Railway's MySQL through its **public** URL
(MySQL service → Variables → `MYSQL_PUBLIC_URL`; this is the live data, so be careful).
With the public URL, also set `MYSQL_ALLOW_PUBLIC_KEY_RETRIEVAL=true` (MySQL 8 login over a non-TLS link;
only do this on a network you trust). On Railway itself (`*.railway.internal`) this is automatic.

```bash
npm install                 # first time (also refreshes package-lock.json)
export MYSQL_URL='mysql://...'   # Windows PowerShell: $env:MYSQL_URL='mysql://...'
npm run zk:compile          # once per circuit change: needs the circom 2 compiler
npm run zk:setup            # once per circuit change: makes Voting_final.zkey + verification_key.json
npm run test:compat         # browser crypto == circuit/backend crypto
npm start                   # http://localhost:3000
npm run test:e2e            # 2nd terminal, same MYSQL_URL: real proofs, tamper, double vote, late sign-up
```

Locally, sign-in codes are printed in the server console. Online, they are emailed through Brevo (below).
Several voters on one computer: use a different browser or private window for each.

If you change `Voting.circom`: install the circom 2 binary, run `npm run zk:compile`,
then `npm run zk:setup` again, and commit the new `build/` files.

## Deploy to Railway

Railway builds the GitHub repo with `npm install` and runs `npm start`.

**Before the first deploy**
1. `build/Voting_js/Voting.wasm`, `build/Voting_final.zkey` and `build/verification_key.json` must be committed
   (made by `npm run zk:compile` + `npm run zk:setup`). The server does not run the setup.
2. Brevo (free, 300 emails/day): sign up at brevo.com, add and verify a **sender** email under
   Senders, then create an **API key** under SMTP & API → API Keys. Never commit the key.

**In Railway**
1. New Project → Deploy from GitHub repo → pick this repo (and branch).
2. In the project: **+ Create → Database → MySQL**. Railway runs it as its own service with its
   own volume; its **Data** tab shows the tables and rows.
3. App service → **Variables**:

| Variable | Value |
|---|---|
| `MYSQL_URL` | `${{MySQL.MYSQL_URL}}` (a reference to the MySQL service; uses the private network) |
| `BREVO_API_KEY` | the Brevo API key |
| `MAIL_FROM` | the sender email you verified in Brevo |

4. Service → Settings → Networking → **Generate Domain**. Open it; `/api/health` should show
   `{"ok":true,"zk":true,"email":true}`.

Why Brevo and not Gmail: Railway blocks SMTP (ports 25/465/587) on Free, Trial and Hobby plans, so
email must go through an HTTPS API.



| Step | Where | What |
|---|---|---|
| Register | browser → `POST /api/identity` | browser makes `sk`, sends only `pk = sk·Base8` (Baby Jubjub) |
| Open poll | server | puts eligible keys in the tree, leaf = `Poseidon(pk.x, pk.y)`, computes the Merkle root |
| Late sign-up | server, on `POST /api/identity` | appends the new key to every open poll it is eligible for, saves the new root; all roots are kept in `election_roots` |
| Get list | `GET /api/polls/:id/tree` | browser downloads **all** leaves, rebuilds the root, finds its path |
| Prove | browser | `nullifier = Poseidon(sk, electionId)`, `ballotCommitment = Poseidon(vote, salt, electionId)`, Groth16 proof |
| Submit | `POST /api/polls/:id/vote`, **no cookie** | `{ proof, publicSignals, ballot: { vote, salt } }` |
| Check | server | verify proof → poll open → electionId → root is one of this poll's roots → `Poseidon(vote, salt, electionId) == ballotCommitment` → nullifier unused |

`publicSignals = [merkleRoot, electionId, nullifier, ballotCommitment]` (the circuit's public inputs, in order).

## Shared rules (must match everywhere)

| Rule | Value | Lives in |
|---|---|---|
| Public key | Baby Jubjub, `sk·Base8`, `1 ≤ sk < subOrder` | circuit `BabyPbk`, `zkvote-frontend/js/crypto/babyjub.js` |
| Merkle leaf | `Poseidon(pk.x, pk.y)` | circuit, `babyjub.js`, `backend/poseidon-merkle.mjs` |
| Tree | depth 10, empty leaf 0, parent `Poseidon(left, right)`, pathIndices 0 = left | circuit, `merkle.js`, `poseidon-merkle.mjs` |
| Nullifier | `Poseidon(sk, electionId)` | circuit, `vote.js` |
| Commitment | `Poseidon(vote, salt, electionId)` | circuit, `vote.js`, `server.mjs` |
| Choices | 2–10 (`Voting(10, 10)` accepts votes 0..9) | circuit, `config.js MAX_OPTIONS`, `server.mjs MAX_OPTIONS` |
| Poll id | integer (it is the circuit's `electionId`) | `database.mjs`, `server.mjs` |
| API | routes, bodies and error codes | `zkvote-frontend/js/api.js` |

## What changed when the parts were merged (design A: ballot commitment)

### Circuit
- `Voting.circom` is the source of truth for keys, leaves and signals.
- Choice limit raised from 4 to 10: the vote check is now `Num2Bits(4)` + `LessThan(4)` against a
  new template parameter `MAX_CHOICES` (`Voting(10, 10)`). **Needs `npm run zk:compile` and a new
  `npm run zk:setup`**; old keys will not verify new proofs.

### Frontend (`zkvote-frontend/`)
| File | Change |
|---|---|
| `js/crypto/babyjub.js` | **New.** Derives `pk = sk·Base8` like `BabyPbk`; `leafOf(pk) = Poseidon(x, y)` |
| `js/crypto/field.js` | Private keys drawn below the Baby Jubjub subgroup order; `fingerprint` accepts `{x, y}` |
| `js/crypto/keystore.js` | Stores `pk` as `{x, y}`; storage key `zkvote.identity.v2` (old prototype keys ignored) |
| `js/vote.js` | Finds its leaf `Poseidon(x, y)`; computes nullifier + commitment; sends `ballot: {vote, salt}` |
| `js/config.js` | Circuit's input names and signal order; `/zk/Voting.wasm`, `/zk/Voting_final.zkey`; `MAX_OPTIONS = 4` |
| `js/crypto/prover.js` | Real Groth16 prover only (demo prover removed) |
| `js/api.js` | The only API client. `pubkey` is `{x, y}`; vote body adds `ballot`; new `BAD_BALLOT` error |
| `js/api.mock.js`, `js/api-client.js` | **Removed** with demo mode (fake server, `?demo`, demo bar) |
| `js/views.js` | Choice limit from `MAX_OPTIONS`; key comparisons use `{x, y}` |
| `index.html` | Import map adds `@noble/curves` |
| `package.json` | **New.** Marks the folder as ES modules so Node can import the shared crypto files |

### Backend (`backend/`)
| File | Change |
|---|---|
| `server.mjs` | Rewritten to the frontend's API: email-code sign-in with HttpOnly session cookie, key registration, polls (create/list/open/close), tree, vote, results. Serves the website and `/zk/` files. Checks the ballot commitment (design A). Paths are relative to the file. Votes return `ZK_NOT_READY` instead of crashing when the verification key is missing. Sign-in codes go only to the server console |
| `database.mjs` | New `users`, `login_codes`, `sessions`; `elections` gains description, options, creator, eligibility, closes_at, status `draft/open/closed`, and an **INTEGER** id; `voters` stores `pk_x, pk_y, leaf, leaf_index`; `ballots` stores `nullifier, vote, ballot_commitment` (no user, no time). **Delete any old `backend/voting.db`.** |
| `poseidon-merkle.mjs` | No change (used for the root at poll opening) |
| `tests/test-compat.mjs` | **New.** Browser crypto vs circomlibjs, checked against `build/voting-input.json` |
| `tests/test-e2e.mjs` | **New.** Real proof against the running server: tamper → `BAD_BALLOT`, vote → 201, again → `NULLIFIER_USED`. Signs in by writing a known code into the database |
| `merkle.mjs` | **Removed** (old class "FeedbackAuthorized" CLI, unused) |

### Project root
| File | Change |
|---|---|
| `package.json` | Adds express, better-sqlite3, @noble/*, poseidon-lite; removes circom 1 (`circom@0.5`, cannot compile `pragma circom 2.1.6`), `starkjs`, `commander`, `ffjavascript`; adds npm scripts |
| `scripts/zk-setup.mjs` | **New.** Cross-platform Groth16 setup (2^14 powers of tau; the circuit has 10,973 constraints) |
| `.gitignore` | **New.** node_modules, the database, setup intermediates |
| `Scripts/*.sql` | **Removed** (Senate-votes SQL from another assignment) |

## Change: MySQL and late sign-ups

| File | Change |
|---|---|
| `backend/database.mjs` | SQLite (`better-sqlite3`) → MySQL (`mysql2`). Same tables in MySQL syntax, plus **`election_roots`** (every root a poll's tree has had). Exports `q`, `one`, `tx`, `initDatabase`, `isDuplicate` |
| `backend/server.mjs` | Every query is now `await`ed; handlers are wrapped so errors become JSON 500s. New `syncVoters`: on open **and** whenever someone registers a key, eligible keys missing from an open poll are appended and a new root is saved. Votes accept any root in `election_roots`. Duplicate checks use MySQL's `ER_DUP_ENTRY` |
| `backend/tests/test-e2e.mjs` | Two voters: Bob registers after the poll opened and still votes; Alice's proof made before Bob joined (older root) is still accepted |
| `zkvote-frontend/js/views.js` | Texts no longer say the list is locked |
| `package.json` | `better-sqlite3` → `mysql2` |

## Known limits (say these in the presentation)

- The server knows who registered (email ↔ public key) but cannot link a key to a nullifier.
- Network metadata (IP, timing) is not hidden; the server does not log IPs with ballots.
- Tiny polls give weak anonymity.
- The voter list grows while a poll is open. A ballot proven against an older root shows the voter
  was among the first people on the list, and someone voting right after joining is easier to guess
  from timing. The browser always proves against the newest root to keep this small.
- `ballots.ballot_id` is auto-numbered, so the database (not the public results) keeps arrival order.
  Someone with access to the database and Railway's request logs could try to match ballots to sign-ins by time.
- The browser trusts the site's JavaScript.
- Groth16 setup was done by one person; its random values must be trusted.
- JavaScript BigInts cannot be wiped from memory; `sk` lives as one only while proving.
