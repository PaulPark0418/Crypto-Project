// SQLite schema for Wildcat ZeroPoll.
//
// Anonymity rule: no table links a ballot to a user. `users` knows who
// registered which public key; `ballots` only knows nullifiers and votes.
// The only way to connect a public key to a nullifier is the private key,
// which never reaches the server.
//
// NOTE: this schema changed (election_id is now an INTEGER, new tables).
// Delete any old backend/voting.db before starting the server.

import Database from 'better-sqlite3'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
// On Railway, keep the database on the attached volume so it survives redeploys.
const DB_PATH = process.env.DB_PATH
    || (process.env.RAILWAY_VOLUME_MOUNT_PATH && path.join(process.env.RAILWAY_VOLUME_MOUNT_PATH, 'voting.db'))
    || path.join(__dirname, 'voting.db')

// Create or open the persistent database (survives server restarts)
const db = new Database(DB_PATH)
console.log(`Database: ${DB_PATH}`)

db.pragma('journal_mode = WAL')
db.pragma('foreign_keys = ON')

// People who signed in with a Davidson email, and their one public key.
// pk_x, pk_y = Baby Jubjub point (decimal strings), NULL until registered.
db.exec(`
    CREATE TABLE IF NOT EXISTS users (
        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL UNIQUE,
        pk_x TEXT,
        pk_y TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),

        UNIQUE(pk_x, pk_y)
    )
`)

// One pending sign-in code per email (only its hash is stored)
db.exec(`
    CREATE TABLE IF NOT EXISTS login_codes (
        email TEXT PRIMARY KEY,
        code_hash TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0
    )
`)

// Signed-in sessions (only the hash of the cookie token is stored)
db.exec(`
    CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,

        FOREIGN KEY (user_id) REFERENCES users(user_id)
    )
`)

// Elections (called "polls" in the frontend).
// election_id is an INTEGER because it goes into the circuit as electionId.
// options: JSON array of 2 to 10 strings (the circuit accepts votes 0..9).
db.exec(`
    CREATE TABLE IF NOT EXISTS elections (
        election_id INTEGER PRIMARY KEY AUTOINCREMENT,
        election_name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        options TEXT NOT NULL,
        creator_id INTEGER NOT NULL,
        eligibility TEXT NOT NULL DEFAULT 'all'
            CHECK (eligibility IN ('all', 'list')),
        eligible_emails TEXT NOT NULL DEFAULT '[]',
        closes_at TEXT,
        merkle_root TEXT,
        status TEXT NOT NULL DEFAULT 'draft'
            CHECK (status IN ('draft', 'open', 'closed')),

        FOREIGN KEY (creator_id) REFERENCES users(user_id)
    )
`)

// Registered voters of an election, frozen when the election opens.
// leaf = Poseidon(pk_x, pk_y); leaf_index = position in the Merkle tree.
db.exec(`
    CREATE TABLE IF NOT EXISTS voters (
        voter_id INTEGER PRIMARY KEY AUTOINCREMENT,
        election_id INTEGER NOT NULL,
        leaf_index INTEGER NOT NULL,
        pk_x TEXT NOT NULL,
        pk_y TEXT NOT NULL,
        leaf TEXT NOT NULL,

        FOREIGN KEY (election_id)
            REFERENCES elections(election_id),

        UNIQUE(election_id, leaf_index),
        UNIQUE(election_id, pk_x, pk_y)
    )
`)

// Used nullifiers: this UNIQUE constraint is what makes one person, one vote
db.exec(`
    CREATE TABLE IF NOT EXISTS nullifiers (
        nullifier_id INTEGER PRIMARY KEY AUTOINCREMENT,
        election_id INTEGER NOT NULL,
        nullifier TEXT NOT NULL,

        FOREIGN KEY (election_id)
            REFERENCES elections(election_id),

        UNIQUE(election_id, nullifier)
    )
`)

// Accepted ballots: the opened vote plus the values the proof made public.
// No user_id, no public key, no IP address, no timestamp.
db.exec(`
    CREATE TABLE IF NOT EXISTS ballots (
        ballot_id INTEGER PRIMARY KEY AUTOINCREMENT,
        election_id INTEGER NOT NULL,
        nullifier TEXT NOT NULL,
        vote INTEGER NOT NULL,
        ballot_commitment TEXT NOT NULL,

        FOREIGN KEY (election_id)
            REFERENCES elections(election_id)
    )
`)

export default db
