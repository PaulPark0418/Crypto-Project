
import Database from 'better-sqlite3'

// Create or open the persistent database
const db = new Database('voting.db')

// Enable foreign key enforcement
db.pragma('foreign_keys = ON')

// Elections
db.exec(`
    CREATE TABLE IF NOT EXISTS elections (
        election_id TEXT PRIMARY KEY,
        election_name TEXT NOT NULL,
        merkle_root TEXT,
        status TEXT NOT NULL DEFAULT 'registration'
    )
`)

// Registered voters
db.exec(`
    CREATE TABLE IF NOT EXISTS voters (
        voter_id INTEGER PRIMARY KEY AUTOINCREMENT,
        election_id TEXT NOT NULL,
        public_key TEXT NOT NULL,

        FOREIGN KEY (election_id)
            REFERENCES elections(election_id),

        UNIQUE(election_id, public_key)
    )
`)

// Used nullifiers
db.exec(`
    CREATE TABLE IF NOT EXISTS nullifiers (
        nullifier_id INTEGER PRIMARY KEY AUTOINCREMENT,
        election_id TEXT NOT NULL,
        nullifier TEXT NOT NULL,

        FOREIGN KEY (election_id)
            REFERENCES elections(election_id),

        UNIQUE(election_id, nullifier)
    )
`)

// Submitted ballots
db.exec(`
    CREATE TABLE IF NOT EXISTS ballots (
        ballot_id INTEGER PRIMARY KEY AUTOINCREMENT,
        election_id TEXT NOT NULL,
        ballot TEXT NOT NULL,

        FOREIGN KEY (election_id)
            REFERENCES elections(election_id)
    )
`)

export default db
