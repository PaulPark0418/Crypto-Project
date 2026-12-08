// MySQL schema and connection for Wildcat ZeroPoll.
//
// Anonymity rule: no table links a ballot to a user. `users` knows who
// registered which public key; `ballots` only knows nullifiers and votes.
// The only way to connect a public key to a nullifier is the private key,
// which never reaches the server.
//
// Connection: set MYSQL_URL (Railway: reference ${{MySQL.MYSQL_URL}}) or
// DATABASE_URL, e.g. mysql://user:password@host:3306/railway

import mysql from 'mysql2/promise'

const DB_URL = process.env.MYSQL_URL || process.env.DATABASE_URL
if (!DB_URL) {
    console.error('[db] Set MYSQL_URL (or DATABASE_URL) to a MySQL connection string, e.g. mysql://user:pass@host:3306/db')
    process.exit(1)
}

// MySQL 8 logs in with caching_sha2_password, which needs the server's RSA key.
// Fetching that key without TLS is only safe on a network nobody else can sit on:
// Railway's private network (*.railway.internal) between our two services.
// Anywhere else (e.g. the public proxy URL from your laptop) it stays off unless
// you opt in with MYSQL_ALLOW_PUBLIC_KEY_RETRIEVAL=true.
const DB_HOST = new URL(DB_URL).hostname
const allowPublicKeyRetrieval = DB_HOST.endsWith('.railway.internal')
    || process.env.MYSQL_ALLOW_PUBLIC_KEY_RETRIEVAL === 'true'

// Connection pool: each query borrows a connection and gives it back.
// mysql2 returns BIGINT and COUNT(*) as JS numbers (values here stay far below 2^53).
export const pool = mysql.createPool({
    uri: DB_URL,
    connectionLimit: 10,
    waitForConnections: true,
    allowPublicKeyRetrieval,
})

// Rows of a query: await q('SELECT ... WHERE id = ?', [id])
export async function q(sql, params = [], conn = pool) {
    const [rows] = await conn.query(sql, params)
    return rows
}

// First row or null
export async function one(sql, params = [], conn = pool) {
    const rows = await q(sql, params, conn)
    return rows[0] || null
}

// Runs fn(conn) in one transaction: everything is saved, or nothing is.
export async function tx(fn) {
    const conn = await pool.getConnection()
    try {
        await conn.beginTransaction()
        const result = await fn(conn)
        await conn.commit()
        return result
    } catch (error) {
        await conn.rollback().catch(() => {})
        throw error
    } finally {
        conn.release()
    }
}

// Error code MySQL uses for a UNIQUE / PRIMARY KEY violation
export const isDuplicate = (error) => error?.code === 'ER_DUP_ENTRY'

const TABLES = [
    // People who signed in with a Davidson email, and their one public key.
    // pk_x, pk_y = Baby Jubjub point (decimal strings, up to 77 digits), NULL until registered.
    // MySQL allows many NULL rows under a UNIQUE key, so unregistered users don't clash.
    `CREATE TABLE IF NOT EXISTS users (
        user_id INT AUTO_INCREMENT PRIMARY KEY,
        email VARCHAR(254) NOT NULL UNIQUE,
        pk_x VARCHAR(78) NULL,
        pk_y VARCHAR(78) NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

        UNIQUE KEY uniq_user_pk (pk_x, pk_y)
    )`,

    // One pending sign-in code per email (only its hash is stored)
    `CREATE TABLE IF NOT EXISTS login_codes (
        email VARCHAR(254) PRIMARY KEY,
        code_hash CHAR(64) NOT NULL,
        expires_at BIGINT NOT NULL,
        attempts INT NOT NULL DEFAULT 0
    )`,

    // Signed-in sessions (only the hash of the cookie token is stored)
    `CREATE TABLE IF NOT EXISTS sessions (
        token_hash CHAR(64) PRIMARY KEY,
        user_id INT NOT NULL,
        expires_at BIGINT NOT NULL,

        FOREIGN KEY (user_id) REFERENCES users(user_id)
    )`,

    // Elections (called "polls" in the frontend).
    // election_id is an integer because it goes into the circuit as electionId.
    // options: JSON array of 2 to 10 strings (the circuit accepts votes 0..9).
    // closes_at: ISO time string. merkle_root: the CURRENT root of the voter tree.
    `CREATE TABLE IF NOT EXISTS elections (
        election_id INT AUTO_INCREMENT PRIMARY KEY,
        election_name VARCHAR(140) NOT NULL,
        description TEXT NOT NULL,
        options TEXT NOT NULL,
        creator_id INT NOT NULL,
        eligibility VARCHAR(4) NOT NULL DEFAULT 'all',
        eligible_emails TEXT NOT NULL,
        closes_at VARCHAR(30) NULL,
        merkle_root VARCHAR(78) NULL,
        status VARCHAR(6) NOT NULL DEFAULT 'draft',

        CHECK (eligibility IN ('all', 'list')),
        CHECK (status IN ('draft', 'open', 'closed')),
        FOREIGN KEY (creator_id) REFERENCES users(user_id)
    )`,

    // Leaves of each election's Merkle tree. Rows are only ever ADDED while the
    // election is open (someone eligible registers a key), never removed.
    // leaf = Poseidon(pk_x, pk_y); leaf_index = position in the tree.
    `CREATE TABLE IF NOT EXISTS voters (
        voter_id INT AUTO_INCREMENT PRIMARY KEY,
        election_id INT NOT NULL,
        leaf_index INT NOT NULL,
        pk_x VARCHAR(78) NOT NULL,
        pk_y VARCHAR(78) NOT NULL,
        leaf VARCHAR(78) NOT NULL,

        FOREIGN KEY (election_id) REFERENCES elections(election_id),
        UNIQUE KEY uniq_voter_index (election_id, leaf_index),
        UNIQUE KEY uniq_voter_pk (election_id, pk_x, pk_y)
    )`,

    // Every root an election's tree has had. A proof made against any of them
    // is valid: leaves are never removed, so each older list is part of the newer one.
    // Lets someone who was mid-proof still vote after another person joins.
    `CREATE TABLE IF NOT EXISTS election_roots (
        election_id INT NOT NULL,
        root VARCHAR(78) NOT NULL,

        PRIMARY KEY (election_id, root),
        FOREIGN KEY (election_id) REFERENCES elections(election_id)
    )`,

    // Used nullifiers: this UNIQUE key is what makes one person, one vote
    `CREATE TABLE IF NOT EXISTS nullifiers (
        nullifier_id INT AUTO_INCREMENT PRIMARY KEY,
        election_id INT NOT NULL,
        nullifier VARCHAR(78) NOT NULL,

        FOREIGN KEY (election_id) REFERENCES elections(election_id),
        UNIQUE KEY uniq_nullifier (election_id, nullifier)
    )`,

    // Accepted ballots: the opened vote plus the values the proof made public.
    // No user_id, no public key, no IP address, no timestamp.
    `CREATE TABLE IF NOT EXISTS ballots (
        ballot_id INT AUTO_INCREMENT PRIMARY KEY,
        election_id INT NOT NULL,
        nullifier VARCHAR(78) NOT NULL,
        vote INT NOT NULL,
        ballot_commitment VARCHAR(78) NOT NULL,

        FOREIGN KEY (election_id) REFERENCES elections(election_id)
    )`,
]

// Creates any missing tables (existing tables and their rows are left alone)
export async function initDatabase() {
    for (const sql of TABLES) {
        await pool.query(`${sql} ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`)
    }
    const { host, pathname } = new URL(DB_URL)
    console.log(`Database: MySQL ${host}${pathname}`)
}
