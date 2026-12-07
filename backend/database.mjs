import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import Database from 'better-sqlite3'

const dbPath = fileURLToPath(new URL('./voting.db', import.meta.url))
const schema = readFileSync(new URL('./schema.sql', import.meta.url), 'utf8')

const db = new Database(dbPath)
db.pragma('foreign_keys = ON')
db.exec(schema)

export default db
