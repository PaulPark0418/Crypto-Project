// Groth16 trusted setup for circuits/Voting.circom (works on Windows, macOS, Linux).
//
//   npm run zk:setup
//
// Needs build/Voting.r1cs (already in the repo; rebuild with `npm run zk:compile`
// if you change the circuit — that needs the circom 2 binary installed).
// Produces:
//   build/Voting_final.zkey        proving key       → browser (served at /zk/)
//   build/verification_key.json    verification key  → server
//
// Voting.r1cs has about 11,000 constraints, so a 2^14 (16,384) powers-of-tau is enough.
// After ANY change to Voting.circom: run `npm run zk:compile` first, then this script,
// and commit build/Voting.r1cs, build/Voting_js/, Voting_final.zkey and verification_key.json.
// For a class project one team member running this is fine; say in the
// presentation that the setup's random values ("toxic waste") must be trusted.

import { execFileSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const B = (f) => path.join(ROOT, 'build', f)
const POWER = 14

if (!fs.existsSync(B('Voting.r1cs'))) {
    console.error('build/Voting.r1cs not found. Run "npm run zk:compile" first (needs the circom 2 compiler).')
    process.exit(1)
}

const snarkjs = (...args) => {
    console.log('\n> snarkjs ' + args.join(' '))
    execFileSync(process.execPath, [path.join(ROOT, 'node_modules', 'snarkjs', 'build', 'cli.cjs'), ...args],
        { stdio: 'inherit', cwd: ROOT })
}
const entropy = () => crypto.randomBytes(32).toString('hex')

// Phase 1: powers of tau (circuit-independent)
snarkjs('powersoftau', 'new', 'bn128', String(POWER), B('pot_0000.ptau'))
snarkjs('powersoftau', 'contribute', B('pot_0000.ptau'), B('pot_0001.ptau'), '--name=team', `-e=${entropy()}`)
snarkjs('powersoftau', 'prepare', 'phase2', B('pot_0001.ptau'), B('pot_final.ptau'))

// Phase 2: circuit-specific
snarkjs('groth16', 'setup', B('Voting.r1cs'), B('pot_final.ptau'), B('Voting_0000.zkey'))
snarkjs('zkey', 'contribute', B('Voting_0000.zkey'), B('Voting_final.zkey'), '--name=team', `-e=${entropy()}`)
snarkjs('zkey', 'export', 'verificationkey', B('Voting_final.zkey'), B('verification_key.json'))

// Remove intermediate files (they hold nothing the app needs)
for (const f of ['pot_0000.ptau', 'pot_0001.ptau', 'pot_final.ptau', 'Voting_0000.zkey']) {
    fs.rmSync(B(f), { force: true })
}

console.log('\nDone: build/Voting_final.zkey and build/verification_key.json')
console.log('Commit both files so the whole team uses the SAME keys.')
