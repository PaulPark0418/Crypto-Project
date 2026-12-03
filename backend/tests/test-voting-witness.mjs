import { randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import fs from "node:fs";

import { buildBabyjub, buildPoseidon } from "circomlibjs";
import {
  PoseidonMerkleTree,
  createPoseidonHasher,
} from "../poseidon-merkle.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "../..");

console.log("Project root:", projectRoot);
console.log("WASM path:", path.join(
    projectRoot, "build", "Voting_js", "Voting.wasm"
));
console.log("WASM exists:", fs.existsSync(
    path.join(projectRoot, "build", "Voting_js", "Voting.wasm")
));

const DEPTH = 10;
const ELECTION_ID = 1n;
const VOTE = 2n; // Valid choices are 0, 1, 2, and 3.

function randomBigIntBelow(limit) {
  const bytes = randomBytes(32);
  let value = 0n;

  for (const byte of bytes) {
    value = (value << 8n) | BigInt(byte);
  }

  return value % limit;
}

function toDecimal(value) {
  return BigInt(value).toString(10);
}

async function main() {
  const circuitWasm = path.join(
    projectRoot,
    "build",
    "Voting_js",
    "Voting.wasm"
  );

  const witnessGenerator = path.join(
    projectRoot,
    "build",
    "Voting_js",
    "generate_witness.js"
  );

  if (!fs.existsSync(circuitWasm) || !fs.existsSync(witnessGenerator)) {
    throw new Error(
      "Could not find build/Voting_js/Voting.wasm and generate_witness.js. " +
      "Compile circuits/Voting.circom first."
    );
  }

  // 1. Build Baby Jubjub and Poseidon.
  const babyJub = await buildBabyjub();
  const poseidon = await buildPoseidon();

  const poseidonField = (inputs) =>
    poseidon.F.toObject(poseidon(inputs));

  // 2. Generate a private key and derive its public key.
  const privateKey = randomBigIntBelow(babyJub.subOrder);

  if (privateKey === 0n) {
    throw new Error("Generated a zero private key; run the test again.");
  }

  const publicKeyPoint = babyJub.mulPointEscalar(
    babyJub.Base8,
    privateKey
  );

  const publicKey = {
    x: babyJub.F.toObject(publicKeyPoint[0]),
    y: babyJub.F.toObject(publicKeyPoint[1]),
  };

  // 3. Register the public key in the Poseidon Merkle tree.
  const hasher = await createPoseidonHasher();

  const tree = new PoseidonMerkleTree(DEPTH, hasher);

  tree.append(publicKey);
  tree.finalize();

  const merkleRoot = tree.getRoot();
  const proof = tree.getProof(0);

  // 4. Calculate the nullifier and ballot commitment.
  const nullifier = poseidonField([
    privateKey,
    ELECTION_ID
  ]);

  const ballotSalt = randomBigIntBelow(babyJub.subOrder);

  const ballotCommitment = poseidonField([
    VOTE,
    ballotSalt,
    ELECTION_ID
  ]);

  // 5. Construct the circuit input.
  const circuitInput = {
    merkleRoot: toDecimal(merkleRoot),
    electionId: toDecimal(ELECTION_ID),
    nullifier: toDecimal(nullifier),
    ballotCommitment: toDecimal(ballotCommitment),

    privateKey: toDecimal(privateKey),
    merklePathElements: proof.pathElements.map(toDecimal),
    merklePathIndices: proof.pathIndices.map(Number),

    vote: toDecimal(VOTE),
    ballotSalt: toDecimal(ballotSalt),
  };

  const inputPath = path.join(
    projectRoot,
    "build",
    "voting-input.json"
  );

  const witnessPath = path.join(
    projectRoot,
    "build",
    "voting-witness.wtns"
  );

  fs.mkdirSync(path.dirname(inputPath), { recursive: true });

  fs.writeFileSync(
    inputPath,
    JSON.stringify(circuitInput, null, 2)
  );

  console.log("Generated a test voter and circuit input.");
  console.log("Merkle root:", circuitInput.merkleRoot);
  console.log("Vote:", circuitInput.vote);
  console.log("Input written to:", inputPath);

  // 6. Generate the witness.
  console.log("\nGenerating witness...");

  execFileSync(
    process.execPath,
    [
      witnessGenerator,
      circuitWasm,
      inputPath,
      witnessPath
    ],
    {
      stdio: "inherit",
      cwd: projectRoot
    }
  );

  console.log("\nSUCCESS: the circuit accepted this valid input.");
  console.log("Witness written to:", witnessPath);
}

main().catch((error) => {
  console.error("\nTEST FAILED:");
  console.error(error?.stack ?? error);
  process.exitCode = 1;
});