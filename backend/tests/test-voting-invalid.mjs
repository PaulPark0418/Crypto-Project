
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import fs from "node:fs";

import { buildBabyjub, buildPoseidon } from "circomlibjs";
import {
    PoseidonMerkleTree,
    createPoseidonHasher
} from "../poseidon-merkle.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Move up two directories: backend/test -> project root
const projectRoot = path.resolve(__dirname, "../..");

const DEPTH = 10;
const ELECTION_ID = 1n;
const VOTE = 2n;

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

function runWitness(input, filename) {
    const wasmPath = path.join(
        projectRoot,
        "build",
        "Voting_js",
        "Voting.wasm"
    );

    const generatorPath = path.join(
        projectRoot,
        "build",
        "Voting_js",
        "generate_witness.js"
    );

    const inputPath = path.join(
        projectRoot,
        "build",
        `${filename}.json`
    );

    const witnessPath = path.join(
        projectRoot,
        "build",
        `${filename}.wtns`
    );

    fs.writeFileSync(
        inputPath,
        JSON.stringify(input, null, 2)
    );

    const result = spawnSync(
        process.execPath,
        [
            generatorPath,
            wasmPath,
            inputPath,
            witnessPath
        ],
        {
            cwd: projectRoot,
            encoding: "utf8"
        }
    );

    if (result.error) {
        throw result.error;
    }

    return {
        accepted: result.status === 0,
        output: result.stdout + result.stderr
    };
}

async function main() {
    // Check that the compiled circuit exists.
    const wasmPath = path.join(
        projectRoot,
        "build",
        "Voting_js",
        "Voting.wasm"
    );

    const generatorPath = path.join(
        projectRoot,
        "build",
        "Voting_js",
        "generate_witness.js"
    );

    if (!fs.existsSync(wasmPath) || !fs.existsSync(generatorPath)) {
        throw new Error(
            "Compiled circuit files not found. Compile Voting.circom first."
        );
    }

    // 1. Initialize Baby Jubjub and Poseidon.
    const babyJub = await buildBabyjub();
    const poseidon = await buildPoseidon();

    const poseidonField = (inputs) =>
        poseidon.F.toObject(poseidon(inputs));

    // 2. Generate a real voter key pair.
    const privateKey = randomBigIntBelow(babyJub.subOrder);

    if (privateKey === 0n) {
        throw new Error("Generated zero private key. Run the test again.");
    }

    const publicKeyPoint = babyJub.mulPointEscalar(
        babyJub.Base8,
        privateKey
    );

    const publicKey = {
        x: babyJub.F.toObject(publicKeyPoint[0]),
        y: babyJub.F.toObject(publicKeyPoint[1])
    };

    // 3. Register the voter in the Poseidon Merkle tree.
    const hasher = await createPoseidonHasher();

    const tree = new PoseidonMerkleTree(DEPTH, hasher);

    tree.append(publicKey);
    tree.finalize();

    const merkleRoot = tree.getRoot();
    const proof = tree.getProof(0);

    // 4. Calculate the nullifier and ballot commitment.
    const ballotSalt = randomBigIntBelow(babyJub.subOrder);

    const nullifier = poseidonField([
        privateKey,
        ELECTION_ID
    ]);

    const ballotCommitment = poseidonField([
        VOTE,
        ballotSalt,
        ELECTION_ID
    ]);

    // 5. Construct a valid circuit input.
    const validInput = {
        merkleRoot: toDecimal(merkleRoot),
        electionId: toDecimal(ELECTION_ID),
        nullifier: toDecimal(nullifier),
        ballotCommitment: toDecimal(ballotCommitment),

        privateKey: toDecimal(privateKey),
        merklePathElements: proof.pathElements.map(toDecimal),
        merklePathIndices: proof.pathIndices.map(Number),

        vote: toDecimal(VOTE),
        ballotSalt: toDecimal(ballotSalt)
    };

    // 6. Test the valid input first.
    console.log("\nTesting valid voter...");

    const validResult = runWitness(
        validInput,
        "valid-voter"
    );

    if (!validResult.accepted) {
        console.error("FAILED: The valid voter was rejected.");
        console.error(validResult.output);
        throw new Error("Valid input failed.");
    }

    console.log("PASS: Valid voter accepted.");

    // Helper to create independent modified inputs.
    function modifiedInput(changes) {
        return {
            ...validInput,
            merklePathElements: [...validInput.merklePathElements],
            merklePathIndices: [...validInput.merklePathIndices],
            ...changes
        };
    }

    // 7. Create five invalid test cases.
    const invalidTests = [
        {
            name: "Incorrect Merkle sibling",
            input: modifiedInput({
                merklePathElements: [
                    toDecimal(BigInt(validInput.merklePathElements[0]) + 1n),
                    ...validInput.merklePathElements.slice(1)
                ]
            })
        },
        {
            name: "Incorrect Merkle root",
            input: modifiedInput({
                merkleRoot: toDecimal(BigInt(validInput.merkleRoot) + 1n)
            })
        },
        {
            name: "Incorrect nullifier",
            input: modifiedInput({
                nullifier: toDecimal(BigInt(validInput.nullifier) + 1n)
            })
        },
        {
            name: "Invalid vote (vote = 10, max is 9)",
            input: modifiedInput({
                vote: "10"
            })
        },
        {
            name: "Invalid vote (wraps around the field: p - 1)",
            input: modifiedInput({
                vote: "21888242871839275222246405745257275088548364400416034343698204186575808495616"
            })
        },
        {
            name: "Incorrect ballot commitment",
            input: modifiedInput({
                ballotCommitment: toDecimal(
                    BigInt(validInput.ballotCommitment) + 1n
                )
            })
        }
    ];

    // 8. Run each invalid test.
    console.log("\nTesting invalid inputs...\n");

    let passed = 0;

    for (let i = 0; i < invalidTests.length; i++) {
        const test = invalidTests[i];

        const result = runWitness(
            test.input,
            `invalid-test-${i + 1}`
        );

        if (!result.accepted) {
            console.log(`PASS: ${test.name} correctly rejected.`);
            passed++;
        } else {
            console.log(`FAIL: ${test.name} was incorrectly accepted.`);
        }
    }

    // 9. Print final results.
    console.log("\n------------------------------");
    console.log("INVALID INPUT TEST RESULTS");
    console.log("------------------------------");

    console.log(`Valid input accepted: ${validResult.accepted}`);
    console.log(`Invalid inputs rejected: ${passed}/${invalidTests.length}`);

    if (passed === invalidTests.length) {
        console.log("\nAll circuit tests passed!");
    } else {
        throw new Error("Some invalid inputs were accepted.");
    }
}

main().catch((error) => {
    console.error("\nTEST ERROR:");
    console.error(error.stack ?? error);
    process.exitCode = 1;
});
