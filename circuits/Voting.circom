
pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/babyjub.circom";
include "../node_modules/circomlib/circuits/comparators.circom";

template Voting(DEPTH, MAX_CHOICES) {

    // vote is range-checked with 4 bits below, so at most 16 choices.
    assert(MAX_CHOICES >= 2 && MAX_CHOICES <= 16);

    // ==========================================
    // PUBLIC INPUTS
    // ==========================================

    signal input merkleRoot;
    signal input electionId;
    signal input nullifier;
    signal input ballotCommitment;

    // ==========================================
    // PRIVATE INPUTS
    // ==========================================

    signal input privateKey;
    signal input merklePathElements[DEPTH];
    signal input merklePathIndices[DEPTH];

    signal input vote;
    signal input ballotSalt;


    // ==========================================
    // 1. DERIVE PUBLIC KEY FROM PRIVATE KEY
    // ==========================================

    component pbk = BabyPbk();

    pbk.in <== privateKey;


    // ==========================================
    // 2. HASH PUBLIC KEY INTO MERKLE LEAF
    // ==========================================

    component leafHash = Poseidon(2);

    leafHash.inputs[0] <== pbk.Ax;
    leafHash.inputs[1] <== pbk.Ay;


    // ==========================================
    // 3. VERIFY MERKLE MEMBERSHIP
    // ==========================================

    signal currentHash[DEPTH + 1];
    signal left[DEPTH];
    signal right[DEPTH];

    component merkleHash[DEPTH];

    currentHash[0] <== leafHash.out;

    signal direction[DEPTH];

    for (var i = 0; i < DEPTH; i++) {

        // Ensure the path direction is either 0 or 1
        merklePathIndices[i] * (merklePathIndices[i] - 1) === 0;

        // Select the correct left and right inputs
        direction[i] <== merklePathIndices[i] * 
                        (merklePathElements[i] - currentHash[i]);

        left[i] <== currentHash[i] + direction[i];

        right[i] <== merklePathElements[i] - direction[i];

        merkleHash[i] = Poseidon(2);
        merkleHash[i].inputs[0] <== left[i];
        merkleHash[i].inputs[1] <== right[i];

        currentHash[i+1] <== merkleHash[i].out;
    }

    // The reconstructed root must equal the public root.
    currentHash[DEPTH] === merkleRoot;


    // ==========================================
    // 4. VERIFY NULLIFIER
    // ==========================================

    component nullifierHash = Poseidon(2);

    nullifierHash.inputs[0] <== privateKey;
    nullifierHash.inputs[1] <== electionId;

    nullifierHash.out === nullifier;


    // ==========================================
    // 5. VERIFY VOTING CHOICE
    // ==========================================

    // Allowed choices: 0, 1, ..., MAX_CHOICES - 1.
    //
    // Num2Bits(4) first proves that vote fits in 4 bits (vote < 16).
    // Without it, LessThan could be fooled by a huge field element
    // that wraps around. Then LessThan proves vote < MAX_CHOICES.

    component voteBits = Num2Bits(4);
    voteBits.in <== vote;

    component voteInRange = LessThan(4);
    voteInRange.in[0] <== vote;
    voteInRange.in[1] <== MAX_CHOICES;
    voteInRange.out === 1;


    // ==========================================
    // 6. VERIFY BALLOT COMMITMENT
    // ==========================================

    // Bind the vote and salt to this election.
    component ballotHash = Poseidon(3);

    ballotHash.inputs[0] <== vote;
    ballotHash.inputs[1] <== ballotSalt;
    ballotHash.inputs[2] <== electionId;

    ballotHash.out === ballotCommitment;

}


// ==========================================
// MAIN CIRCUIT: 1,024 VOTERS, UP TO 10 CHOICES
// ==========================================

component main {
    public [
        merkleRoot,
        electionId,
        nullifier,
        ballotCommitment
    ]
} = Voting(10, 10);
