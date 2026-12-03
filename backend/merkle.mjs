import { buildPoseidon } from 'circomlibjs'
import { edwards } from '@noble/curves/abstract/edwards.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { randomBytes, bytesToHex } from '@noble/hashes/utils.js'
import { wtns, groth16 } from 'snarkjs'
import { program } from 'commander'
import { utils } from 'ffjavascript'
import fs from 'fs'

const N = 16
const REGISTRY = 'feedback-registry.json'

// Baby Jubjub (the curve circomlib uses)

const BabyJubjub = edwards({
	p: 21888242871839275222246405745257275088548364400416034343698204186575808495617n,
	n: 2736030358979909402780800718157159386076813972158567259200215660948447373041n,
	h: 8n,
	a: 168700n,
	d: 168696n,
	Gx: 5299619240641551281634865583518297030282874472190772894086521144482721001553n,
	Gy: 16950150798460657717958625567821834550301663161624707787222815936182638968203n
})

const toHex = (x) => '0x' + x.toString(16).padStart(64, '0')

function derivePublicKey(privateKey) {
	let point = BabyJubjub.BASE.multiply(privateKey).toAffine()

	return { x: point.x, y: point.y }
}

function hashToField(text) {
	return BigInt('0x' + bytesToHex(sha256(new TextEncoder().encode(text)))) % BabyJubjub.Fp.ORDER
}

function loadRegistry() {
	if (!fs.existsSync(REGISTRY)) {
		return { publicKeys: [], nullifiers: [], feedback: [] }
	}

	return JSON.parse(fs.readFileSync(REGISTRY))
}

function saveRegistry(registry) {
	fs.writeFileSync(REGISTRY, JSON.stringify(registry, null, 2))
}

async function generateKeys() {
	let privateKey = BigInt('0x' + bytesToHex(randomBytes(32))) % BabyJubjub.Fn.ORDER
	let publicKey = derivePublicKey(privateKey)

	console.log("Private key: " + toHex(privateKey))
	console.log("Public key:  (" + toHex(publicKey.x) + ", " + toHex(publicKey.y) + ")")
}

async function register(privateKeyParam) {
	let publicKey = derivePublicKey(BigInt(privateKeyParam))
	let registry = loadRegistry()

	if (registry.publicKeys.some(pk => pk.x === toHex(publicKey.x) && pk.y === toHex(publicKey.y))) {
		console.log("Public key already registered")
		return
	}

	if (registry.publicKeys.length >= N) {
		console.log("Registry is full (" + N + " keys)")
		return
	}

	registry.publicKeys.push({ x: toHex(publicKey.x), y: toHex(publicKey.y) })
	saveRegistry(registry)

	console.log("Registered public key: (" + toHex(publicKey.x) + ", " + toHex(publicKey.y) + ")")
}

/* 
SEND FEEDBACK CHANGED (into two functions):
    a) generateVotingProof(): will get priv key, path, root, calc nullifier, and gen proof to send to backend
    b) verifyVotingProof(): gets proof w/ public signals, calls verifier, checks election and merkle root, checks uniqueness of nullifier, records accepted ballot
*/

async function sendFeedback(privateKeyParam, issueIdParam, text) {
	let poseidon = await buildPoseidon()

	let hasher = (inputs) => {
		return poseidon.F.toObject(poseidon(inputs))
	}

	let privateKey = BigInt(privateKeyParam)
	let issueId = BigInt(issueIdParam)
	let registry = loadRegistry()

	// Registered public keys, committed as Poseidon(x, y), padded with zeros up to N
    // Members is initialized as a Merkle root

	let members = registry.publicKeys.map(pk => hasher([BigInt(pk.x), BigInt(pk.y)]))

	while (members.length < N) {
		members.push(0n)
	}

	const circuitInput = {
		members: members,
		issueId: issueId,
		feedbackHash: hashToField(text),
		nullifier: hasher([privateKey, issueId]),
		privateKey: privateKey
	}

	console.log(circuitInput)

	let witness = {type: "mem"}
	await wtns.calculate(circuitInput, "./FeedbackAuthorized_js/FeedbackAuthorized.wasm", witness)

	const proofResponse = await groth16.prove("./FeedbackAuthorized_js/feedbackauthorized_final.zkey", witness)

	let proof = utils.unstringifyBigInts(proofResponse.proof)
	let publicSignals = utils.unstringifyBigInts(proofResponse.publicSignals)

	console.log("Proof:")
	console.log(proof)
	console.log("Public:")
	console.log(publicSignals)

	// Verifier side: checks the proof, then that the nullifier was not used before

	let verificationKey = JSON.parse(fs.readFileSync("./FeedbackAuthorized_js/verification_key.json"))

	const verificationResponse = await groth16.verify(verificationKey, publicSignals, proof)

	console.log("Local verification response: " + verificationResponse)

	let nullifier = circuitInput.nullifier.toString()

	if (!verificationResponse) {
		return
	}

	if (registry.nullifiers.includes(nullifier)) {
		console.log("Rejected: feedback already submitted for issue " + issueId)
		return
	}

	registry.nullifiers.push(nullifier)
	registry.feedback.push({ issueId: issueId.toString(), text: text, nullifier: nullifier })
	saveRegistry(registry)

	console.log("Feedback accepted for issue " + issueId)
}

async function main() {
	program.option("-r, --rpc", "Node RPC endpoint", "'http://localhost:8545")

	program
		.command("generateKeys")
		.action(generateKeys)

	program
		.command("register <privateKey>")
		.action(register)

	program
		.command("sendFeedback <privateKey> <issueId> <text>")
		.action(sendFeedback)

	await program.parseAsync()

	// snarkjs leaves worker threads alive after proving
	process.exit(0)
}

await main()