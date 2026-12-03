// Runs snarkjs in a Web Worker so the page stays responsive while proving.
// In demo mode there is no circuit yet, so a fake prover fills in.

import { poseidon2 } from 'poseidon-lite';
import { CONFIG } from '../config.js';

export async function proveVote(input) {
  return CONFIG.DEMO ? demoProve(input) : workerProve(input);
}

function workerProve(input) {
  return new Promise((resolve, reject) => {
    // Classic worker (not a module) so it can use importScripts for snarkjs.
    const worker = new Worker(new URL('./prover.worker.js', import.meta.url));
    const finish = () => worker.terminate(); // frees the worker's copy of sk
    worker.onmessage = (e) => {
      finish();
      if (e.data.ok) resolve({ proof: e.data.proof, publicSignals: e.data.publicSignals });
      else reject(new Error(`Proof failed: ${e.data.error}`));
    };
    worker.onerror = (e) => {
      finish();
      reject(new Error(`Proof failed: ${e.message}`));
    };
    worker.postMessage({
      input,
      wasm: new URL(CONFIG.CIRCUIT.wasm, document.baseURI).href,
      zkey: new URL(CONFIG.CIRCUIT.zkey, document.baseURI).href,
      snarkjsUrl: CONFIG.SNARKJS_URL,
    });
  });
}

// DEMO ONLY: computes the real nullifier and public signals, but the "proof"
// proves nothing. The mock server accepts it; a real server never would.
async function demoProve(input) {
  const I = CONFIG.INPUTS;
  await new Promise((r) => setTimeout(r, 1400)); // feel of real proving time
  const nullifier = poseidon2([BigInt(input[I.sk]), BigInt(input[I.pollId])]).toString();
  const publicSignals = [];
  publicSignals[CONFIG.SIGNALS.nullifier] = nullifier;
  publicSignals[CONFIG.SIGNALS.root] = input[I.root];
  publicSignals[CONFIG.SIGNALS.pollId] = input[I.pollId];
  publicSignals[CONFIG.SIGNALS.choice] = input[I.choice];
  return { proof: { demo: true, protocol: 'none' }, publicSignals };
}
