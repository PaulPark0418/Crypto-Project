// Runs snarkjs in a Web Worker so the page stays responsive while proving.

import { CONFIG } from '../config.js';

export function proveVote(input) {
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
