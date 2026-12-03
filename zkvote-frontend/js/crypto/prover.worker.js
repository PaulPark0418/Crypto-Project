// Web Worker: generates the Groth16 proof off the main thread.
// Receives the circuit input (including sk) and returns only the proof and
// public signals. The page terminates this worker as soon as it answers.

self.onmessage = async (e) => {
  const { input, wasm, zkey, snarkjsUrl } = e.data;
  try {
    if (!self.snarkjs) importScripts(snarkjsUrl);
    const { proof, publicSignals } = await self.snarkjs.groth16.fullProve(input, wasm, zkey);
    self.postMessage({ ok: true, proof, publicSignals });
  } catch (err) {
    self.postMessage({ ok: false, error: String(err && err.message ? err.message : err) });
  }
};
