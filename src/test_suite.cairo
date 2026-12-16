// Tests beyond upstream's README vector (src/lib.cairo): the cross-implementation vectors
// shared with the Rust prover (vectors/ecvrf.json), and a differential test of the optimized
// verifier against the dojoengine/stark-vrf f0a6d10 verifier (`reference`).
mod common;
mod reference;
mod test_differential;
mod test_gas;
mod test_try_verify;
mod test_vectors;
mod vectors;
