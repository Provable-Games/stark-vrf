# stark-vrf

This crate generates and verifies Stark curve VRF proofs for the
[Starknet Cairo verifier](https://github.com/Provable-Games/stark-vrf).
Both sides must use `ECVRF-STARK-POSEIDON-SSWU-V1`. Earlier proofs and outputs are incompatible.

Use `SecretKey::generate` with a cryptographically secure RNG or load a dedicated VRF key
with `SecretKey::from_bytes_be`. Call `SecretKey::prove` to obtain the proof and output.
Use `verify` with the expected public key and input before trusting an output.

See the [usage examples](https://github.com/Provable-Games/stark-vrf#usage),
[security notes](https://github.com/Provable-Games/stark-vrf#security-notes) and
[suite specification](https://github.com/Provable-Games/stark-vrf/blob/main/docs/SPEC.md).
Independent cryptographic review of the suite is pending.
