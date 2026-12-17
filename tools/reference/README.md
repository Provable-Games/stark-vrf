# Reference implementation

A Python implementation of the suite `ECVRF-STARK-POSEIDON-SSWU-V1`, which writes and checks
the suite's test vectors, `vectors/ecvrf-v1.json`.

- **Independent:** it was written from `docs/SPEC.md` and RFC 9380 and RFC 9381 alone, without
  reading the Cairo verifier or the Rust prover. Its Poseidon derives its round keys by the
  SHA-256 rule of the spec's section 3 and runs the unoptimized rounds.
- **A test oracle, not a prover:** it is plain and slow, and not constant time. Never use it
  with a real key.
- **Python 3 standard library only.** Run every script with `python3 -I`, from any directory.

| File | What it does |
| --- | --- |
| `stark_vrf_ref.py` | The suite: Poseidon, the curve, the map and its hint, prove, verify with the spec's check order, and the differential digest |
| `make_vectors.py` | Writes `vectors/ecvrf-v1.json`, byte for byte the same on every run; `--check` only compares |
| `check.py` | Checks the spec's stated values (sections 2, 3, 4, 6.3 and 18), then recomputes every value in the JSON from its inputs; with `--full`, also the digest of 10,000 proofs (about 2 minutes) |
| `check_differential.py` | Checks the differential corpus, `tools/differential/corpus.json` (made by the Rust crate's `differential.rs`): gives every variant the reference's result and compares it with the Rust verifier's, by error |

```sh
python3 -I tools/reference/check.py              # about 3 seconds
python3 -I tools/reference/check.py --full       # and the digest of 10,000 proofs, about 2 minutes
python3 -I tools/reference/make_vectors.py --check
python3 -I tools/reference/check_differential.py   # the differential corpus, about 20 seconds
python3 -I tools/reference/stark_vrf_ref.py digest 10000   # the digest of 10,000 proofs, about 2 minutes
```

**After a deliberate change to the suite** (a new suite version), once the reference
implements it. A new version has its own suite string and DSTs, and its own vector file
(`vectors/ecvrf-v2.json` for V2). First, give the new name to the paths, suite identifiers and
suite-specific text in:

- `make_vectors.py` and `check.py` (here), and `tools/render_cairo_vectors.py`;
- the Rust vector test (`rust/src/vectors.rs`, and the `rust/vectors/` symlink), the
  differential corpus generator (`rust/src/differential.rs`), and the vectors' path that
  `.github/scripts/mutants.sh` exports as `STARK_VRF_VECTORS` (it takes precedence over
  `rust/src/vectors.rs`'s default);
- the Cairo tests: `src/test_suite.cairo`, `src/test_suite/test_vectors_v1.cairo` and the
  rendering it reads, `src/test_suite/vectors_v1.cairo`, which `test_gas.cairo` and
  `test_verify.cairo` also import; and `.cairofmtignore`, which keeps `scarb fmt` off the
  rendering;
- the Cairo mutation runner (`tools/cairo-mutations/run.py`), whose `dst-*` mutations name the
  four DSTs' values.

Then search the whole tree, `.github/` included, for what is left of the old version, and
rename or update every hit that isn't history (`CHANGELOG.md`, the old vector file):
`git grep -n -E 'ecvrf-v1|vectors_v1|SSWU-V1|2d563101|2d563102|2d563103|2d563104'`.

Then, from the repository root:

1. `python3 -I tools/reference/stark_vrf_ref.py digest 10000` prints the new digest of 10,000
   proofs (about 2 minutes). `make_vectors.py` records it as `DIGEST_LARGE_VALUE`, since it
   recomputes every other value on each run: put the new value there.
2. `python3 -I tools/reference/make_vectors.py --full` recomputes that digest, fails if it is
   not `DIGEST_LARGE_VALUE`, and writes the vector file. Review it.
3. Update the values `docs/SPEC.md` states and `check.py`'s copy of them, then run
   `python3 -I tools/reference/check.py --full`: every value, the 10,000-proof digest
   included.
4. `python3 -I tools/render_cairo_vectors.py` renders the vectors for the Cairo tests.
5. Once the Rust prover implements the change: `cargo test --locked` in `rust/`, then
   `bash .github/scripts/cargo-test-ignored.sh vectors::digest_of_10000_proofs --release`, the
   Rust prover's digest of the same 10,000 proofs (about 15 seconds after the build). Then
   rewrite the differential corpus, as `README.md` ("Development") says.
