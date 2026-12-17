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
| `check_unversioned.py` | Recomputes the unversioned construction's vectors (`vectors/ecvrf.json`) and README example from the spec's section 20, which shows the primitives match the earlier code's. It goes when those vectors do |

```sh
python3 -I tools/reference/check.py              # about 3 seconds
python3 -I tools/reference/check.py --full       # and the digest of 10,000 proofs, about 2 minutes
python3 -I tools/reference/check_unversioned.py
python3 -I tools/reference/make_vectors.py --check
python3 -I tools/reference/stark_vrf_ref.py digest 10000   # the digest of 10,000 proofs, about 2 minutes
```

After a deliberate change to the suite (a new suite version):

1. Recompute the digest of 10,000 proofs (`stark_vrf_ref.py digest 10000`, about 2 minutes) and
   set `DIGEST_LARGE_VALUE` in `make_vectors.py` to it: the file records that value rather than
   recomputing it on every run.
2. Run `make_vectors.py` without `--check`, and review the diff of the JSON.
3. Run `check.py --full`, which recomputes every value, the digest of 10,000 proofs included.
