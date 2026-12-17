//! The differential corpus: proofs of this crate's prover, each with mutated variants, and the
//! result this crate's `verify` gives for every one of them, for the Cairo verifier and the
//! reference implementation to reproduce variant for variant.
//!
//! [`corpus`] makes it from a seed: `PROOFS` proofs, with keys and alphas drawn from the seed
//! (and a few fixed keys), each with the variants of [`variants`]. It is written twice, as
//! `tools/differential/corpus.json` (read by `tools/reference/check_differential.py`) and as
//! `src/test_suite/differential.cairo` (read by `src/test_suite/test_differential.cairo`), both
//! committed.
//!
//! The test reads files outside the crate, so it is ignored by default (`cargo test` runs it
//! only when asked; tools that copy `rust/`, such as cargo-mutants, never do). Run it, from
//! `rust/`, through `cargo-test-ignored.sh`, which fails unless exactly this test ran (`cargo
//! test` passes when its filter matches nothing, as it would after a rename):
//!
//! ```sh
//! # the committed files are what the committed seed gives (CI's `rust` job)
//! bash ../.github/scripts/cargo-test-ignored.sh differential::differential_corpus
//! # rewrite them, for the committed seed or another
//! STARK_VRF_DIFFERENTIAL_WRITE=1 [STARK_VRF_DIFFERENTIAL_SEED=N] bash ../.github/scripts/cargo-test-ignored.sh differential::differential_corpus
//! ```
//!
//! `STARK_VRF_DIFFERENTIAL_ROOT` overrides the repository root that the paths are relative to.

use std::fmt::Write as _;

use crate::ct::field::{fp_to_fs, Fp, Fs, Modulus, StarkN};
use crate::ct::ladder::ct_mul;
use crate::ct::map::map_to_curve_ct;
use crate::ct::point::{Affine, GENERATOR};
use crate::ct::test_support::{fp, fs, BaseField, ScalarField, TestRng};
use crate::ct::vrf::{challenge, hash_to_field};
use crate::{verify, Error, Felt, Point, Proof, SecretKey};

/// The committed corpus's seed.
const SEED: u64 = 0x5eed_0004_0000_0001;
/// Valid proofs in the corpus.
const PROOFS: usize = 256;
/// Proofs per Cairo test (`test_differential.cairo` has one test per chunk).
const CHUNK: usize = 32;
const JSON: &str = "tools/differential/corpus.json";
const CAIRO: &str = "src/test_suite/differential.cairo";

/// A field of the verifier's input, in the order of the Cairo rendering's field codes.
#[derive(Clone, Copy)]
enum Field {
    PkX,
    PkY,
    GammaX,
    GammaY,
    C,
    S,
    Hint,
}

const FIELDS: [Field; 7] = [
    Field::PkX,
    Field::PkY,
    Field::GammaX,
    Field::GammaY,
    Field::C,
    Field::S,
    Field::Hint,
];
/// The Cairo rendering's code for "alpha follows, as its length and its felts".
const ALPHA_CODE: u8 = 7;

impl Field {
    fn name(self) -> &'static str {
        match self {
            Field::PkX => "pk.x",
            Field::PkY => "pk.y",
            Field::GammaX => "gamma.x",
            Field::GammaY => "gamma.y",
            Field::C => "c",
            Field::S => "s",
            Field::Hint => "sqrt_ratio_hint",
        }
    }

    fn code(self) -> u8 {
        self as u8
    }

    fn get(self, pk: &Point, proof: &Proof) -> Felt {
        match self {
            Field::PkX => pk.x,
            Field::PkY => pk.y,
            Field::GammaX => proof.gamma.x,
            Field::GammaY => proof.gamma.y,
            Field::C => proof.c,
            Field::S => proof.s,
            Field::Hint => proof.sqrt_ratio_hint,
        }
    }

    fn set(self, pk: &mut Point, proof: &mut Proof, v: Felt) {
        match self {
            Field::PkX => pk.x = v,
            Field::PkY => pk.y = v,
            Field::GammaX => proof.gamma.x = v,
            Field::GammaY => proof.gamma.y = v,
            Field::C => proof.c = v,
            Field::S => proof.s = v,
            Field::Hint => proof.sqrt_ratio_hint = v,
        }
    }
}

/// One change of a variant: a field's new value, or a new alpha.
#[derive(Clone)]
enum Change {
    Field(Field, Felt),
    Alpha(Vec<Felt>),
}

struct Variant {
    name: String,
    changes: Vec<Change>,
    result: crate::Result<Felt>,
}

struct Case {
    pk: Point,
    alpha: Vec<Felt>,
    proof: Proof,
    beta: Felt,
    variants: Vec<Variant>,
}

fn felt(x: &Fp) -> Felt {
    Felt::from_fp(x)
}

fn random_felt(r: &mut TestRng) -> Felt {
    felt(&fp(&r.field::<BaseField>()))
}

fn random_scalar(r: &mut TestRng) -> Fs {
    loop {
        let k = fs(&r.field::<ScalarField>());
        if k.is_zero_mask() == 0 {
            return k;
        }
    }
}

fn random_point(r: &mut TestRng) -> Point {
    let k = random_scalar(r);
    let p = ct_mul(&GENERATOR, &k, r).expect("k is not 0");
    Point::from_affine(&p)
}

/// The group order n, as a felt.
fn n() -> Fp {
    Fp::from_canonical(&StarkN::M)
}

/// The secret key of the proof with this index: a few fixed ones (1, 2, n - 1, and the
/// specification's example 190), then random ones.
fn key(i: usize, r: &mut TestRng) -> Fs {
    match i {
        0 => Fs::ONE,
        1 => Fs::ONE.double(),
        2 => Fs::ONE.neg(),
        3 => Fs::from_canonical(&[190, 0, 0, 0]),
        _ => random_scalar(r),
    }
}

/// The lengths of the proofs' alphas, in turn (the specification's example, proof 3, has its
/// own alpha, [42]).
const ALPHA_LENGTHS: [usize; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 16];

/// The alpha of the proof with this index: the lengths of ALPHA_LENGTHS, random felts, with 0
/// and p - 1 now and then.
fn alpha(i: usize, r: &mut TestRng) -> Vec<Felt> {
    if i == 3 {
        return vec![Felt::from(42u64)];
    }
    let len = ALPHA_LENGTHS[i % ALPHA_LENGTHS.len()];
    let mut a: Vec<Felt> = (0..len).map(|_| random_felt(r)).collect();
    if !a.is_empty() && i.is_multiple_of(7) {
        a[0] = Felt::from(0u64);
    }
    if !a.is_empty() && i.is_multiple_of(11) {
        let last = a.len() - 1;
        a[last] = felt(&Fp::ONE.neg());
    }
    a
}

/// The key holder's proof with U = V = O: Gamma = x H, c the hash of the transcript with U
/// and V encoded as (0, 0), and s = c x mod n, so that s G - c Y and s H - c Gamma are both
/// the identity. Step 5 must reject it.
fn identity_proof(x: &Fs, y: &Affine, alpha: &[Felt], r: &mut TestRng) -> Proof {
    let (h, hint) = map_to_curve_ct(&hash_to_field(y, alpha));
    let gamma = ct_mul(&h, x, r).expect("x is not 0");
    let o = Affine {
        x: Fp::ZERO,
        y: Fp::ZERO,
    };
    let c = challenge(y, &h, &gamma, &o, &o);
    let s = fp_to_fs(&c).0.mul(x);
    Proof {
        gamma: Point::from_affine(&gamma),
        c: felt(&c),
        s: Felt::from_fp(&crate::ct::field::fs_to_fp(&s)),
        sqrt_ratio_hint: felt(&hint),
    }
}

/// The variants of a valid proof, without their results.
fn variants(
    x: &Fs,
    y: &Affine,
    pk: &Point,
    alpha: &[Felt],
    proof: &Proof,
    r: &mut TestRng,
) -> Vec<(String, Vec<Change>)> {
    let mut out = vec![];
    let n = n();
    for f in FIELDS {
        let v = f.get(pk, proof).to_fp();
        let name = f.name();
        for (what, new) in [
            (format!("{name} + 1"), v.add(&Fp::ONE)),
            (format!("{name} - 1"), v.sub(&Fp::ONE)),
            (format!("{name} + n"), v.add(&n)),
            (format!("{name} - n"), v.sub(&n)),
            (
                if matches!(f, Field::Hint) {
                    format!("-{name} (the other root)")
                } else {
                    format!("-{name}")
                },
                v.neg(),
            ),
            (format!("{name} random"), random_felt(r).to_fp()),
        ] {
            out.push((what, vec![Change::Field(f, felt(&new))]));
        }
    }
    // s at the edge of step 3's range: random changes of s almost never reach [n, p), which
    // is about 2^127 wide.
    for (what, new) in [
        ("s = n - 1", n.sub(&Fp::ONE)),
        ("s = n", n),
        ("s = p - 1", Fp::ONE.neg()),
    ] {
        out.push((what.into(), vec![Change::Field(Field::S, felt(&new))]));
    }
    // Two failures at once, one for each pair of the checks' steps: the earlier step's error
    // must win, which no single change tests.
    let failures = [
        ("pk.x + 1", Field::PkX, pk.x.to_fp().add(&Fp::ONE)),
        (
            "gamma.x + 1",
            Field::GammaX,
            proof.gamma.x.to_fp().add(&Fp::ONE),
        ),
        ("s = n", Field::S, n),
        (
            "-sqrt_ratio_hint",
            Field::Hint,
            proof.sqrt_ratio_hint.to_fp().neg(),
        ),
        ("c + 1", Field::C, proof.c.to_fp().add(&Fp::ONE)),
    ];
    for (i, (a, fa, va)) in failures.iter().enumerate() {
        for (b, fb, vb) in &failures[i + 1..] {
            out.push((
                format!("{a} and {b}"),
                vec![Change::Field(*fa, felt(va)), Change::Field(*fb, felt(vb))],
            ));
        }
    }
    out.push((
        "pk: x and y swapped".into(),
        vec![
            Change::Field(Field::PkX, pk.y),
            Change::Field(Field::PkY, pk.x),
        ],
    ));
    out.push((
        "gamma: x and y swapped".into(),
        vec![
            Change::Field(Field::GammaX, proof.gamma.y),
            Change::Field(Field::GammaY, proof.gamma.x),
        ],
    ));
    out.push((
        "c and s swapped".into(),
        vec![
            Change::Field(Field::C, proof.s),
            Change::Field(Field::S, proof.c),
        ],
    ));
    let q = random_point(r);
    out.push((
        "pk random point".into(),
        vec![
            Change::Field(Field::PkX, q.x),
            Change::Field(Field::PkY, q.y),
        ],
    ));
    let q = random_point(r);
    out.push((
        "gamma random point".into(),
        vec![
            Change::Field(Field::GammaX, q.x),
            Change::Field(Field::GammaY, q.y),
        ],
    ));
    let mut longer = alpha.to_vec();
    longer.push(Felt::from(0u64));
    out.push((
        "alpha with a 0 appended".into(),
        vec![Change::Alpha(longer)],
    ));
    if let Some(last) = alpha.last() {
        let mut other = alpha.to_vec();
        *other.last_mut().unwrap() = felt(&last.to_fp().add(&Fp::ONE));
        out.push(("alpha's last felt + 1".into(), vec![Change::Alpha(other)]));
    } else {
        // ([0] is the append above.)
        out.push((
            "alpha [1] for []".into(),
            vec![Change::Alpha(vec![Felt::from(1u64)])],
        ));
    }
    // Gamma and the hint are the honest proof's: only c and s change.
    let id = identity_proof(x, y, alpha, r);
    assert_eq!(
        (id.gamma, id.sqrt_ratio_hint),
        (proof.gamma, proof.sqrt_ratio_hint)
    );
    out.push((
        "the key holder's proof with U = V = O".into(),
        vec![Change::Field(Field::C, id.c), Change::Field(Field::S, id.s)],
    ));
    // The same with the other root as its hint: the hint's check (step 4) comes before U's
    // (step 5), which no pair above sets against each other.
    out.push((
        "the U = V = O proof with -sqrt_ratio_hint".into(),
        vec![
            Change::Field(Field::C, id.c),
            Change::Field(Field::S, id.s),
            Change::Field(Field::Hint, felt(&id.sqrt_ratio_hint.to_fp().neg())),
        ],
    ));
    out
}

fn apply(
    pk: &Point,
    alpha: &[Felt],
    proof: &Proof,
    changes: &[Change],
) -> (Point, Vec<Felt>, Proof) {
    let (mut pk, mut alpha, mut proof) = (*pk, alpha.to_vec(), *proof);
    for c in changes {
        match c {
            Change::Field(f, v) => f.set(&mut pk, &mut proof, *v),
            Change::Alpha(a) => alpha = a.clone(),
        }
    }
    (pk, alpha, proof)
}

/// The corpus of `seed`.
fn corpus(seed: u64) -> Vec<Case> {
    let mut r = TestRng(seed);
    let cases: Vec<Case> = (0..PROOFS)
        .map(|i| {
            let x = key(i, &mut r);
            let alpha = alpha(i, &mut r);
            let sk = SecretKey::from_bytes_be(&x.to_bytes_be(), &mut r).unwrap();
            let pk = sk.public_key();
            let (proof, beta) = sk.prove(&alpha, &mut r).unwrap();
            assert_eq!(verify(&pk, &alpha, &proof), Ok(beta));
            let y = Affine {
                x: pk.x.to_fp(),
                y: pk.y.to_fp(),
            };
            let mut inputs = std::collections::HashSet::new();
            let variants = variants(&x, &y, &pk, &alpha, &proof, &mut r)
                .into_iter()
                .map(|(name, changes)| {
                    let (pk2, alpha2, proof2) = apply(&pk, &alpha, &proof, &changes);
                    assert!(
                        pk2 != pk || alpha2 != alpha || proof2 != proof,
                        "proof {i}: {name} changes nothing"
                    );
                    assert!(
                        inputs.insert(format!("{pk2:?} {alpha2:?} {proof2:?}")),
                        "proof {i}: {name} repeats another variant"
                    );
                    let result = verify(&pk2, &alpha2, &proof2);
                    // Every variant is a forgery or a malformed proof: a result of Ok would be
                    // a soundness bug, which the corpus must not record as expected.
                    assert!(result.is_err(), "proof {i}: {name} verifies");
                    let must = match name.as_str() {
                        "s = n" | "s = p - 1" => Some(Error::InvalidScalar),
                        "the key holder's proof with U = V = O" => {
                            Some(Error::ProofVerificationError)
                        }
                        "the U = V = O proof with -sqrt_ratio_hint" => Some(Error::InvalidHint),
                        _ => None,
                    };
                    if let Some(e) = must {
                        assert_eq!(result, Err(e), "proof {i}: {name}");
                    }
                    Variant {
                        name,
                        changes,
                        result,
                    }
                })
                .collect();
            Case {
                pk,
                alpha,
                proof,
                beta,
                variants,
            }
        })
        .collect();
    for len in ALPHA_LENGTHS {
        assert!(
            cases.iter().any(|c| c.alpha.len() == len),
            "no proof with an alpha of {len} felts"
        );
    }
    cases
}

fn error_name(e: Error) -> &'static str {
    match e {
        Error::InvalidPublicKey => "InvalidPublicKey",
        Error::InvalidPoint => "InvalidPoint",
        Error::InvalidScalar => "InvalidScalar",
        Error::InvalidHint => "InvalidHint",
        Error::ProofVerificationError => "ProofVerificationError",
        other => panic!("verify returned {other:?}"),
    }
}

/// The Cairo rendering's result codes: 0 is Ok (beta follows), then the errors in the order of
/// the verifier's checks.
fn result_code(r: &crate::Result<Felt>) -> u8 {
    match r {
        Ok(_) => 0,
        Err(Error::InvalidPublicKey) => 1,
        Err(Error::InvalidPoint) => 2,
        Err(Error::InvalidScalar) => 3,
        Err(Error::InvalidHint) => 4,
        Err(Error::ProofVerificationError) => 5,
        Err(other) => panic!("verify returned {other:?}"),
    }
}

fn felts(a: &[Felt]) -> String {
    a.iter()
        .map(|f| format!("\"{f}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

fn counts(cases: &[Case]) -> [usize; 6] {
    let mut out = [0usize; 6];
    for c in cases {
        out[0] += 1;
        for v in &c.variants {
            out[result_code(&v.result) as usize] += 1;
        }
    }
    out
}

const RESULT_NAMES: [&str; 6] = [
    "Ok",
    "InvalidPublicKey",
    "InvalidPoint",
    "InvalidScalar",
    "InvalidHint",
    "ProofVerificationError",
];

fn json(seed: u64, cases: &[Case]) -> String {
    let mut s = String::new();
    let variants: usize = cases.iter().map(|c| c.variants.len()).sum();
    let counts = counts(cases);
    let summary = RESULT_NAMES
        .iter()
        .zip(counts)
        .map(|(n, c)| format!("\"{n}\": {c}"))
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(s, "{{").unwrap();
    writeln!(
        s,
        "  \"description\": \"The differential corpus of ECVRF-STARK-POSEIDON-SSWU-V1: proofs of the Rust prover, each with mutated variants, and the result of the Rust verify for each (an error name, or Ok with beta). Generated by rust/src/differential.rs: do not edit.\","
    )
    .unwrap();
    writeln!(s, "  \"suite\": \"ECVRF-STARK-POSEIDON-SSWU-V1\",").unwrap();
    writeln!(s, "  \"seed\": \"{seed:#018x}\",").unwrap();
    writeln!(s, "  \"proofs\": {},", cases.len()).unwrap();
    writeln!(s, "  \"variants\": {variants},").unwrap();
    writeln!(s, "  \"results\": {{{summary}}},").unwrap();
    writeln!(s, "  \"cases\": [").unwrap();
    for (i, c) in cases.iter().enumerate() {
        writeln!(s, "    {{").unwrap();
        writeln!(
            s,
            "      \"pk\": {{\"x\": \"{}\", \"y\": \"{}\"}},",
            c.pk.x, c.pk.y
        )
        .unwrap();
        writeln!(s, "      \"alpha\": [{}],", felts(&c.alpha)).unwrap();
        writeln!(
            s,
            "      \"proof\": {{\"gamma\": {{\"x\": \"{}\", \"y\": \"{}\"}}, \"c\": \"{}\", \"s\": \"{}\", \"sqrt_ratio_hint\": \"{}\"}},",
            c.proof.gamma.x, c.proof.gamma.y, c.proof.c, c.proof.s, c.proof.sqrt_ratio_hint
        )
        .unwrap();
        writeln!(s, "      \"beta\": \"{}\",", c.beta).unwrap();
        writeln!(s, "      \"variants\": [").unwrap();
        for (j, v) in c.variants.iter().enumerate() {
            let set = v
                .changes
                .iter()
                .map(|ch| match ch {
                    Change::Field(f, x) => format!("\"{}\": \"{x}\"", f.name()),
                    Change::Alpha(a) => format!("\"alpha\": [{}]", felts(a)),
                })
                .collect::<Vec<_>>()
                .join(", ");
            let result = match &v.result {
                Ok(beta) => format!("\"result\": \"Ok\", \"beta\": \"{beta}\""),
                Err(e) => format!("\"result\": \"{}\"", error_name(*e)),
            };
            let comma = if j + 1 < c.variants.len() { "," } else { "" };
            writeln!(
                s,
                "        {{\"name\": \"{}\", \"set\": {{{set}}}, {result}}}{comma}",
                v.name
            )
            .unwrap();
        }
        writeln!(s, "      ]").unwrap();
        let comma = if i + 1 < cases.len() { "," } else { "" };
        writeln!(s, "    }}{comma}").unwrap();
    }
    writeln!(s, "  ]").unwrap();
    writeln!(s, "}}").unwrap();
    s
}

/// The Cairo rendering: one constant array of felts per chunk of `CHUNK` proofs. Each proof is
/// `pk.x, pk.y, gamma.x, gamma.y, c, s, sqrt_ratio_hint, beta, alpha's length, alpha...`, then
/// its number of variants and each variant: its number of changes, each change (a field code,
/// 0 to 6 in the order of `FIELDS`, and the new value; or 7, alpha's new length and its felts),
/// then the result code (0: Ok, followed by beta; 1 to 5: the errors in the order of the
/// checks).
fn cairo(seed: u64, cases: &[Case]) -> String {
    let mut s = String::new();
    let variants: usize = cases.iter().map(|c| c.variants.len()).sum();
    writeln!(
        s,
        "// Generated by rust/src/differential.rs (the differential corpus, also in\n\
         // tools/differential/corpus.json): do not edit. The layout: `fn cairo`, in the generator.\n\
         // scarb fmt skips this file (.cairofmtignore), so the generator's output is the file.\n"
    )
    .unwrap();
    writeln!(s, "pub const SEED: felt252 = {seed:#x};").unwrap();
    writeln!(s, "pub const PROOFS: usize = {};", cases.len()).unwrap();
    writeln!(s, "pub const VARIANTS: usize = {variants};").unwrap();
    writeln!(s, "pub const CHUNK: usize = {CHUNK};").unwrap();
    let per_chunk: Vec<String> = cases
        .chunks(CHUNK)
        .map(|c| {
            c.iter()
                .map(|c| c.variants.len())
                .sum::<usize>()
                .to_string()
        })
        .collect();
    writeln!(
        s,
        "/// Each chunk's variants.\npub const CHUNK_VARIANTS: [usize; {}] = [{}];",
        per_chunk.len(),
        per_chunk.join(", ")
    )
    .unwrap();
    for (k, chunk) in cases.chunks(CHUNK).enumerate() {
        let mut body = vec![];
        for (i, c) in chunk.iter().enumerate() {
            let mut line = vec![format!("// proof {}", k * CHUNK + i)];
            let mut base: Vec<String> = [
                c.pk.x,
                c.pk.y,
                c.proof.gamma.x,
                c.proof.gamma.y,
                c.proof.c,
                c.proof.s,
                c.proof.sqrt_ratio_hint,
                c.beta,
            ]
            .iter()
            .map(|f| f.to_string())
            .collect();
            base.push(c.alpha.len().to_string());
            base.extend(c.alpha.iter().map(|f| f.to_string()));
            base.push(c.variants.len().to_string());
            line.push(base.join(", ") + ",");
            for v in &c.variants {
                let mut w = vec![v.changes.len().to_string()];
                for ch in &v.changes {
                    match ch {
                        Change::Field(f, x) => {
                            w.push(f.code().to_string());
                            w.push(x.to_string());
                        }
                        Change::Alpha(a) => {
                            w.push(ALPHA_CODE.to_string());
                            w.push(a.len().to_string());
                            w.extend(a.iter().map(|f| f.to_string()));
                        }
                    }
                }
                w.push(result_code(&v.result).to_string());
                if let Ok(beta) = &v.result {
                    w.push(beta.to_string());
                }
                line.push(w.join(", ") + ",");
            }
            body.push(line);
        }
        let len: usize = body
            .iter()
            .flatten()
            .filter(|l| !l.starts_with("//"))
            .map(|l| l.matches(',').count())
            .sum();
        writeln!(s, "\npub const CHUNK_{k}: [felt252; {len}] = [").unwrap();
        for l in body.iter().flatten() {
            writeln!(s, "    {l}").unwrap();
        }
        writeln!(s, "];").unwrap();
    }
    s
}

fn root() -> std::path::PathBuf {
    std::env::var_os("STARK_VRF_DIFFERENTIAL_ROOT").map_or_else(
        || std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".."),
        std::path::PathBuf::from,
    )
}

/// The committed corpus is what the committed seed gives; or, with
/// `STARK_VRF_DIFFERENTIAL_WRITE=1`, writes it (for `STARK_VRF_DIFFERENTIAL_SEED`, or the
/// committed seed).
#[test]
#[ignore = "reads tools/differential/ and src/test_suite/ outside the crate: run with --ignored"]
fn differential_corpus() {
    let seed = std::env::var("STARK_VRF_DIFFERENTIAL_SEED").map_or(SEED, |s| {
        let s = s.trim();
        s.strip_prefix("0x")
            .map_or_else(|| s.parse(), |h| u64::from_str_radix(h, 16))
            .expect("STARK_VRF_DIFFERENTIAL_SEED: a u64, decimal or 0x-prefixed hex")
    });
    let cases = corpus(seed);
    let files = [(JSON, json(seed, &cases)), (CAIRO, cairo(seed, &cases))];
    let root = root();
    let counts = counts(&cases);
    println!("seed {seed:#x}: {PROOFS} proofs and their variants: {counts:?} ({RESULT_NAMES:?})");
    let write = match std::env::var("STARK_VRF_DIFFERENTIAL_WRITE").as_deref() {
        Err(_) | Ok("" | "0") => false,
        Ok("1") => true,
        Ok(v) => panic!("STARK_VRF_DIFFERENTIAL_WRITE={v}: 1 writes, 0 or unset checks"),
    };
    if write {
        for (path, text) in &files {
            std::fs::write(root.join(path), text).unwrap();
            println!("wrote {path}");
        }
        return;
    }
    assert_eq!(
        seed, SEED,
        "set STARK_VRF_DIFFERENTIAL_WRITE=1 to write another seed's corpus"
    );
    for (path, text) in &files {
        let on_disk = std::fs::read_to_string(root.join(path))
            .unwrap_or_else(|e| panic!("{path}: {e}; set STARK_VRF_DIFFERENTIAL_ROOT"));
        assert!(
            on_disk == *text,
            "{path} is not the corpus of seed {seed:#x}: run with STARK_VRF_DIFFERENTIAL_WRITE=1"
        );
    }
}
