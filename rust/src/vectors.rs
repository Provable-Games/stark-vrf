//! The suite's normative vectors, `vectors/ecvrf-v1.json` (the specification, section 18),
//! written by the reference implementation in `tools/reference/`: every value is reproduced,
//! intermediates included, through the internal functions that `prove` and `verify` are made
//! of, and every rejection gives exactly its error. The proofs and the rejections also go
//! through the public API alone (`SecretKey`, `verify`, `Felt`'s parsing and `Display`), so
//! that its conversions at the boundary are held to the same values.
//!
//! The crate reads the file through `rust/vectors/ecvrf-v1.json`, a symlink to the repository's,
//! which the package carries as a file. `STARK_VRF_VECTORS` overrides its path (for tools that
//! test a copy of `rust/`, such as cargo-mutants, where the link points outside the copy).

use serde_json::Value;

use crate::ct::field::{Fp, Fs, Modulus, StarkN, StarkP, SWU_Z};
use crate::ct::ladder::ct_mul;
use crate::ct::map::{map_to_curve_checked, map_to_curve_ct};
use crate::ct::point::{Affine, B, GENERATOR};
use crate::ct::poseidon::Hasher;
use crate::ct::secret::{key_from_bytes_be, SecretScalar};
use crate::ct::test_support::TestRng;
use crate::ct::vrf::{
    challenge, challenge_matches, hash_to_field, nonce, nonce_range, proof_to_hash, prove,
    scalar_s, sub_mul, verify, Error, ProofParts, DST_BETA, DST_CHALLENGE, DST_H2C, DST_NONCE,
    SUITE_STRING,
};
use crate::{Felt, Point, Proof, SecretKey};

pub(crate) fn vectors() -> Value {
    let path = std::env::var_os("STARK_VRF_VECTORS").map_or_else(
        || std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/ecvrf-v1.json"),
        std::path::PathBuf::from,
    );
    let read = |p: &std::path::Path| {
        std::fs::read_to_string(p).unwrap_or_else(|e| {
            panic!(
                "{}: {e}; set STARK_VRF_VECTORS to the vectors' path",
                p.display()
            )
        })
    };
    let mut text = read(&path);
    // A checkout without symlinks (Git's `core.symlinks = false`, the default on Windows)
    // writes the link's target, a relative path, as the file's text: follow it.
    if !text.trim_start().starts_with('{') {
        let target = path.parent().unwrap().join(text.trim());
        text = read(&target);
    }
    serde_json::from_str(&text).unwrap()
}

/// 32 big-endian bytes of a hex string of at most 64 digits.
fn bytes(s: &str) -> [u8; 32] {
    let digits = s.strip_prefix("0x").expect("0x-prefixed");
    assert!(!digits.is_empty() && digits.len() <= 64, "{s}");
    let padded = format!("{digits:0>64}");
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&padded[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// The felt of a hex value, which must be below `p`.
pub(crate) fn fp(v: &Value) -> Fp {
    let s = v.as_str().unwrap();
    let (x, below) = Fp::from_bytes_be_checked(&bytes(s));
    assert_eq!(below, !0, "{s} is not a felt");
    x
}

/// The scalar of a hex value, which must be below `n`.
pub(crate) fn fs(v: &Value) -> Fs {
    let s = v.as_str().unwrap();
    let (x, below) = Fs::from_bytes_be_checked(&bytes(s));
    assert_eq!(below, !0, "{s} is not below n");
    x
}

pub(crate) fn point(v: &Value) -> Affine {
    Affine {
        x: fp(&v["x"]),
        y: fp(&v["y"]),
    }
}

pub(crate) fn alpha(v: &Value) -> Vec<[u8; 32]> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|a| fp(a).to_bytes_be())
        .collect()
}

/// The vectors' encoding of a felt: lowercase hex, `0x`, no leading zeros.
pub(crate) fn hex(x: &Fp) -> String {
    hex_bytes(&x.to_bytes_be())
}

pub(crate) fn hex_s(x: &Fs) -> String {
    hex_bytes(&x.to_bytes_be())
}

fn hex_bytes(b: &[u8; 32]) -> String {
    let s: String = b.iter().map(|b| format!("{b:02x}")).collect();
    let t = s.trim_start_matches('0');
    format!("0x{}", if t.is_empty() { "0" } else { t })
}

fn hex_limbs(l: &[u64; 4]) -> String {
    let mut b = [0u8; 32];
    for (i, x) in l.iter().enumerate() {
        b[24 - 8 * i..32 - 8 * i].copy_from_slice(&x.to_be_bytes());
    }
    hex_bytes(&b)
}

/// A point as the vectors write it.
pub(crate) fn json_point(p: &Affine) -> Value {
    serde_json::json!({ "x": hex(&p.x), "y": hex(&p.y) })
}

pub(crate) fn proof(v: &Value) -> ProofParts {
    ProofParts {
        gamma: point(&v["Gamma"]),
        c: fp(&v["c"]),
        s: fp(&v["s"]),
        hint: fp(&v["hint"]),
    }
}

pub(crate) fn error(name: &str) -> Error {
    match name {
        "InvalidPublicKey" => Error::InvalidPublicKey,
        "InvalidPoint" => Error::InvalidPoint,
        "InvalidScalar" => Error::InvalidScalar,
        "InvalidHint" => Error::InvalidHint,
        "ProofVerificationError" => Error::ProofVerificationError,
        "NonceOutOfRange" => Error::NonceOutOfRange,
        "InvalidSecretKey" => Error::InvalidSecretKey,
        other => panic!("unknown error {other}"),
    }
}

/// `short_string(s)`: the big-endian integer of the ASCII bytes of `s` (at most 31 bytes).
fn short_string(s: &[u8]) -> Fp {
    assert!(s.len() <= 31);
    let mut b = [0u8; 32];
    b[32 - s.len()..].copy_from_slice(s);
    Fp::from_bytes_be_checked(&b).0
}

/// The suite string, the four DSTs (each `short_string(SUITE_STRING || tag)`), and the
/// parameters of section 2.
#[test]
fn the_metadata_is_the_suite_s() {
    let v = vectors();
    assert_eq!(v["suite"], SUITE_STRING);
    let dsts = [
        ("h2c", DST_H2C, 1u8),
        ("challenge", DST_CHALLENGE, 2),
        ("beta", DST_BETA, 3),
        ("nonce", DST_NONCE, 4),
    ];
    for (name, dst, tag) in dsts {
        assert_eq!(v["dst"][name], hex(&dst), "{name}");
        let mut s = SUITE_STRING.as_bytes().to_vec();
        s.push(tag);
        assert_eq!(hex(&short_string(&s)), hex(&dst), "{name}");
    }
    let p = &v["parameters"];
    assert_eq!(p["p"], hex_limbs(&StarkP::M));
    assert_eq!(p["n"], hex_limbs(&StarkN::M));
    assert_eq!(p["A"], "0x1");
    assert_eq!(p["B"], hex(&B));
    assert_eq!(p["G"], json_point(&GENERATOR));
    assert_eq!(p["cofactor"], "0x1");
    assert_eq!(p["Z"], hex(&SWU_Z));
}

/// Each `u`: the point and the canonical hint of the prover's map, the branch and the point
/// of the verifier's checked map, and the negated hint rejected.
#[test]
fn map_vectors() {
    let v = vectors();
    let maps = v["map_to_curve"].as_array().unwrap();
    assert!(maps.len() >= 17);
    for m in maps {
        let name = &m["name"];
        let u = fp(&m["u"]);
        let (h, hint) = map_to_curve_ct(&u);
        assert_eq!(json_point(&h), m["H"], "{name}");
        assert_eq!(hex(&hint), m["hint"], "{name}");
        let checked = map_to_curve_checked(&u, &hint);
        assert_eq!(checked.ok, !0, "{name}");
        assert_eq!(json_point(&checked.point), m["H"], "{name}");
        assert_eq!(checked.gx1_square == !0, m["gx1_square"], "{name}");
        assert_eq!(hex(&hint.neg()), m["negated_hint"], "{name}");
        assert_eq!(map_to_curve_checked(&u, &hint.neg()).ok, 0, "{name}");
    }
}

/// Each proof vector, verified: verify's intermediates (`u`, `H` and its branch, `U`, `V`,
/// `c`) are the vector's, it returns the vector's beta, and the negated hint is
/// `InvalidHint`.
#[test]
fn proof_vectors_verify() {
    let v = vectors();
    let proofs = v["proofs"].as_array().unwrap();
    assert!(proofs.len() >= 100);
    for t in proofs {
        let name = &t["name"];
        let y = point(&t["Y"]);
        let alpha = alpha(&t["alpha"]);
        let p = proof(t);
        let u = hash_to_field(&y, &alpha);
        assert_eq!(hex(&u), t["u"], "{name}");
        let h = map_to_curve_checked(&u, &p.hint);
        assert_eq!(h.ok, !0, "{name}");
        assert_eq!(json_point(&h.point), t["H"], "{name}");
        assert_eq!(h.gx1_square == !0, t["gx1_square"], "{name}");
        let (u_point, u_identity) = sub_mul(&p.s, &GENERATOR, &p.c, &y).to_affine_masked();
        assert_eq!(u_identity, 0);
        assert_eq!(json_point(&u_point), t["U"], "{name}");
        let (v_point, v_identity) = sub_mul(&p.s, &h.point, &p.c, &p.gamma).to_affine_masked();
        assert_eq!(v_identity, 0);
        assert_eq!(json_point(&v_point), t["V"], "{name}");
        let c = challenge(&y, &h.point, &p.gamma, &u_point, &v_point);
        assert_eq!(hex(&c), t["c"], "{name}");
        assert_eq!(hex(&proof_to_hash(&p.gamma)), t["beta"], "{name}");
        let beta = verify(&y, &alpha, &p).unwrap();
        assert_eq!(hex(&beta), t["beta"], "{name}");
        let negated = ProofParts {
            hint: p.hint.neg(),
            ..p
        };
        assert_eq!(
            verify(&y, &alpha, &negated).err(),
            Some(Error::InvalidHint),
            "{name}"
        );
    }
}

/// Each rejection vector gives exactly its error.
#[test]
fn rejection_vectors() {
    let v = vectors();
    let rejections = v["rejections"].as_array().unwrap();
    assert!(rejections.len() >= 100);
    let mut seen = std::collections::BTreeSet::new();
    for t in rejections {
        let want = t["error"].as_str().unwrap();
        seen.insert(want);
        let got = verify(&point(&t["Y"]), &alpha(&t["alpha"]), &proof(t));
        assert_eq!(got.err(), Some(error(want)), "{}", t["name"]);
    }
    assert_eq!(seen.len(), 5, "every verifier error: {seen:?}");
}

/// `U = s G - c Y` is the vector's, for `c` and for its alias, the other felt congruent to it
/// mod `n`.
#[test]
fn u_point_vectors() {
    let v = vectors();
    for t in v["functions"]["u_point"].as_array().unwrap() {
        let (s, y) = (fp(&t["s"]), point(&t["Y"]));
        for c in [&t["c"], &t["c_alias"]] {
            let (u, identity) = sub_mul(&s, &GENERATOR, &fp(c), &y).to_affine_masked();
            assert_eq!(identity, 0);
            assert_eq!(json_point(&u), t["U"], "{} with c = {c}", t["name"]);
        }
    }
}

/// `U = s G - c Y` and `V = s H - c Gamma` at the edges: one product the identity, and `c` at
/// or above `n`.
#[test]
fn uv_points_vectors() {
    let v = vectors();
    for t in v["functions"]["uv_points"].as_array().unwrap() {
        let name = &t["name"];
        let (s, c) = (fp(&t["s"]), fp(&t["c"]));
        let (u, ui) = sub_mul(&s, &GENERATOR, &c, &point(&t["Y"])).to_affine_masked();
        let (vv, vi) = sub_mul(&s, &point(&t["H"]), &c, &point(&t["Gamma"])).to_affine_masked();
        assert_eq!((ui, vi), (0, 0), "{name}");
        assert_eq!(json_point(&u), t["U"], "{name}");
        assert_eq!(json_point(&vv), t["V"], "{name}");
    }
}

/// Step 7's comparison is as felts.
#[test]
fn challenge_compare_vectors() {
    let v = vectors();
    for t in v["functions"]["challenge_compare"].as_array().unwrap() {
        let equal = challenge_matches(&fp(&t["c"]), &fp(&t["c_prime"])) == !0;
        assert_eq!(equal, t["equal"], "{}", t["name"]);
    }
}

/// Each proof vector, proved: every intermediate of section 11 (`Y`, `u`, `H`, the hint,
/// Gamma, `k`, `U`, `V`, `c`, `s`, beta) from the functions `prove` is made of, and `prove`'s
/// own outputs, are the vector's.
#[test]
fn proof_vectors_prove() {
    let v = vectors();
    let mut rng = TestRng(7);
    for t in v["proofs"].as_array().unwrap() {
        let name = &t["name"];
        let alpha = alpha(&t["alpha"]);
        let mut x = SecretScalar::new(Fs::ZERO);
        let y = key_from_bytes_be(&fs(&t["x"]).to_bytes_be(), &mut rng, &mut x).unwrap();
        assert_eq!(json_point(&y), t["Y"], "{name}");
        let u = hash_to_field(&y, &alpha);
        assert_eq!(hex(&u), t["u"], "{name}");
        let (h, hint) = map_to_curve_ct(&u);
        assert_eq!(json_point(&h), t["H"], "{name}");
        assert_eq!(hex(&hint), t["hint"], "{name}");
        let gamma = ct_mul(&h, x.expose(), &mut rng).unwrap();
        assert_eq!(json_point(&gamma), t["Gamma"], "{name}");
        let mut k = SecretScalar::new(Fs::ZERO);
        let k_ok = nonce(x.expose(), &h, &mut k);
        assert_eq!(k_ok, !0, "{name}");
        assert_eq!(hex_s(k.expose()), t["k"], "{name}");
        let u_point = ct_mul(&GENERATOR, k.expose(), &mut rng).unwrap();
        assert_eq!(json_point(&u_point), t["U"], "{name}");
        let v_point = ct_mul(&h, k.expose(), &mut rng).unwrap();
        assert_eq!(json_point(&v_point), t["V"], "{name}");
        let c = challenge(&y, &h, &gamma, &u_point, &v_point);
        assert_eq!(hex(&c), t["c"], "{name}");
        let s = scalar_s(k.expose(), &c, x.expose());
        assert_eq!(hex_s(&s), t["s"], "{name}");
        assert_eq!(hex(&proof_to_hash(&gamma)), t["beta"], "{name}");

        let (p, beta) = prove(&x, &y, &alpha, &mut rng).unwrap();
        assert_eq!(json_point(&p.gamma), t["Gamma"], "{name}");
        assert_eq!(hex(&p.c), t["c"], "{name}");
        assert_eq!(hex(&p.s), t["s"], "{name}");
        assert_eq!(hex(&p.hint), t["hint"], "{name}");
        assert_eq!(hex(&beta), t["beta"], "{name}");
    }
}

/// Section 8's range check: `k_int` in `[1, n)` is the nonce; 0, `n`, `n + 1` and `p - 1` are
/// `NonceOutOfRange`.
#[test]
fn nonce_range_vectors() {
    let v = vectors();
    let cases = v["functions"]["nonce_range"].as_array().unwrap();
    assert!(cases.len() >= 4);
    for t in cases {
        let mut k = SecretScalar::new(Fs::ZERO);
        let ok = nonce_range(&fp(&t["k_int"]), &mut k);
        let got = if ok == !0 {
            hex_s(k.expose())
        } else {
            "NonceOutOfRange".to_string()
        };
        assert_eq!(got, t["result"], "{}", t["name"]);
    }
}

/// `s = (k + c x) mod n` with `c` up to `p - 1`, and with `k + c x = n` exactly.
#[test]
fn scalar_s_vectors() {
    let v = vectors();
    for t in v["functions"]["scalar_s"].as_array().unwrap() {
        let s = scalar_s(&fs(&t["k"]), &fp(&t["c"]), &fs(&t["x"]));
        assert_eq!(hex_s(&s), t["s"], "{}", t["name"]);
    }
}

/// `R(i, j)` of the digest: SHA-256 of the seed and two big-endian 32-bit integers, as
/// little-endian limbs of the big-endian integer.
fn digest_r(i: u32, j: u32) -> [u64; 4] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"ECVRF-STARK-POSEIDON-SSWU-V1 differential digest");
    h.update(i.to_be_bytes());
    h.update(j.to_be_bytes());
    let b: [u8; 32] = h.finalize().into();
    core::array::from_fn(|l| u64::from_be_bytes(b[24 - 8 * l..32 - 8 * l].try_into().unwrap()))
}

/// `a mod m` for `m > 2^251` (so at most 31 subtractions), little-endian limbs.
fn rem(mut a: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let ge = |a: &[u64; 4]| {
        (0..4).rev().map(|i| a[i].cmp(&m[i])).find(|o| o.is_ne()) != Some(core::cmp::Ordering::Less)
    };
    while ge(&a) {
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d, b1) = a[i].overflowing_sub(m[i]);
            let (d, b2) = d.overflowing_sub(borrow);
            a[i] = d;
            borrow = u64::from(b1 | b2);
        }
    }
    a
}

/// A felt of the vectors through the public parser, [`Felt::from_hex`].
fn public_felt(v: &Value) -> Felt {
    let s = v.as_str().unwrap();
    Felt::from_hex(s).unwrap_or_else(|| panic!("{s} is not a felt"))
}

fn public_point(v: &Value) -> Point {
    Point {
        x: public_felt(&v["x"]),
        y: public_felt(&v["y"]),
    }
}

fn public_alpha(v: &Value) -> Vec<Felt> {
    v.as_array().unwrap().iter().map(public_felt).collect()
}

fn public_proof(v: &Value) -> Proof {
    Proof {
        gamma: public_point(&v["Gamma"]),
        c: public_felt(&v["c"]),
        s: public_felt(&v["s"]),
        sqrt_ratio_hint: public_felt(&v["hint"]),
    }
}

/// A public point as the vectors write it, through `Felt`'s `Display`.
fn json_public_point(p: &Point) -> Value {
    serde_json::json!({ "x": p.x.to_string(), "y": p.y.to_string() })
}

/// Each proof vector through the public API alone: the key from the vector's 32 bytes
/// (`SecretKey::from_bytes_be`) and its public key, `prove`'s proof and beta, field by field
/// as the vectors write them (`Felt`'s `Display`), and the public `verify` of that proof and of
/// the vector's own (parsed with `Felt::from_hex`), each giving the vector's beta.
#[test]
fn proof_vectors_through_the_public_api() {
    let v = vectors();
    let proofs = v["proofs"].as_array().unwrap();
    assert!(proofs.len() >= 100);
    let mut rng = TestRng(8);
    for t in proofs {
        let name = &t["name"];
        let key = SecretKey::from_bytes_be(&bytes(t["x"].as_str().unwrap()), &mut rng).unwrap();
        let y = key.public_key();
        assert_eq!(json_public_point(&y), t["Y"], "{name}");
        let alpha = public_alpha(&t["alpha"]);
        let (p, beta) = key.prove(&alpha, &mut rng).unwrap();
        assert_eq!(json_public_point(&p.gamma), t["Gamma"], "{name}");
        assert_eq!(p.c.to_string(), t["c"], "{name}");
        assert_eq!(p.s.to_string(), t["s"], "{name}");
        assert_eq!(p.sqrt_ratio_hint.to_string(), t["hint"], "{name}");
        assert_eq!(beta.to_string(), t["beta"], "{name}");
        assert_eq!(p, public_proof(t), "{name}");
        assert_eq!(crate::verify(&y, &alpha, &p), Ok(beta), "{name}");
        let parsed = crate::verify(&public_point(&t["Y"]), &alpha, &public_proof(t));
        assert_eq!(
            parsed.map(|b| b.to_string()).as_deref(),
            Ok(t["beta"].as_str().unwrap()),
            "{name}"
        );
    }
}

/// Each rejection vector through the public `verify`, its inputs parsed with
/// `Felt::from_hex`: exactly its error.
#[test]
fn rejection_vectors_through_the_public_api() {
    let v = vectors();
    let rejections = v["rejections"].as_array().unwrap();
    assert!(rejections.len() >= 100);
    for t in rejections {
        let got = crate::verify(
            &public_point(&t["Y"]),
            &public_alpha(&t["alpha"]),
            &public_proof(t),
        );
        assert_eq!(
            got.err(),
            Some(error(t["error"].as_str().unwrap())),
            "{}",
            t["name"]
        );
    }
}

/// One entry of the digest: `x`, alpha, and the proof's fold into `d`, or `None` if prove
/// fails with `NonceOutOfRange`.
fn digest_step(i: u32, d: &Fp, rng: &mut TestRng) -> (Fs, Vec<[u8; 32]>, Option<Fp>) {
    let mut n1 = StarkN::M;
    n1[0] -= 1;
    let x = Fs::from_canonical(&rem(digest_r(i, 0), n1)).add(&Fs::ONE);
    // R mod 17: 2^64 = (2^8)^8 = 1 mod 17, so the sum of the limbs mod 17
    let len = (digest_r(i, 1).iter().map(|l| l % 17).sum::<u64>() % 17) as u32;
    let alpha: Vec<[u8; 32]> = (0..len)
        .map(|j| Fp::from_canonical(&rem(digest_r(i, j + 2), StarkP::M)).to_bytes_be())
        .collect();
    let mut sk = SecretScalar::new(Fs::ZERO);
    let y = key_from_bytes_be(&x.to_bytes_be(), rng, &mut sk).unwrap();
    let out = match prove(&sk, &y, &alpha, rng) {
        Ok((p, beta)) => {
            let mut h = Hasher::new();
            h.update(d).update(&y.x).update(&y.y);
            h.update(&p.gamma.x)
                .update(&p.gamma.y)
                .update(&p.c)
                .update(&p.s);
            h.update(&p.hint).update(&beta);
            Some(h.finalize())
        }
        Err(Error::NonceOutOfRange) => None,
        Err(e) => panic!("entry {i}: {e}"),
    };
    (x, alpha, out)
}

/// The digest of `count` entries, checking the vectors' first steps on the way.
fn digest(count: u32, v: &Value) -> Fp {
    let steps = v["digest"]["first_steps"].as_array().unwrap();
    let mut rng = TestRng(9);
    let mut d = Fp::ZERO;
    for i in 0..count {
        let (x, alpha, next) = digest_step(i, &d, &mut rng);
        if let Some(next) = next {
            d = next;
        }
        if let Some(step) = steps.get(i as usize) {
            assert_eq!(step["i"], i);
            assert_eq!(hex_s(&x), step["x"], "entry {i}");
            let a: Vec<String> = alpha.iter().map(hex_bytes).collect();
            assert_eq!(serde_json::json!(a), step["alpha"], "entry {i}");
            assert_eq!(hex(&d), step["d"], "entry {i}");
        }
    }
    d
}

/// The digest of 64 proofs (section 18, item 6).
#[test]
fn digest_of_64_proofs() {
    let v = vectors();
    assert_eq!(v["digest"]["count"], 64);
    assert_eq!(hex(&digest(64, &v)), v["digest"]["value"]);
}

/// The digest of 10,000 proofs: minutes in a debug build, so ignored by default. Run it with
/// `cargo test --release --lib -- --ignored digest_of_10000_proofs`.
#[test]
#[ignore]
fn digest_of_10000_proofs() {
    let v = vectors();
    assert_eq!(v["digest_large"]["count"], 10_000);
    assert_eq!(hex(&digest(10_000, &v)), v["digest_large"]["value"]);
}
