//! Cross-implementation vectors: `vectors/ecvrf.json`, shared with the Cairo verifier.
//!
//! - The prover must reproduce every vector exactly from its `(sk, alpha)`: pk, gamma, c,
//!   s, the square-root hint, beta and the hash-to-curve point H.
//! - `src/test_suite/vectors.cairo` must be the rendering of these live outputs, so the
//!   Cairo tests, which verify each vector, verify what this prover makes today.
//!
//! After an intended change, `UPDATE_VECTORS=1 cargo test --test vectors` rewrites the Cairo
//! file; run `scarb fmt` afterwards (the comparison ignores formatting).

use std::path::PathBuf;

use ark_ec::{
    hashing::{
        curve_maps::swu::{SWUConfig, SWUMap},
        map_to_curve_hasher::MapToCurve,
    },
    short_weierstrass::{Affine, SWCurveConfig},
};
use ark_ff::{BigInteger, Field, One, PrimeField, Zero};
use serde_json::Value;
use stark_vrf::{
    error::Error,
    field_element_from_base_field, field_element_from_scalar_field, generate_public_key,
    hash::{HashToField, PoseidonHash},
    BaseField, ScalarField, SecretKey, StarkCurve, StarkVRF,
};
use starknet_crypto::Felt;

const JSON: &str = include_str!("../../vectors/ecvrf.json");

fn felt(v: &Value) -> Felt {
    Felt::from_hex(v.as_str().expect("hex string")).expect("hex felt")
}

fn base(v: &Value) -> BaseField {
    BaseField::from_be_bytes_mod_order(&felt(v).to_bytes_be())
}

fn hex(f: Felt) -> String {
    format!("{f:#x}")
}

fn hex_b(x: &BaseField) -> String {
    hex(field_element_from_base_field(x))
}

fn hex_s(x: &ScalarField) -> String {
    hex(field_element_from_scalar_field(x))
}

/// gx1 = g(x1) of the simplified SWU map (RFC 9380, A = 1) for `u`: the hint is a square
/// root of gx1, or of Z * gx1 when gx1 is not a square.
fn gx1(u: BaseField) -> BaseField {
    let (a, b, z) = (
        StarkCurve::COEFF_A,
        StarkCurve::COEFF_B,
        <StarkCurve as SWUConfig>::ZETA,
    );
    let tv1 = z * u * u;
    let tv2 = tv1 * tv1 + tv1;
    let tv3 = b * (tv2 + BaseField::one());
    let tv4 = a * if tv2.is_zero() { z } else { -tv2 };
    let tv6 = tv4 * tv4;
    ((tv3 * tv3 + a * tv6) * tv3 + b * tv6 * tv4) / (tv6 * tv4)
}

/// One vector as the prover makes it now.
struct Live {
    pk: Affine<StarkCurve>,
    alpha: Vec<Felt>,
    gamma: Affine<StarkCurve>,
    c: ScalarField,
    s: ScalarField,
    hint: BaseField,
    beta: BaseField,
    h: Affine<StarkCurve>,
    gx1_square: bool,
}

fn prove(v: &Value) -> Live {
    let sk_bytes = felt(&v["sk"]).to_bytes_be();
    let sk = ScalarField::from_be_bytes_mod_order(&sk_bytes);
    assert_eq!(
        sk.into_bigint().to_bytes_be(),
        sk_bytes,
        "sk below the curve order"
    );
    let alpha: Vec<Felt> = v["alpha"].as_array().unwrap().iter().map(felt).collect();
    let alpha_b: Vec<BaseField> = v["alpha"].as_array().unwrap().iter().map(base).collect();

    let pk = generate_public_key(sk);
    let vrf = StarkVRF::new(pk).unwrap();
    let (gamma, c, s) = vrf
        .prove(&SecretKey::from_scalar(sk).unwrap(), &alpha_b)
        .unwrap();
    vrf.verify(&(gamma, c, s), &alpha_b).unwrap();
    let hint = vrf.hash_to_sqrt_ratio_hint(&alpha_b);
    let beta = vrf.proof_to_hash(&(gamma, c, s)).unwrap();

    let mut buf = vec![pk.x, pk.y, BaseField::one()];
    buf.extend_from_slice(&alpha_b);
    let u = PoseidonHash.hash_to_base(&buf);
    let h: Affine<StarkCurve> = SWUMap::<StarkCurve>::map_to_curve(u).unwrap();
    let gx1_square = hint.square() == gx1(u);
    assert!(gx1_square || hint.square() == <StarkCurve as SWUConfig>::ZETA * gx1(u));
    Live {
        pk,
        alpha,
        gamma,
        c,
        s,
        hint,
        beta,
        h,
        gx1_square,
    }
}

fn vectors() -> Vec<Value> {
    let doc: Value = serde_json::from_str(JSON).unwrap();
    doc["vectors"].as_array().unwrap().clone()
}

#[test]
fn prover_reproduces_the_vectors() {
    let vs = vectors();
    assert_eq!(vs.len(), 16);
    let (mut squares, mut lengths) = (0, std::collections::BTreeSet::new());
    for (i, v) in vs.iter().enumerate() {
        let l = prove(v);
        assert_eq!(hex_b(&l.pk.x), v["pk"]["x"], "pk.x {i}");
        assert_eq!(hex_b(&l.pk.y), v["pk"]["y"], "pk.y {i}");
        assert_eq!(hex_b(&l.gamma.x), v["gamma"]["x"], "gamma.x {i}");
        assert_eq!(hex_b(&l.gamma.y), v["gamma"]["y"], "gamma.y {i}");
        assert_eq!(hex_s(&l.c), v["c"], "c {i}");
        assert_eq!(hex_s(&l.s), v["s"], "s {i}");
        assert_eq!(hex_b(&l.hint), v["sqrt_ratio_hint"], "hint {i}");
        assert_eq!(hex_b(&l.beta), v["beta"], "beta {i}");
        assert_eq!(hex_b(&l.h.x), v["h"]["x"], "h.x {i}");
        assert_eq!(hex_b(&l.h.y), v["h"]["y"], "h.y {i}");
        assert_eq!(Value::Bool(l.gx1_square), v["gx1_square"], "branch {i}");
        squares += l.gx1_square as usize;
        lengths.insert(l.alpha.len());
    }
    // Both SSWU branches, and alpha lengths from 0 to 31.
    assert!(squares > 0 && squares < vs.len());
    assert_eq!(lengths.first(), Some(&0));
    assert_eq!(lengths.last(), Some(&31));
}

/// Each vector's proof fails for another alpha: the first element changed, and, separately,
/// the last element removed (for the empty alpha, one element appended instead).
#[test]
fn proofs_for_other_alphas_fail() {
    for v in vectors() {
        let l = prove(&v);
        let vrf = StarkVRF::new(l.pk).unwrap();
        let proof = (l.gamma, l.c, l.s);
        let fails = |alpha: &[BaseField]| {
            matches!(
                vrf.verify(&proof, alpha),
                Err(Error::ProofVerificationError)
            )
        };
        let alpha: Vec<BaseField> = v["alpha"].as_array().unwrap().iter().map(base).collect();
        if alpha.is_empty() {
            assert!(fails(&[BaseField::zero()]));
            continue;
        }
        let mut changed = alpha.clone();
        changed[0] += BaseField::one();
        assert!(fails(&changed));
        assert!(fails(&alpha[..alpha.len() - 1]));
    }
}

#[test]
fn map_to_curve_vectors() {
    let doc: Value = serde_json::from_str(JSON).unwrap();
    let maps = doc["map_to_curve"].as_array().unwrap();
    assert_eq!(maps[0]["u"], "0x0", "the exceptional tv2 = 0 case");
    for m in maps {
        let u = base(&m["u"]);
        let p: Affine<StarkCurve> = SWUMap::<StarkCurve>::map_to_curve(u).unwrap();
        assert_eq!(hex_b(&p.x), m["x"]);
        assert_eq!(hex_b(&p.y), m["y"]);
        let hint = base(&m["sqrt_ratio_hint"]);
        let square = m["gx1_square"].as_bool().unwrap();
        let target = if square {
            gx1(u)
        } else {
            <StarkCurve as SWUConfig>::ZETA * gx1(u)
        };
        assert_eq!(hint.square(), target);
    }
}

fn point(name: &str, p: &Affine<StarkCurve>, indent: &str) -> String {
    format!(
        "{indent}{name}: Point {{\n{indent}    x: {},\n{indent}    y: {},\n{indent}}},\n",
        hex_b(&p.x),
        hex_b(&p.y)
    )
}

/// The Cairo vectors file for the live outputs (and the JSON's map_to_curve vectors).
fn render() -> String {
    let mut out = String::from(
        "// Generated by rust/tests/vectors.rs from vectors/ecvrf.json and the Rust prover's\n\
         // live outputs. Do not edit: run `UPDATE_VECTORS=1 cargo test --test vectors` in rust/,\n\
         // then `scarb fmt`.\n\
         use crate::{Point, Proof};\n\n\
         #[derive(Drop, Clone)]\n\
         pub struct Vector {\n    pub pk: Point,\n    pub alpha: Span<felt252>,\n    pub proof: Proof,\n    \
         pub beta: felt252,\n    pub h: Point,\n    pub gx1_square: bool,\n}\n\n\
         pub fn vectors() -> Array<Vector> {\n    array![\n",
    );
    for v in vectors() {
        let l = prove(&v);
        let alpha: Vec<String> = l.alpha.iter().map(|a| hex(*a)).collect();
        out.push_str("        Vector {\n");
        out.push_str(&point("pk", &l.pk, "            "));
        out.push_str(&format!(
            "            alpha: array![{}].span(),\n",
            alpha.join(", ")
        ));
        out.push_str("            proof: Proof {\n");
        out.push_str(&point("gamma", &l.gamma, "                "));
        out.push_str(&format!("                c: {},\n", hex_s(&l.c)));
        out.push_str(&format!("                s: {},\n", hex_s(&l.s)));
        out.push_str(&format!(
            "                sqrt_ratio_hint: {},\n",
            hex_b(&l.hint)
        ));
        out.push_str("            },\n");
        out.push_str(&format!("            beta: {},\n", hex_b(&l.beta)));
        out.push_str(&point("h", &l.h, "            "));
        out.push_str(&format!("            gx1_square: {},\n", l.gx1_square));
        out.push_str("        },\n");
    }
    out.push_str("    ]\n}\n\n");
    out.push_str(
        "// (u, sqrt_ratio_hint, x, y): arkworks' SWUMap::map_to_curve(u); u = 0 is the exceptional\n\
         // tv2 = 0 case.\n\
         pub fn map_vectors() -> Array<(felt252, felt252, felt252, felt252)> {\n    array![\n",
    );
    let doc: Value = serde_json::from_str(JSON).unwrap();
    for m in doc["map_to_curve"].as_array().unwrap() {
        out.push_str(&format!(
            "        ({}, {}, {}, {}),\n",
            hex(felt(&m["u"])),
            hex(felt(&m["sqrt_ratio_hint"])),
            hex(felt(&m["x"])),
            hex(felt(&m["y"]))
        ));
    }
    out.push_str("    ]\n}\n");
    out
}

/// Formatting-insensitive form: no whitespace, no trailing commas.
fn normalize(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    s.replace(",}", "}").replace(",]", "]").replace(",)", ")")
}

#[test]
fn cairo_vectors_are_the_live_outputs() {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "src",
        "test_suite",
        "vectors.cairo",
    ]
    .iter()
    .collect();
    let rendered = render();
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::write(&path, rendered).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap();
    assert!(
        normalize(&committed) == normalize(&rendered),
        "{} is stale: run `UPDATE_VECTORS=1 cargo test --test vectors`, then `scarb fmt`",
        path.display()
    );
}
