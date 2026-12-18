//! The verifier's own checks beyond the vectors: `s < n` at its edges, `hash_to_curve`'s key
//! check, the hashes' framing, and a sweep for the claim that `verify` never panics.
use core::ec::{EcPoint, EcPointImpl, EcPointTrait, ec_point_unwrap, stark_curve};
use core::poseidon::{hades_permutation, poseidon_hash_span};
use crate::ecvrf::{
    DST_BETA, DST_CHALLENGE, DST_H2C, Verifier, challenge, challenge_matches, hash_to_curve,
    hash_to_field, map_to_curve_nz, proof_to_hash, scalar_below_n,
};
use crate::error::Error;
use crate::math::B;
use crate::{ECVRFImpl, Point, Proof};
use super::vectors_v1::{N, ProofVector, RejectionVector, proofs, rejections};

const TWO_128: felt252 = 0x100000000000000000000000000000000;
const P_MINUS_N: felt252 = 0x487eed9235184dcde1995dbe5239b2d2;

/// s < n as integers, computed independently of `scalar_below_n`, with a u256.
fn below_n(s: felt252) -> bool {
    let s: u256 = s.into();
    let n: u256 = N.into();
    s < n
}

/// y^2 = x^3 + x + B, computed independently of the builtin's check.
fn on_curve(p: Point) -> bool {
    p.y * p.y == p.x * p.x * p.x + p.x + B
}

/// A deterministic stream of felts: a chain of Hades permutations.
#[derive(Drop)]
struct Stream {
    state: felt252,
}

#[generate_trait]
impl StreamImpl of StreamTrait {
    fn next(ref self: Stream) -> felt252 {
        let (r, _, _) = hades_permutation(self.state, 'stream', 2);
        self.state = r;
        r
    }
}

#[test]
fn scalar_below_n_at_its_edges() {
    // (s, s < n). For s < n, (s - n) mod p = s + (p - n), which fits in a u128 up to about
    // 2^127.6: the u128 form must then compare, not only convert.
    let edges = array![
        (0, true),
        (1, true),
        (2, true),
        (N - 1, true),
        (N, false),
        (N + 1, false),
        (N + 2, false),
        (-1, false),
        (-2, false),
        (TWO_128 - 1, true),
        (TWO_128, true),
        (TWO_128 + 1, true),
        (P_MINUS_N - 1, true),
        (P_MINUS_N, true),
        (P_MINUS_N + 1, true),
        (2 * P_MINUS_N, true),
        (TWO_128 - P_MINUS_N - 1, true),
        (TWO_128 - P_MINUS_N, true),
        (N - 1 - TWO_128, true),
        // n + 2^126 < p, and n + 2^128 - 1, n + 2^128 wrap to below n
        (N + 0x40000000000000000000000000000000, false),
        (N + TWO_128 - 1, true),
        (N + TWO_128, true),
    ];
    for (s, expected) in edges {
        assert_eq!(below_n(s), expected, "the u256 oracle at {}", s);
        assert_eq!(scalar_below_n(s), expected, "scalar_below_n({})", s);
    }
    let mut stream = Stream { state: 'scalar_below_n' };
    let mut i = 0_u32;
    while i != 256 {
        let s = stream.next();
        assert_eq!(scalar_below_n(s), below_n(s), "scalar_below_n({})", s);
        i += 1;
    }
}

/// Step 7 compares every bit of c: c against c + 2^k for k from 0 to 251, in both limbs of a
/// u256 and across them, is unequal, and c against itself is equal.
#[test]
fn challenge_matches_compares_every_bit() {
    let mut stream = Stream { state: 'challenge bits' };
    for c in array![0, 1, N - 1, N, -1, TWO_128 - 1, TWO_128, stream.next(), stream.next()] {
        assert!(challenge_matches(c, c), "c = {}", c);
        let mut bit = 1_felt252;
        let mut k = 0_u32;
        while k != 252 {
            assert!(!challenge_matches(c, c + bit), "c = {}, k = {}", c, k);
            assert!(!challenge_matches(c + bit, c), "c = {}, k = {}", c, k);
            bit = bit + bit;
            k += 1;
        }
    }
}

#[test]
fn verify_checks_s_below_n() {
    let ProofVector { pk, alpha, proof, .. } = proofs().at(7).clone();
    let edges = array![
        0, 1, N - 1, N, N + 1, -1, TWO_128 - 1, TWO_128, TWO_128 + 1, P_MINUS_N - 1, P_MINUS_N,
        P_MINUS_N + 1, N + TWO_128,
    ];
    for s in edges {
        let mut p = proof.clone();
        p.s = s;
        let result = ECVRFImpl::new(pk).verify(p, alpha);
        if below_n(s) {
            assert_eq!(result, Result::Err(Error::ProofVerificationError), "s = {}", s);
        } else {
            assert_eq!(result, Result::Err(Error::InvalidScalar), "s = {}", s);
        }
    }
}

/// A challenge hash that returns `c`, whatever the transcript.
#[derive(Drop)]
struct FixedChallenge {
    c: felt252,
}

impl FixedVerifier of Verifier<FixedChallenge> {
    fn challenge(
        self: @FixedChallenge, pk: Point, h: Point, gamma: Point, u: Point, v: Point,
    ) -> felt252 {
        *self.c
    }
}

const X_190: Point = Point {
    x: 0x5733e5c2c8030bc06888747525b1a1f0242ca770c9387b58a4529df0ca55499,
    y: 0x6b7ce8fb100a0098b060cd12d79449da00f1540e9176034ecb362f3605905ed,
};
const GAMMA_190: Point = Point {
    x: 0x3b811fc848e66e3161e0e845c7d88f7c8d86d6440d08c31d90c799221458dfa,
    y: 0x328cf878dd06adad55f0fe2e4e7affe8942206b49d474e3ebf4173dc5929ed4,
};
const HINT_190: felt252 = 0x588c8a5780970dc18076002669372cbfbe882d07c87cba4e9ec493cdb3e755d;
const BETA_190: felt252 = 0x42ee9d8816dea04135cf504ea15e91c4112729171b62278c185a63d3d861f64;
const X_1: Point = Point {
    x: 0x1ef15c18599971b7beced415a40f0c7deacfd9b0d1819e03d723d8bc943cfca,
    y: 0x5668060aa49730b7be4801df46ec62de53ecd11abe43a32873000c36e8dc1f,
};
const GAMMA_1: Point = Point {
    x: 0x6d1a92751834049df74a63e20e83742abb384e8ed177bc5e2ed0aacae487223,
    y: 0x3a8ea9dc028755e6c9833bfa1079af14a5710a309559d5b67bb8566e8bd47bb,
};
const BETA_1: felt252 = 0x123328c56f20817cb177f22d5d705083dd668ba74296fdc54cee8773949003d;

/// `verify` accepts a proof whose challenge is 0 or at or above n (section 9), or whose
/// response s is 0 or n - 1 (section 12, step 3), and returns its beta: every check of `verify`
/// runs, with step 7's hash replaced by one that returns the proof's c (`FixedChallenge`). The
/// suite's hash gives such values only with negligible probability, so no proof vector has
/// them. The proofs are those of the Python reference's own checks (tools/reference/check.py),
/// with alpha = [42] and the same hashes replaced: `check_high_challenges` (x = 190, c = 0, n,
/// n + 1 and p - 1) and `check_boundary_responses` (x = 1, a nonce hash of 1, c = n - 1 and
/// n - 2, so s = 0 and n - 1).
#[test]
fn verify_accepts_challenges_and_responses_at_their_edges() {
    // (key, proof, beta)
    let cases = array![
        (
            X_190,
            Proof {
                gamma: GAMMA_190,
                c: 0,
                s: 0x7d1e8ea84101206b273180e65c9d228575200bd8521d9b6d6736607f21d0b56,
                sqrt_ratio_hint: HINT_190,
            },
            BETA_190,
        ),
        (
            X_190,
            Proof {
                gamma: GAMMA_190,
                c: N,
                s: 0x7d1e8ea84101206b273180e65c9d228575200bd8521d9b6d6736607f21d0b56,
                sqrt_ratio_hint: HINT_190,
            },
            BETA_190,
        ),
        (
            X_190,
            Proof {
                gamma: GAMMA_190,
                c: N + 1,
                s: 0x7d1e8ea84101206b273180e65c9d228575200bd8521d9b6d6736607f21d0c14,
                sqrt_ratio_hint: HINT_190,
            },
            BETA_190,
        ),
        (
            X_190,
            Proof {
                gamma: GAMMA_190,
                c: -1,
                s: 0x7d1e8ea84101206b273180e65c9d25e25865340ed2b98844646f948f8efc274,
                sqrt_ratio_hint: HINT_190,
            },
            BETA_190,
        ),
        (X_1, Proof { gamma: GAMMA_1, c: N - 1, s: 0, sqrt_ratio_hint: GAMMA_1.y }, BETA_1),
        (X_1, Proof { gamma: GAMMA_1, c: N - 2, s: N - 1, sqrt_ratio_hint: GAMMA_1.y }, BETA_1),
    ];
    // The edge each case is for: its c, and its s if that is the edge.
    let edges = array![
        (0, Option::None), (N, Option::None), (N + 1, Option::None), (-1, Option::None),
        (N - 1, Option::Some(0)), (N - 2, Option::Some(N - 1)),
    ];
    assert_eq!(cases.len(), edges.len());
    let mut i = 0;
    while i != cases.len() {
        let (pk, proof, beta) = cases.at(i).clone();
        let (c, s) = *edges.at(i);
        assert_eq!(proof.c, c, "case {}: c", i);
        if let Option::Some(s) = s {
            assert_eq!(proof.s, s, "case {}: s", i);
        }
        let vrf = ECVRFImpl::new(pk);
        let fixed = FixedChallenge { c: proof.c };
        assert_eq!(
            FixedVerifier::verify(@fixed, @vrf, proof.clone(), [42].span()),
            Result::Ok(beta),
            "case {}",
            i,
        );
        // With the suite's hash, the challenge differs.
        assert_eq!(
            vrf.verify(proof, [42].span()),
            Result::Err(Error::ProofVerificationError),
            "case {}",
            i,
        );
        i += 1;
    }
}

/// Step 7 compares the challenge as a felt, through the whole of `verify` (section 9): with the
/// hash replaced by one that returns a value equal to the proof's `c` mod n but not as a felt,
/// the proofs of `verify_accepts_challenges_and_responses_at_their_edges` (whose `c` is 0, n and
/// n + 1) are rejected. Two challenges that agree mod n give the same U and V, so only this
/// comparison tells them apart.
#[test]
fn verify_compares_the_challenge_as_a_felt() {
    let s = 0x7d1e8ea84101206b273180e65c9d228575200bd8521d9b6d6736607f21d0b56;
    let s_n_plus_1 = 0x7d1e8ea84101206b273180e65c9d228575200bd8521d9b6d6736607f21d0c14;
    // (the proof's c and s, the hash's value)
    let cases = array![(0, s, N), (N, s, 0), (N + 1, s_n_plus_1, 1)];
    let vrf = ECVRFImpl::new(X_190);
    for (c, s, hashed) in cases {
        let proof = Proof { gamma: GAMMA_190, c, s, sqrt_ratio_hint: HINT_190 };
        assert_eq!(
            FixedVerifier::verify(@FixedChallenge { c }, @vrf, proof.clone(), [42].span()),
            Result::Ok(BETA_190),
            "c = {}",
            c,
        );
        assert_eq!(
            FixedVerifier::verify(@FixedChallenge { c: hashed }, @vrf, proof, [42].span()),
            Result::Err(Error::ProofVerificationError),
            "c = {}, hashed {}",
            c,
            hashed,
        );
    }
}

/// Steps 5 and 6 reject `U = O` and `V = O` by themselves: the rejection vectors with an
/// identity, run with step 7's hash replaced by one that returns the proof's own `c`, so that
/// the challenge would match, are still `ProofVerificationError`. With the suite's hash they
/// would be rejected at step 7 anyway, which hides a verifier that went on past an identity.
#[test]
fn identities_are_rejected_before_the_challenge() {
    let all = rejections();
    // U = O and V = O, U = O alone, V = O alone, and c = s = 0, in either branch of the map
    for i in array![35_u32, 36, 37, 38, 70, 71, 72, 73] {
        let RejectionVector { pk, alpha, proof, error } = all.at(i).clone();
        assert_eq!(error, Error::ProofVerificationError, "rejections[{}]", i);
        let fixed = FixedChallenge { c: proof.c };
        assert_eq!(
            FixedVerifier::verify(@fixed, @ECVRFImpl::new(pk), proof, alpha),
            Result::Err(Error::ProofVerificationError),
            "rejections[{}]",
            i,
        );
    }
}

fn ok(r: Result<EcPoint, Error>) -> Result<(felt252, felt252), Error> {
    match r {
        Result::Ok(p) => Result::Ok(ec_point_unwrap(p.try_into().unwrap())),
        Result::Err(e) => Result::Err(e),
    }
}

/// `hash_to_curve` runs verify's steps 1 and 4 in that order: the key, then the hint.
#[test]
fn hash_to_curve_checks_the_key_then_the_hint() {
    for i in array![0_u32, 1, 7] {
        let ProofVector { pk, alpha, proof, h, .. } = proofs().at(i).clone();
        let hint = proof.sqrt_ratio_hint;
        assert_eq!(ok(hash_to_curve(pk, alpha, hint)), Result::Ok((h.x, h.y)));
        let off_curve = array![
            Point { x: 0, y: 0 }, Point { x: pk.x, y: pk.y + 1 }, Point { x: pk.x + 1, y: pk.y },
            Point { x: pk.y, y: pk.x },
        ];
        for bad in off_curve {
            assert!(!on_curve(bad));
            assert_eq!(ok(hash_to_curve(bad, alpha, hint)), Result::Err(Error::InvalidPublicKey));
            assert_eq!(
                ok(hash_to_curve(bad, alpha, hint + 1)), Result::Err(Error::InvalidPublicKey),
            );
        }
        assert_eq!(ok(hash_to_curve(pk, alpha, hint + 1)), Result::Err(Error::InvalidHint));
        assert_eq!(ok(hash_to_curve(pk, alpha, 0)), Result::Err(Error::InvalidHint));
        // -Y is a valid key, for another u
        let neg_pk = Point { x: pk.x, y: -pk.y };
        assert_eq!(ok(hash_to_curve(neg_pk, alpha, hint)), Result::Err(Error::InvalidHint));
    }
}

/// An off-curve key with the canonical hint for its own u, so that only the key check can
/// refuse it: `hash_to_curve` and `verify` return `InvalidPublicKey`, not a point. The hints were
/// computed with the reference implementation (tools/reference/, `map_to_curve_with_hint`); the
/// test checks that each fits its u.
#[test]
fn an_off_curve_key_is_refused_when_its_hint_fits() {
    // (the proof vector whose alpha and proof are used, the key, the canonical hint for
    // u = Hash(DST_H2C, key, alpha))
    let cases = array![
        (
            0_u32,
            Point {
                x: 0x5733e5c2c8030bc06888747525b1a1f0242ca770c9387b58a4529df0ca55499,
                y: 0x6b7ce8fb100a0098b060cd12d79449da00f1540e9176034ecb362f3605905ee,
            },
            0x7b0ab624407b8d596d61e1df4441bbb466f0c598dd847a32a8d8e9023231396,
        ),
        (
            0,
            Point { x: 0, y: 0 },
            0x6e8e85dedd196b5ff99ec1904e535f6b5c732ab354999f565654abed142fcc3
        ),
        (
            1,
            Point {
                x: 0x37f68413ca90d9768804a9ece0aaea904238b74b90a711ffe415da217f82977,
                y: 0x576541204a0bd2d10e5633a4ff780e516f13cc1eff7d2c3839d37adc369fbf2,
            },
            0x1411c10e8e76f22e77d901f6a56d320d0124351b25a42ad6982a82cde5d11c6,
        ),
        (
            7,
            Point {
                x: 0x6e449d84039f8823e93fe7f3c3a0863dfef7a99a8e03bcbc41d0a3d074ab20,
                y: 0x6b4e1ec864baae4ebdffdef20e1a23cbdb962932ba362094eb99d8dc0bbe89c,
            },
            0x554df4114530e6a6121df8746e67ebd7e4d736158642fe7b08dddfbc34a279d,
        ),
    ];
    for (i, key, hint) in cases {
        let ProofVector { alpha, proof, .. } = proofs().at(i).clone();
        assert!(!on_curve(key), "proofs[{}]: the key is on the curve", i);
        assert!(map_to_curve_nz(hash_to_field(key, alpha), hint).is_some(), "proofs[{}]", i);
        assert_eq!(ok(hash_to_curve(key, alpha, hint)), Result::Err(Error::InvalidPublicKey));
        let mut p = proof;
        p.sqrt_ratio_hint = hint;
        assert_eq!(ECVRFImpl::new(key).verify(p, alpha), Result::Err(Error::InvalidPublicKey));
    }
}

/// The unversioned construction's README proof (x = 190, alpha = [42]), which its verifier
/// accepted with either root as the hint: the suite's u differs, so neither fits (`InvalidHint`).
#[test]
fn an_unversioned_proof_is_rejected() {
    let pk = Point {
        x: 2465182048640915825114623967805639036884813714770257338089158027381626459289,
        y: 3038635738014387716559859267483610492356329532552881764846792983975787300333,
    };
    let proof = Proof {
        gamma: Point {
            x: 1506339363762384048749124975867331702319430609263271304275332020910807468800,
            y: 36259598506905210600179635686591002688831785399437338349196739602416217657,
        },
        c: 2613903846701008054856365693011070443633034612733309583190565217827378733393,
        s: 1867682679224997956048283066055885717352683300581532690215097247223135564277,
        sqrt_ratio_hint: 2921944847064913001096235045564630676660517332237551444115611698074403533689,
    };
    let vrf = ECVRFImpl::new(pk);
    assert_eq!(vrf.verify(proof.clone(), [42].span()), Result::Err(Error::InvalidHint));
    let mut other_root = proof;
    other_root.sqrt_ratio_hint = -other_root.sqrt_ratio_hint;
    assert_eq!(vrf.verify(other_root, [42].span()), Result::Err(Error::InvalidHint));
}

/// The fixed-length hashes against corelib's `poseidon_hash_span`, the suite's stock framing.
#[test]
fn hashes_are_poseidon_hash_span() {
    let mut stream = Stream { state: 'framing' };
    let mut len = 0_u32;
    while len != 10 {
        let pk = Point { x: stream.next(), y: stream.next() };
        let mut alpha = array![];
        let mut input = array![DST_H2C, pk.x, pk.y];
        let mut j = 0_u32;
        while j != len {
            let a = stream.next();
            alpha.append(a);
            input.append(a);
            j += 1;
        }
        assert_eq!(hash_to_field(pk, alpha.span()), poseidon_hash_span(input.span()));
        let mut points = array![];
        let mut k = 0_u32;
        while k != 5 {
            points.append(Point { x: stream.next(), y: stream.next() });
            k += 1;
        }
        let (y, h, gamma, u, v) = (*points[0], *points[1], *points[2], *points[3], *points[4]);
        assert_eq!(
            challenge(y, h, gamma, u, v),
            poseidon_hash_span(
                array![DST_CHALLENGE, y.x, y.y, h.x, h.y, gamma.x, gamma.y, u.x, u.y, v.x, v.y]
                    .span(),
            ),
        );
        assert_eq!(
            proof_to_hash(gamma), poseidon_hash_span(array![DST_BETA, gamma.x, gamma.y].span())
        );
        len += 1;
    }
}

/// What verify must return for an input made from a proof vector by changing some fields,
/// computed without the verifier: the first of section 12's checks that the change fails.
/// Steps 4 to 7 can't be recomputed here, so this relies on what fails them with overwhelming
/// probability: another key, alpha or hint gives another or no H (`InvalidHint`), and another
/// Gamma, c or s, with the same H, another challenge (`ProofVerificationError`).
fn expected(
    base: @ProofVector, pk: Point, alpha_changed: bool, proof: @Proof,
) -> Result<felt252, Error> {
    if !on_curve(pk) {
        return Result::Err(Error::InvalidPublicKey);
    }
    if !on_curve(*proof.gamma) {
        return Result::Err(Error::InvalidPoint);
    }
    if !below_n(*proof.s) {
        return Result::Err(Error::InvalidScalar);
    }
    let b = base.proof;
    if pk.x != *base.pk.x
        || pk.y != *base.pk.y
        || alpha_changed
        || *proof.sqrt_ratio_hint != *b.sqrt_ratio_hint {
        return Result::Err(Error::InvalidHint);
    }
    if *proof.gamma.x != *b.gamma.x
        || *proof.gamma.y != *b.gamma.y
        || *proof.c != *b.c
        || *proof.s != *b.s {
        return Result::Err(Error::ProofVerificationError);
    }
    Result::Ok(*base.beta)
}

fn check(base: @ProofVector, pk: Point, alpha: Span<felt252>, alpha_changed: bool, proof: Proof) {
    let want = expected(base, pk, alpha_changed, @proof);
    assert_eq!(ECVRFImpl::new(pk).verify(proof, alpha), want);
}

/// Each field of the proof and the key set to `value`, one at a time.
fn sweep_value(base: @ProofVector, value: felt252) {
    let pk = *base.pk;
    let alpha = *base.alpha;
    let proof = base.proof.clone();
    check(base, Point { x: value, y: pk.y }, alpha, false, proof.clone());
    check(base, Point { x: pk.x, y: value }, alpha, false, proof.clone());
    let mut p = proof.clone();
    p.gamma.x = value;
    check(base, pk, alpha, false, p);
    let mut p = proof.clone();
    p.gamma.y = value;
    check(base, pk, alpha, false, p);
    let mut p = proof.clone();
    p.c = value;
    check(base, pk, alpha, false, p);
    let mut p = proof.clone();
    p.s = value;
    check(base, pk, alpha, false, p);
    let mut p = proof.clone();
    p.sqrt_ratio_hint = value;
    check(base, pk, alpha, false, p);
}

/// Changes to whole points and to alpha.
fn sweep_points(base: @ProofVector) {
    let pk = *base.pk;
    let alpha = *base.alpha;
    let proof = base.proof.clone();
    let gamma = proof.gamma;
    let others = array![
        Point { x: 0, y: 0 }, Point { x: pk.y, y: pk.x }, Point { x: pk.x, y: -pk.y },
        Point { x: gamma.x, y: gamma.y }, Point { x: gamma.x, y: -gamma.y },
        Point { x: gamma.y, y: gamma.x }, Point { x: stark_curve::GEN_X, y: stark_curve::GEN_Y },
        Point { x: pk.x, y: pk.y },
    ];
    for other in others.span() {
        check(base, *other, alpha, false, proof.clone());
        let mut p = proof.clone();
        p.gamma = *other;
        check(base, pk, alpha, false, p);
    }
    let mut p = proof.clone();
    p.sqrt_ratio_hint = -p.sqrt_ratio_hint;
    check(base, pk, alpha, false, p);
    // alpha extended, truncated, and with its first element changed
    let mut longer = array![];
    for a in alpha {
        longer.append(*a);
    }
    longer.append(0);
    check(base, pk, longer.span(), true, proof.clone());
    if alpha.len() > 0 {
        check(base, pk, alpha.slice(0, alpha.len() - 1), true, proof.clone());
        let mut changed = array![*alpha[0] + 1];
        for a in alpha.slice(1, alpha.len() - 1) {
            changed.append(*a);
        }
        check(base, pk, changed.span(), true, proof.clone());
    }
}

/// Random felts and random points, in place of each field and of several at once.
fn sweep_random(base: @ProofVector, ref stream: Stream, rounds: u32) {
    let g = EcPointImpl::new(stark_curve::GEN_X, stark_curve::GEN_Y).unwrap();
    let pk = *base.pk;
    let alpha = *base.alpha;
    let proof = base.proof.clone();
    let mut round = 0_u32;
    while round != rounds {
        let (r0, r1, r2) = (stream.next(), stream.next(), stream.next());
        let (x, y) = ec_point_unwrap(g.mul(r2).try_into().unwrap());
        let on = Point { x, y };
        let off = Point { x: r0, y: r1 };
        check(base, on, alpha, false, proof.clone());
        check(base, off, alpha, false, proof.clone());
        let mut p = proof.clone();
        p.gamma = on;
        check(base, pk, alpha, false, p.clone());
        p.c = r0;
        p.s = r1;
        check(base, pk, alpha, false, p.clone());
        p.gamma = off;
        check(base, pk, alpha, false, p);
        let mut p = proof.clone();
        p.c = r0;
        check(base, pk, alpha, false, p);
        let mut p = proof.clone();
        p.s = r1;
        check(base, pk, alpha, false, p);
        let mut p = proof.clone();
        p.sqrt_ratio_hint = r2;
        check(base, pk, alpha, false, p);
        check(base, pk, array![r0, r1].span(), true, proof.clone());
        let all = Proof { gamma: off, c: r0, s: r1, sqrt_ratio_hint: r2 };
        check(base, Point { x: r2, y: r0 }, array![r1].span(), true, all);
        round += 1;
    }
}

/// verify on inputs derived from the vectors: every field at 0, 1, p - 1, n - 1, n, n + 1 and
/// 2^128; (0, 0), swapped coordinates, negated points and other valid points as the key and
/// as Gamma; changed alphas; and random felts and points. Each returns exactly the expected
/// result, and none panics.
#[test]
fn verify_never_panics_on_a_sweep() {
    let vectors = proofs();
    let mut stream = Stream { state: 'verify sweep' };
    let mut i = 0_u32;
    for base in vectors.span() {
        if i % 10 == 0 {
            for value in array![0, 1, -1, N - 1, N, N + 1, TWO_128] {
                sweep_value(base, value);
            }
            sweep_points(base);
            sweep_random(base, ref stream, 4);
        } else {
            sweep_random(base, ref stream, 1);
        }
        i += 1;
    }
}
