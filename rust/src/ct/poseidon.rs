//! Starknet's Poseidon (the hash of the suite's specification, section 3) over the
//! constant-time field [`Fp`], for hashes whose inputs include secrets: the nonce from the
//! key, and the challenge and the output from points that are secret until the proof is
//! released.
//!
//! The permutation is StarkWare's Hades (width 3, S-box `x^3`, 8 full and 83 partial rounds),
//! in the form with 107 "optimized" round constants of the Poseidon paper's Appendix B
//! (eprint 2019/458): a full round adds three constants, a partial round one, the others
//! being carried forward through the mix. The mix is
//! `t = s0 + s1 + s2; (t + 2 s0, t - 2 s1, t - 3 s2)`, which is the specification's
//! `(3 s0 + s1 + s2, s0 - s1 + s2, s0 + s1 - 2 s2)`. The tests compare it with
//! `starknet-crypto` and with the specification's check values.
//!
//! Inputs are absorbed one at a time into a three-element state on the stack, which is wiped
//! when the hasher is dropped, so no hash of a secret puts copies in heap buffers.

use super::field::Fp;

/// The optimized round constants, derived from the round keys `K[r][j]` of the specification,
/// section 3.1, by `tools/poseidon_constants.py`, which prints this table; CI checks it with
/// `python3 -I tools/poseidon_constants.py --check`.
const RC_HEX: [&str; 107] = [
    "6861759ea556a2339dd92f9562a30b9e58e2ad98109ae4780b7fd8eac77fe6f",
    "3827681995d5af9ffc8397a3d00425a3da43f76abf28a64e4ab1a22f27508c4",
    "3a3956d2fad44d0e7f760a2277dc7cb2cac75dc279b2d687a0dbe17704a8309",
    "626c47a7d421fe1f13c4282214aa759291c78f926a2d1c6882031afe67ef4cd",
    "78985f8e16505035bd6df5518cfd41f2d327fcc948d772cadfe17baca05d6a6",
    "5427f10867514a3204c659875341243c6e26a68b456dc1d142dcf34341696ff",
    "5af083f36e4c729454361733f0883c5847cd2c5d9d4cb8b0465e60edce699d7",
    "7d71701bde3d06d54fa3f74f7b352a52d3975f92ff84b1ac77e709bfd388882",
    "603da06882019009c26f8a6320a1c5eac1b64f699ffea44e39584467a6b1d3e",
    "4332a6f6bde2f288e79ce13f47ad1cdeebd8870fd13a36b613b9721f6453a5d",
    "53d0ebf61664c685310a04c4dec2e7e4b9a813aaeff60d6c9e8caeb5cba78e7",
    "5346a68894845835ae5ebcb88028d2a6c82f99f928494ee1bfc2d15eaabfebc",
    "4b085eb1df4258c3453cc97445954bf3433b6ab9dd5a99592864c00f54a3f9a",
    "731cfd19d508285965f12a079b2a169fdfe0a8e610e6f2d5ca5d7b0961f6d96",
    "217d08b5339852bcc6f7a774936b3e72ecd9e1f9a73d743f8079c1e3587eeaa",
    "c935dd633b0fd63599b13c850dab3cb966ba510c81b20959e267008518c6e",
    "52af8d378dd6772ee187ed23f79a7d98cf5a0a387103971467fe940e7b8b2be",
    "294851c98b2682f1ec9918b9f12fcceaa6e28a7b79b2e506362cda595f8ab75",
    "11b59990bacc280824d1021418d4f589da8c30063471494c204b169ab086064",
    "4b4df56e3d7753f91960d59ae099b9beb2ce690e6bbdcd0b599d49ceb2acd6a",
    "5eecfa15a757dc3ecae9fbd8ff06e466243534f30629fc5f1cf09eb5161ac4",
    "680bfdd8b9680e04659227634a1ec5282e5a7cef81b15677f8448bda4279059",
    "1d0bf8fab0a1a7a14e2930794f7a3065c17e10b1cedd791b8877d97acd85053",
    "2c2c8c79f808ace54ba207053c0d412c0fc11a610f14c48876701a37e32f464",
    "354ec9ed01d20ec52aae19a9b858d3474d8234c11ad7bce630ad56c54afa562",
    "30df20fcf6427bac38bb5d1a42287f4e4136ac5892340e994e6ea28deec1e55",
    "528cf329c64e7ee3040bafbdeff61e241d99b424091e31472eda296fc9c6778",
    "40416f24f623534634789660df5435ebf0c3e0c69e6c5b5ff6e757930bd1960",
    "380c8f936e2ed9fd488ae3bac7dce315ba21b11e88339cd5444435ccc9ea38",
    "1cc4f5d5603d176f1a8e344392efd2d03ad0541832829d245e0e2291f255b75",
    "5728917af5da91f9539310d99f5d142e011d6c8e015ea5423c502aa99c09752",
    "efb450a9e86e1a46e295a348f0f23590925107d17c56d7c788fecc17219aa1",
    "2020d74d36c421ae1a025616b342d0784b8fcd977de6c53a6c26693774dca99",
    "7cfb309b75fd3bf2705558ae511dc82335050969f4bf84fa2b7b4f583989287",
    "4651e48b2e9349a5365e009ece626809d7b7d02a617eb98c785a784812d75e9",
    "d77627b270f65122d0269719da923ccae822d9aad0f0947a3b5c8f71c0dcc7",
    "199ad3d641b54c4d571b3fe37773a8b82b003377f0dd8b7d3b7758c32908ea8",
    "44f33640a8ecfd3973e2e9172a7333482b2d297be2da289319e72d137cdfe6e",
    "7e4adf9894d964189d00a02dcf1e6be7f801234f5216eab6b6f366b6701abf7",
    "3641fa5b3c90452f5ff808f8a9817eda7c6aecfb5471dfdca559fb4e711ee90",
    "3de5729efd2fcbd897a49a78fa923fc306df32e6e2f0e02d0eee2c2cc3f3533",
    "62691891a3fc1e27f622966ca0be20c06563500c8f06c9bdb77bd2882d6c994",
    "6608d3bf11c18e4688739f72205763d1590cc4f9885ae1d86e96e0604baa0be",
    "11c9c9b39cac71e3419726ce779116d07249f51cbdda4fd98c25cbbf593a316",
    "61e23b58203269caef0850f74da27b9748e3312ea40c6844dd68c557c462ad7",
    "4182cd9ab1d9488f870a572010bc2a3d9878440b25951e4ce010855cf83bdc8",
    "520fe6c4a096793f9055e6823116d15f1df2fe89d306f9965f6a59f4f3ecb71",
    "346b2b2d6e5810129e093093dcd3dfa99ed6d71f47723ea3fbe4d4e2fd4afa1",
    "1359ca923e7f1448ec1dd2a3684bee4e8b682c8e8e973acea72877ce9f7e6cf",
    "47c655f55cf307800dfefdad24de86fde9deadab145a1b392420f37b95d9675",
    "4ab291f16555fa8a968cd7c9c285a9598efd925f2d58b7aa38ad87dca8441a8",
    "39f409c7c782101223d1f6f7d86c21a22c44ef959510e392c9c7c5d17c629c5",
    "44be36b782f882ad86eecb0cd6beb02e1a2f9fb5587a3babfacead0cafb6052",
    "50a1dfde9b504ad2906db6eb5b507203cd1ceb394c52ce7107679a53a0d538b",
    "5c753c14da89e287b181c0dd11ac6c3680bdd7f1017dae083e7aebbeab183ab",
    "2cf6306ed32232106c8015a3b180f386eee93e15f7b4f4fa57746525fc0520c",
    "2c2014634d52e27420873cf347429091dfc6380689bd4f54d7d8e502c1c3a09",
    "3cfb9c5bd93e02b2fdacde2058e33e5975c446345f010d850fc09cdf86ed8a1",
    "363fa71a383cf3897933f1411fc5f806e311e84f72cb50a9ea4e1281f6b0299",
    "728199657067ee16947b3fc76271676b4901b2a3686cffebcb960da91b05df8",
    "3fdfbd47d27f3d34f0723b728e8921dc9bde34a9872df5a652a078d7e4ee021",
    "7f241379440cacd7dc0efbe7858eb7de53cc02ca7d24197945c453398eff449",
    "5b2e8771ea9a0004e3bf056f3727797cbb457a27574d5f104354e52a5c25f0b",
    "a8ddbce708de44a7e0b3b0333146e1e910245be6bf822ea057a081bda2e23e",
    "2d521e0daca24e431aa47cd90a0f551c12270e533835613edce2e19aa9b0f61",
    "6cdbc0f2aa54d2cf7d5ac3b93f855af03eef7b07aaee00341a6266c30e08ae6",
    "3dd96a17111ec8f4c5da3ad6794c0961ceee452cbe92c7a0941112b36ed9bf3",
    "5eafb1edeedc5c07ac07fdd06159344a2cfb92196a65d9ec0c5e732c36687dc",
    "4ab038d7b09eda9324577b260feaebdbcec5a7b7c7f449b312cfcd065c207e6",
    "4ca71981e4df6b505d2b0d94e235608463c58052570f68e495fc80c7fdef220",
    "6dee9c6da4617e32aa419899c8ea8137e9b59d7e2759ffe573c15b77e413d2f",
    "58f9e60b34ddab84dcbe2396065a4305b4a795a4770e4541e625d0460c6f186",
    "47b7b4a802a10c1e6c9c735db6c34042d290906f274bea8fcecef17fc9af632",
    "1849bcdb9ad7171096ecc936a186774084a074be0bfc0fbb9463a06a2bd430c",
    "41870fbe04438348af5767bddaecd8aea3b49b4217547dec4d699b1466736cc",
    "226c04e598076a9fa02aa64557daf28c0ec42e3d4da68d1965029d284738b07",
    "1f0e971f0485a5b42eb92d6655c3ddb475cec4371f269a95335b2a7d6dac0fb",
    "9f31cc2907dccbf994d35aa47ee3f4ebdf3703f795047a7b40dd3926431563",
    "4b40cce78f3b641e31ce4df58ce5a42c22cfbc198c84451ffe8cca4c64bd7d2",
    "191660489e4bd8a3e4563173de4a226f3ac736962fdfb70f72cb93ce50f8b9f",
    "18c0919618db971f74eb01f293f2daea814b475103373dc7ed8dd4c7b467410",
    "35b60253848530e845c8753121577d0ef37002e941c3dc1fb240bd57eadc803",
    "1ae99db1575ae91c8b43a9f71a5f362581ad9b413d97fa6fd029134957451d5",
    "3e6e1d0f3f8a0f728148ebcbd5d7d337d7cb8feb58a37d2d1dfb357e172647b",
    "18bc36dffa8f96a659e1a171b55d2706ee3e9ad619e16f5c38dd1f4a209b8f3",
    "2c7a3ef1afb6a302b54afc3a107ff9199a16efe9a1cc3ab83fa5b64893de4ed",
    "53a7bd889bed07bf5e27dd8e92f6ae85e4fe4e84b0c6dde9856e94469de4bd7",
    "4d383ff7ffc6318fda704aca35995f86bec5a02ce9a0bf9d3cc0cc2f03ccea9",
    "4667b6762fb8ad53d07ef7e8a65b21ca96e0b3503037710d1292519c326f5cd",
    "2cc8b43e75cf0b42a93c39ea98bcd46055dccc9589f02eb7fb536422e5921f",
    "6b32ee98680871d38751447bfd76086ba4df0e7be59c55f4b2ce25582bf9c60",
    "3e907927c7182faaa3b3c81358b82e734efac1f0609f0862d635cb1387102a3",
    "3f3a5057b3a08975f0253728e512af78d2f437973f6a93793ea5e8424fbc6ea",
    "14b491d73724779f8aa74b3fd8aa5821c21e1017224726a7a946bb6ca68d8f5",
    "5c8278c7bbfc30ae7f60e514fe3b9367aca84c54ad1373861695ea4abb814ef",
    "64851937f9836ee5a08a7dde65e44b467018a82ba3bf99bba0b4502755c8074",
    "6a9ac84251294769eca450ffb52b441882be77cb85f422ff9ea5e73f1d971dc",
    "37ec35b710b0d04c9a2b71f2f7bd098c6a81d991d27f0fc1884f5ca545064de",
    "5334f75b052c0235119816883040da72c6d0a61538bdfff46d6a242bfeb7a1",
    "5d0af4fcbd9e056c1020cca9d871ae68f80ee4af2ec6547cd49d6dca50aa431",
    "30131bce2fba5694114a19c46d24e00b4699dc00f1d53ba5ab99537901b1e65",
    "5646a95a7c1ae86b34c0750ed2e641c538f93f13161be3c4957660f2e788965",
    "4b9f291d7b430c79fac36230a11f43e78581f5259692b52c90df47b7d4ec01a",
    "5006d393d3480f41a98f19127072dc83e00becf6ceb4d73d890e74abae01a13",
    "62c9d42199f3b260e7cb8a115143106acf4f702e6b346fd202dc3b26a679d80",
    "51274d092db5099f180b1a8a13b7f2c7606836eabd8af54bf1d9ac2dc5717a5",
    "61fc552b8eb75e17ad0fb7aaa4ca528f415e14f0d9cdbed861a8db0bfff0c5b",
];

const RC: [Fp; 107] = {
    let mut out = [Fp::ZERO; 107];
    let mut i = 0;
    while i < 107 {
        out[i] = Fp::from_hex(RC_HEX[i]);
        i += 1;
    }
    out
};

/// The constants of the first four full rounds, of the 83 partial rounds, and of the last four
/// full rounds, in fixed-size arrays: the permutation indexes no slice, so it has no bounds
/// check (a branch) to compile.
const RC_FIRST: [[Fp; 3]; 4] = full_round_constants(0);
const RC_PARTIAL: [Fp; 83] = {
    let mut out = [Fp::ZERO; 83];
    let mut i = 0;
    while i < 83 {
        out[i] = RC[12 + i];
        i += 1;
    }
    out
};
const RC_LAST: [[Fp; 3]; 4] = full_round_constants(12 + 83);

const fn full_round_constants(start: usize) -> [[Fp; 3]; 4] {
    let mut out = [[Fp::ZERO; 3]; 4];
    let mut i = 0;
    while i < 12 {
        out[i / 3][i % 3] = RC[start + i];
        i += 1;
    }
    out
}

#[inline(always)]
fn cube(x: &Fp) -> Fp {
    x.square().mul(x)
}

#[inline(always)]
fn mix(s: &mut [Fp; 3]) {
    let t = s[0].add(&s[1]).add(&s[2]);
    let s0 = t.add(&s[0].double());
    let s1 = t.sub(&s[1].double());
    let s2 = t.sub(&s[2].double().add(&s[2]));
    *s = [s0, s1, s2];
}

#[inline(always)]
fn full_round(s: &mut [Fp; 3], rc: &[Fp; 3]) {
    for (x, c) in s.iter_mut().zip(rc) {
        *x = cube(&x.add(c));
    }
    mix(s);
}

/// The Hades permutation.
pub(crate) fn permute(s: &mut [Fp; 3]) {
    for rc in &RC_FIRST {
        full_round(s, rc);
    }
    for c in &RC_PARTIAL {
        s[2] = cube(&s[2].add(c));
        mix(s);
    }
    for rc in &RC_LAST {
        full_round(s, rc);
    }
}

/// `Hash(m_0, ..., m_{L-1})` of the specification, section 3.2 (`poseidon_hash_many`), one
/// input at a time: inputs are added two by two to the first two state elements, each pair
/// followed by a permutation; then the padding (a 1 after the last input) and a final
/// permutation. A secret holder (see the module tree's wiping rules): [`Hasher::finalize`]
/// finishes it in place, wiping its state, and so does its `Drop`.
pub(crate) struct Hasher {
    state: [Fp; 3],
    /// Inputs absorbed so far (a position, which is public).
    n: usize,
}

impl Hasher {
    pub(crate) fn new() -> Self {
        Self {
            state: [Fp::ZERO; 3],
            n: 0,
        }
    }

    pub(crate) fn update(&mut self, x: &Fp) -> &mut Self {
        let i = self.n % 2;
        self.state[i] = self.state[i].add(x);
        self.n += 1;
        if i == 1 {
            permute(&mut self.state);
        }
        self
    }

    /// The hash. The state is then wiped in place, and the hasher is as [`Hasher::new`] left
    /// it. By `&mut self`, not by value: a hasher moved into this function would leave its
    /// state, which determines its inputs (the permutation can be run backward), where it was.
    pub(crate) fn finalize(&mut self) -> Fp {
        let i = self.n % 2;
        self.state[i] = self.state[i].add(&Fp::ONE);
        permute(&mut self.state);
        let out = self.state[0];
        self.wipe();
        out
    }

    /// Overwrites the state in place, in a way the compiler keeps, and forgets the inputs'
    /// count.
    pub(crate) fn wipe(&mut self) {
        for x in self.state.iter_mut() {
            x.wipe();
        }
        self.n = 0;
    }
}

impl Drop for Hasher {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use starknet_crypto::{poseidon_hash_many, poseidon_permute_comp, Felt};

    use super::*;
    use crate::ct::test_support::{allocations, TestRng};

    fn fp(f: &Felt) -> Fp {
        let (x, ok) = Fp::from_bytes_be_checked(&f.to_bytes_be());
        assert_eq!(ok, !0);
        x
    }

    fn felt(x: &Fp) -> Felt {
        Felt::from_bytes_be(&x.to_bytes_be())
    }

    fn hash(m: &[Felt]) -> Felt {
        let mut h = Hasher::new();
        for x in m {
            h.update(&fp(x));
        }
        felt(&h.finalize())
    }

    /// The check values of the specification, section 3.1, computed from the round keys'
    /// SHA-256 definition: an independent check of the 107 constants.
    #[test]
    fn matches_the_specification_check_values() {
        // The first full round's constants are the round keys K[0][j] themselves.
        assert_eq!(
            felt(&RC[0]),
            Felt::from_dec_str(
                "2950795762459345168613727575620414179244544320470208355568817838579231751791"
            )
            .unwrap()
        );
        let mut s = [9u64, 11, 2].map(|v| fp(&Felt::from(v)));
        permute(&mut s);
        let expect = [
            "0x510f3a3faf4084e3b1e95fd44c30746271b48723f7ea9c8be6a9b6b5408e7e6",
            "0x4f511749bd4101266904288021211333fb0a514cb15381af087462fa46e6bd9",
            "0x186f6dd1a6e79cb1b66d505574c349272cd35c07c223351a0990410798bb9d8",
        ];
        assert_eq!(
            s.map(|x| felt(&x)),
            expect.map(|e| Felt::from_hex(e).unwrap())
        );
        assert_eq!(
            hash(&[1u64, 2, 3, 4, 5, 6].map(Felt::from)),
            Felt::from_hex("0xf50993f0797e4cc05734a47daeb214fde2d444ef6619a7c1f7c8e0924feb0b")
                .unwrap()
        );
    }

    fn random_felts(r: &mut TestRng, n: usize) -> Vec<Felt> {
        (0..n)
            .map(|i| match i % 4 {
                0 => Felt::MAX,
                1 => Felt::from(r.0),
                _ => felt(&Fp::from_bytes_be_checked(&r.bytes32()).0),
            })
            .collect()
    }

    /// The permutation and the hash against `starknet-crypto`, on random and edge inputs, and
    /// for every length from 0 to 11 (both paddings).
    #[test]
    fn matches_starknet_crypto() {
        let mut r = TestRng(5);
        for _ in 0..50 {
            let f = random_felts(&mut r, 3);
            let mut a = [f[0], f[1], f[2]];
            poseidon_permute_comp(&mut a);
            let mut b = [fp(&f[0]), fp(&f[1]), fp(&f[2])];
            permute(&mut b);
            assert_eq!(b.map(|x| felt(&x)), a);
        }
        for n in 0..12 {
            let f = random_felts(&mut r, n);
            assert_eq!(hash(&f), poseidon_hash_many(&f), "{n} inputs");
        }
        let edge = [Felt::ZERO, Felt::ONE, Felt::MAX, Felt::MAX - Felt::ONE];
        for a in edge {
            for b in edge {
                assert_eq!(hash(&[a, b]), poseidon_hash_many(&[a, b]));
                assert_eq!(hash(&[a, b, a]), poseidon_hash_many(&[a, b, a]));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        /// Any sequence of up to 7 felts hashes as `starknet-crypto` hashes it.
        #[test]
        fn hashes_as_starknet_crypto(m in prop::collection::vec(any::<[u8; 32]>(), 0..8)) {
            let m: Vec<Felt> = m.iter().map(|b| felt(&Fp::from_bytes_be_checked(b).0)).collect();
            prop_assert_eq!(hash(&m), poseidon_hash_many(&m));
        }
    }

    /// Dropping the hasher wipes its state (read back through `ManuallyDrop`), and hashing
    /// makes no heap copy of its inputs.
    #[test]
    fn the_state_is_wiped_on_drop_and_never_on_the_heap() {
        let mut h = Hasher::new();
        let ((), n) = allocations(|| {
            h.update(&Fp::from_hex("5"));
            h.update(&Fp::from_hex("6"));
            h.update(&Fp::from_hex("7"));
        });
        assert_eq!(n, 0);
        assert!(h.state.iter().all(|x| x.montgomery() != [0; 4]));
        let mut h = core::mem::ManuallyDrop::new(h);
        // SAFETY: dropped once, then only read (an element of zero limbs is a valid value).
        unsafe { core::ptr::drop_in_place(&mut *h) };
        assert!(h.state.iter().all(|x| x.montgomery() == [0; 4]));
        let mut h = Hasher::new();
        h.update(&Fp::ONE);
        let (_, n) = allocations(|| h.finalize());
        assert_eq!(n, 0);
    }

    /// `finalize` wipes the state where it is, in the caller's hasher, and leaves it as `new`
    /// does: hashing again gives the same hash.
    #[test]
    fn finalize_wipes_the_state_in_place() {
        let mut h = Hasher::new();
        h.update(&Fp::from_hex("5"))
            .update(&Fp::from_hex("6"))
            .update(&Fp::from_hex("7"));
        let first = h.finalize();
        assert!(h.state.iter().all(|x| x.montgomery() == [0; 4]));
        assert_eq!(h.n, 0);
        h.update(&Fp::from_hex("5"))
            .update(&Fp::from_hex("6"))
            .update(&Fp::from_hex("7"));
        assert_eq!(h.finalize().eq_mask(&first), !0);
    }
}
