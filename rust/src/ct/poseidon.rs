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

/// The optimized round constants, as lambdaworks (Apache-2.0) publishes them:
/// `PoseidonCairoStark252::OPTIMIZED_ROUND_CONSTANTS` in lambdaworks-crypto 0.13. They are
/// derived from the round keys `K[r][j]` of the specification, section 3.1.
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
    "4B085EB1DF4258C3453CC97445954BF3433B6AB9DD5A99592864C00F54A3F9A",
    "731CFD19D508285965F12A079B2A169FDFE0A8E610E6F2D5CA5D7B0961F6D96",
    "217D08B5339852BCC6F7A774936B3E72ECD9E1F9A73D743F8079C1E3587EEAA",
    "C935DD633B0FD63599B13C850DAB3CB966BA510C81B20959E267008518C6E",
    "52AF8D378DD6772EE187ED23F79A7D98CF5A0A387103971467FE940E7B8B2BE",
    "294851C98B2682F1EC9918B9F12FCCEAA6E28A7B79B2E506362CDA595F8AB75",
    "11B59990BACC280824D1021418D4F589DA8C30063471494C204B169AB086064",
    "4B4DF56E3D7753F91960D59AE099B9BEB2CE690E6BBDCD0B599D49CEB2ACD6A",
    "5EECFA15A757DC3ECAE9FBD8FF06E466243534F30629FC5F1CF09EB5161AC4",
    "680BFDD8B9680E04659227634A1EC5282E5A7CEF81B15677F8448BDA4279059",
    "1D0BF8FAB0A1A7A14E2930794F7A3065C17E10B1CEDD791B8877D97ACD85053",
    "2C2C8C79F808ACE54BA207053C0D412C0FC11A610F14C48876701A37E32F464",
    "354EC9ED01D20EC52AAE19A9B858D3474D8234C11AD7BCE630AD56C54AFA562",
    "30DF20FCF6427BAC38BB5D1A42287F4E4136AC5892340E994E6EA28DEEC1E55",
    "528CF329C64E7EE3040BAFBDEFF61E241D99B424091E31472EDA296FC9C6778",
    "40416F24F623534634789660DF5435EBF0C3E0C69E6C5B5FF6E757930BD1960",
    "380C8F936E2ED9FD488AE3BAC7DCE315BA21B11E88339CD5444435CCC9EA38",
    "1CC4F5D5603D176F1A8E344392EFD2D03AD0541832829D245E0E2291F255B75",
    "5728917AF5DA91F9539310D99F5D142E011D6C8E015EA5423C502AA99C09752",
    "EFB450A9E86E1A46E295A348F0F23590925107D17C56D7C788FECC17219AA1",
    "2020D74D36C421AE1A025616B342D0784B8FCD977DE6C53A6C26693774DCA99",
    "7CFB309B75FD3BF2705558AE511DC82335050969F4BF84FA2B7B4F583989287",
    "4651E48B2E9349A5365E009ECE626809D7B7D02A617EB98C785A784812D75E9",
    "D77627B270F65122D0269719DA923CCAE822D9AAD0F0947A3B5C8F71C0DCC7",
    "199AD3D641B54C4D571B3FE37773A8B82B003377F0DD8B7D3B7758C32908EA8",
    "44F33640A8ECFD3973E2E9172A7333482B2D297BE2DA289319E72D137CDFE6E",
    "7E4ADF9894D964189D00A02DCF1E6BE7F801234F5216EAB6B6F366B6701ABF7",
    "3641FA5B3C90452F5FF808F8A9817EDA7C6AECFB5471DFDCA559FB4E711EE90",
    "3DE5729EFD2FCBD897A49A78FA923FC306DF32E6E2F0E02D0EEE2C2CC3F3533",
    "62691891A3FC1E27F622966CA0BE20C06563500C8F06C9BDB77BD2882D6C994",
    "6608D3BF11C18E4688739F72205763D1590CC4F9885AE1D86E96E0604BAA0BE",
    "11C9C9B39CAC71E3419726CE779116D07249F51CBDDA4FD98C25CBBF593A316",
    "61E23B58203269CAEF0850F74DA27B9748E3312EA40C6844DD68C557C462AD7",
    "4182CD9AB1D9488F870A572010BC2A3D9878440B25951E4CE010855CF83BDC8",
    "520FE6C4A096793F9055E6823116D15F1DF2FE89D306F9965F6A59F4F3ECB71",
    "346B2B2D6E5810129E093093DCD3DFA99ED6D71F47723EA3FBE4D4E2FD4AFA1",
    "1359CA923E7F1448EC1DD2A3684BEE4E8B682C8E8E973ACEA72877CE9F7E6CF",
    "47C655F55CF307800DFEFDAD24DE86FDE9DEADAB145A1B392420F37B95D9675",
    "4AB291F16555FA8A968CD7C9C285A9598EFD925F2D58B7AA38AD87DCA8441A8",
    "39F409C7C782101223D1F6F7D86C21A22C44EF959510E392C9C7C5D17C629C5",
    "44BE36B782F882AD86EECB0CD6BEB02E1A2F9FB5587A3BABFACEAD0CAFB6052",
    "50A1DFDE9B504AD2906DB6EB5B507203CD1CEB394C52CE7107679A53A0D538B",
    "5C753C14DA89E287B181C0DD11AC6C3680BDD7F1017DAE083E7AEBBEAB183AB",
    "2CF6306ED32232106C8015A3B180F386EEE93E15F7B4F4FA57746525FC0520C",
    "2C2014634D52E27420873CF347429091DFC6380689BD4F54D7D8E502C1C3A09",
    "3CFB9C5BD93E02B2FDACDE2058E33E5975C446345F010D850FC09CDF86ED8A1",
    "363FA71A383CF3897933F1411FC5F806E311E84F72CB50A9EA4E1281F6B0299",
    "728199657067EE16947B3FC76271676B4901B2A3686CFFEBCB960DA91B05DF8",
    "3FDFBD47D27F3D34F0723B728E8921DC9BDE34A9872DF5A652A078D7E4EE021",
    "7F241379440CACD7DC0EFBE7858EB7DE53CC02CA7D24197945C453398EFF449",
    "5B2E8771EA9A0004E3BF056F3727797CBB457A27574D5F104354E52A5C25F0B",
    "A8DDBCE708DE44A7E0B3B0333146E1E910245BE6BF822EA057A081BDA2E23E",
    "2D521E0DACA24E431AA47CD90A0F551C12270E533835613EDCE2E19AA9B0F61",
    "6CDBC0F2AA54D2CF7D5AC3B93F855AF03EEF7B07AAEE00341A6266C30E08AE6",
    "3DD96A17111EC8F4C5DA3AD6794C0961CEEE452CBE92C7A0941112B36ED9BF3",
    "5EAFB1EDEEDC5C07AC07FDD06159344A2CFB92196A65D9EC0C5E732C36687DC",
    "4AB038D7B09EDA9324577B260FEAEBDBCEC5A7B7C7F449B312CFCD065C207E6",
    "4CA71981E4DF6B505D2B0D94E235608463C58052570F68E495FC80C7FDEF220",
    "6DEE9C6DA4617E32AA419899C8EA8137E9B59D7E2759FFE573C15B77E413D2F",
    "58F9E60B34DDAB84DCBE2396065A4305B4A795A4770E4541E625D0460C6F186",
    "47B7B4A802A10C1E6C9C735DB6C34042D290906F274BEA8FCECEF17FC9AF632",
    "1849BCDB9AD7171096ECC936A186774084A074BE0BFC0FBB9463A06A2BD430C",
    "41870FBE04438348AF5767BDDAECD8AEA3B49B4217547DEC4D699B1466736CC",
    "226C04E598076A9FA02AA64557DAF28C0EC42E3D4DA68D1965029D284738B07",
    "1F0E971F0485A5B42EB92D6655C3DDB475CEC4371F269A95335B2A7D6DAC0FB",
    "9F31CC2907DCCBF994D35AA47EE3F4EBDF3703F795047A7B40DD3926431563",
    "4B40CCE78F3B641E31CE4DF58CE5A42C22CFBC198C84451FFE8CCA4C64BD7D2",
    "191660489E4BD8A3E4563173DE4A226F3AC736962FDFB70F72CB93CE50F8B9F",
    "18C0919618DB971F74EB01F293F2DAEA814B475103373DC7ED8DD4C7B467410",
    "35B60253848530E845C8753121577D0EF37002E941C3DC1FB240BD57EADC803",
    "1AE99DB1575AE91C8B43A9F71A5F362581AD9B413D97FA6FD029134957451D5",
    "3E6E1D0F3F8A0F728148EBCBD5D7D337D7CB8FEB58A37D2D1DFB357E172647B",
    "18BC36DFFA8F96A659E1A171B55D2706EE3E9AD619E16F5C38DD1F4A209B8F3",
    "2C7A3EF1AFB6A302B54AFC3A107FF9199A16EFE9A1CC3AB83FA5B64893DE4ED",
    "53A7BD889BED07BF5E27DD8E92F6AE85E4FE4E84B0C6DDE9856E94469DE4BD7",
    "4D383FF7FFC6318FDA704ACA35995F86BEC5A02CE9A0BF9D3CC0CC2F03CCEA9",
    "4667B6762FB8AD53D07EF7E8A65B21CA96E0B3503037710D1292519C326F5CD",
    "2CC8B43E75CF0B42A93C39EA98BCD46055DCCC9589F02EB7FB536422E5921F",
    "6B32EE98680871D38751447BFD76086BA4DF0E7BE59C55F4B2CE25582BF9C60",
    "3E907927C7182FAAA3B3C81358B82E734EFAC1F0609F0862D635CB1387102A3",
    "3F3A5057B3A08975F0253728E512AF78D2F437973F6A93793EA5E8424FBC6EA",
    "14B491D73724779F8AA74B3FD8AA5821C21E1017224726A7A946BB6CA68D8F5",
    "5C8278C7BBFC30AE7F60E514FE3B9367ACA84C54AD1373861695EA4ABB814EF",
    "64851937F9836EE5A08A7DDE65E44B467018A82BA3BF99BBA0B4502755C8074",
    "6A9AC84251294769ECA450FFB52B441882BE77CB85F422FF9EA5E73F1D971DC",
    "37EC35B710B0D04C9A2B71F2F7BD098C6A81D991D27F0FC1884F5CA545064DE",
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
