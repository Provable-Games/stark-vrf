pub mod ecvrf;
pub mod error;
pub mod math;

pub use ecvrf::{ECVRF, ECVRFImpl, Point, Proof};

#[cfg(test)]
mod tests {
    use super::ecvrf::{ECVRFImpl, Point, Proof};

    /// The example of docs/SPEC.md, section 18: x = 190, alpha = [42].
    #[test]
    fn ecvrf_verify() {
        let pk = Point {
            x: 0x5733e5c2c8030bc06888747525b1a1f0242ca770c9387b58a4529df0ca55499,
            y: 0x6b7ce8fb100a0098b060cd12d79449da00f1540e9176034ecb362f3605905ed,
        };
        let proof = Proof {
            gamma: Point {
                x: 0x3b811fc848e66e3161e0e845c7d88f7c8d86d6440d08c31d90c799221458dfa,
                y: 0x328cf878dd06adad55f0fe2e4e7affe8942206b49d474e3ebf4173dc5929ed4,
            },
            c: 0x480e9b7a7a56de1d6281d5f1cbfa52c85ad69a8a561be9af200b2fe612225f0,
            s: 0x77f5f38f0d79888a438e4a5bc066951db13b80474d5d5c3be126d606792f0d1,
            sqrt_ratio_hint: 0x588c8a5780970dc18076002669372cbfbe882d07c87cba4e9ec493cdb3e755d,
        };
        let ecvrf = ECVRFImpl::new(pk);
        let mut alpha = ArrayTrait::new();
        alpha.append(42);

        let expected_beta = 0x42ee9d8816dea04135cf504ea15e91c4112729171b62278c185a63d3d861f64;
        let actual_beta = ecvrf.verify(proof, alpha.span()).unwrap();
        assert_eq!(expected_beta, actual_beta);
    }
}

#[cfg(test)]
mod test_suite;
