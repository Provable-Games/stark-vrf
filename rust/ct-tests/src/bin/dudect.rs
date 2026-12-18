//! A dudect-style timing harness for the constant-time code (Reparaz, Balasch and Verbauwhede,
//! "Dude, is my code constant time?", 2017).
//!
//! Each test takes N measurements; the class of each (0: a fixed input, 1: a random one) is
//! drawn at random and the classes are interleaved; inputs are computed before the timed
//! region; one call is timed (x86_64: `lfence; rdtsc; lfence`; aarch64: `isb; mrs cntvct_el0`;
//! elsewhere `Instant`). Welch's t-test on the raw times and on the times cropped at dudect's
//! percentiles; the report gives the raw t and the largest |t| over the crops.
//!
//! - **Constant-time classes:** |t| > 4.5 is a warning (dudect's threshold), |t| > 10 a
//!   failure.
//! - **A/A runs** (both classes random) show the noise floor: informational. Their |t| never
//!   fails the run (only an undefined one does), and above 4.5 it is reported as noise, not as
//!   a warning.
//! - **Positive controls** (arkworks' variable-time multiplication and inversion) must show
//!   |t| > 10, or the harness can't see a leak on this machine.
//! - **Equal crops:** a crop in which every time of both classes is one and the same value
//!   (a fast operation at the timer's minimum) has no statistic (0 / 0). It is counted, and
//!   reported, as an equal crop, and gives no t.
//! - **Undefined statistic:** the test's |t| is undefined, which fails every kind of test, when
//!   the raw times have none, when no crop has more than 100 times of each class, or when every
//!   crop that has is equal: the timer can't tell the calls apart, so there is no evidence
//!   either way.
//! - **Classes constant at different values** in a crop give an infinite |t|: a leak. This takes
//!   precedence over an undefined statistic: classes each constant at a different value over
//!   the raw times leave no crop with enough samples of both, and are still a leak.
//!
//! Exit status 1 if a constant-time class fails, a control is not detected or a statistic is
//! undefined; 2 for a usage error (an unknown test, a CT_SCALE that isn't a number in
//! (0, MAX_SCALE], or a CT_REPORT that can't be written), which comes first: a report that
//! couldn't be written at the end exits 2 whatever the results. Timing on a shared machine is
//! noisy: the result is advisory.
//!
//! Usage: `cargo run --release --bin dudect -- [TEST_PREFIX...]`; `CT_SCALE=0.5` halves every
//! sample count (unset or empty: 1, as dudect.sh takes it; at most 100, so that no count
//! overflows memory); `CT_REPORT=FILE`
//! also writes the results as a Markdown table (an empty value: none). Pin it to one
//! core (`taskset -c 2`) for steadier numbers. `-- --self-test` checks the statistic on
//! synthetic times (equal crops, an undefined statistic, a leak) and times nothing.

use std::hint::black_box;

#[allow(dead_code)]
#[path = "../../../src/ct/mod.rs"]
mod ct;

use ct::field::{Fp, Fs, Modulus, StarkN};
use ct::point::{Affine, GENERATOR};
use ct::secret::SecretScalar;
use rand_core::{Rng, TryCryptoRng, TryRng};

#[inline(always)]
fn cycles() -> u64 {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: lfence and rdtsc are available on every x86_64 CPU.
    unsafe {
        core::arch::x86_64::_mm_lfence();
        let t = core::arch::x86_64::_rdtsc();
        core::arch::x86_64::_mm_lfence();
        t
    }
    #[cfg(target_arch = "aarch64")]
    {
        let t: u64;
        // SAFETY: reads the virtual counter, which Linux lets user space read. Not `nomem`:
        // the compiler must assume it touches memory, so it can't move the timed call across it.
        // isb on both sides, as x86's lfence: the read waits for earlier instructions, and
        // later ones don't start before it.
        unsafe {
            core::arch::asm!("isb", "mrs {}, cntvct_el0", "isb", out(reg) t, options(nostack))
        };
        t
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        use std::sync::OnceLock;
        static START: OnceLock<std::time::Instant> = OnceLock::new();
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_nanos() as u64
    }
}

/// SplitMix64: the harness's own randomness (classes, random inputs) and the blinding RNG.
struct SplitMix(u64);

impl TryRng for SplitMix {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        Ok(z ^ (z >> 31))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let w = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        Ok(())
    }
}
impl TryCryptoRng for SplitMix {}

/// A broken "RNG" that always returns 0: it turns the ladder's blinding off. The blinding
/// factor is then `r = 0 | 1 = 1`, so the ladder runs on `k + n` (the unit test
/// `the_blinded_scalar_is_k_plus_r_n` checks the two extreme scalars below), and the
/// projective randomizer is 1.
struct ZeroRng;
impl TryRng for ZeroRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(0)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(0)
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Self::Error> {
        d.fill(0);
        Ok(())
    }
}
impl TryCryptoRng for ZeroRng {}

struct Stats {
    n: [f64; 2],
    mean: [f64; 2],
    m2: [f64; 2],
}

impl Stats {
    fn new() -> Self {
        Self {
            n: [0.0; 2],
            mean: [0.0; 2],
            m2: [0.0; 2],
        }
    }
    fn push(&mut self, c: usize, x: f64) {
        self.n[c] += 1.0;
        let d = x - self.mean[c];
        self.mean[c] += d / self.n[c];
        self.m2[c] += d * (x - self.mean[c]);
    }
    fn t(&self) -> f64 {
        let v0 = self.m2[0] / (self.n[0] - 1.0);
        let v1 = self.m2[1] / (self.n[1] - 1.0);
        (self.mean[0] - self.mean[1]) / (v0 / self.n[0] + v1 / self.n[1]).sqrt()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// Constant-time code: must not leak.
    Ct,
    /// Both classes random: the noise floor.
    AA,
    /// Variable-time code: must leak.
    Control,
}

struct Report {
    name: &'static str,
    kind: Kind,
    n: usize,
    medians: [u64; 2],
    t_raw: f64,
    t_max: f64,
    crop_at: f64,
    mde: f64,
    equal: usize,
    verdict: &'static str,
}

/// Welch's t on the raw times, and the largest |t| over the raw times and dudect's crops,
/// with the crop's percentile (1.0 for the raw times), and the number of equal crops.
///
/// A crop in which every time of both classes is the same value has t = 0 / 0: the timer
/// reads one value there (a fast operation often takes the timer's minimum), so the crop
/// shows equal times but no statistic. It is counted as an equal crop, not as a t. The result
/// is undefined (NaN), which fails the test, when the raw times have no statistic, when no crop
/// has enough samples, or when every crop with enough samples is equal: the timer then can't
/// tell the calls apart, and there is no evidence either way. A crop whose classes are each
/// constant at different values has an infinite |t|: a leak (also over the raw times alone,
/// which then keeps every crop from having enough samples).
fn statistic(classes: &[u8], times: &[u64]) -> (f64, f64, f64, usize, Stats) {
    let mut sorted = times.to_vec();
    sorted.sort_unstable();
    let pct = |p: f64| sorted[((sorted.len() as f64 - 1.0) * p) as usize];
    // dudect's crop thresholds: 1 - 0.5^(10 (i + 1) / 100), i in 0..100
    let crops: Vec<(f64, u64)> = (0..100)
        .map(|i| {
            let p = 1.0 - 0.5f64.powf(10.0 * (i as f64 + 1.0) / 100.0);
            (p, pct(p))
        })
        .collect();
    let mut raw = Stats::new();
    let mut cropped: Vec<Stats> = crops.iter().map(|_| Stats::new()).collect();
    for (&c, &t) in classes.iter().zip(times) {
        raw.push(c as usize, t as f64);
        for (s, (_, th)) in cropped.iter_mut().zip(&crops) {
            if t < *th {
                s.push(c as usize, t as f64);
            }
        }
    }
    let t_raw = raw.t();
    let (mut t_max, mut crop_at) = (t_raw, 1.0);
    let (mut eligible, mut equal) = (0, 0);
    for (s, (p, _)) in cropped.iter().zip(&crops) {
        if s.n[0] > 100.0 && s.n[1] > 100.0 {
            eligible += 1;
            let t = s.t();
            if t.is_nan() {
                equal += 1;
            } else if t.abs() > t_max.abs() {
                t_max = t;
                crop_at = *p;
            }
        }
    }
    if t_raw.is_nan() || (t_raw.is_finite() && equal == eligible) {
        t_max = f64::NAN;
    }
    (t_raw, t_max, crop_at, equal, raw)
}

fn analyse(name: &'static str, kind: Kind, classes: &[u8], times: &[u64]) -> Report {
    let (t_raw, t_max, crop_at, equal, raw) = statistic(classes, times);
    let med = |c: u8| {
        let mut v: Vec<u64> = classes
            .iter()
            .zip(times)
            .filter(|(k, _)| **k == c)
            .map(|(_, t)| *t)
            .collect();
        v.sort_unstable();
        v[v.len() / 2]
    };
    let se =
        (raw.m2[0] / (raw.n[0] - 1.0) / raw.n[0] + raw.m2[1] / (raw.n[1] - 1.0) / raw.n[1]).sqrt();
    let t = t_max.abs();
    let verdict = verdict(kind, t);
    let r = Report {
        name,
        kind,
        n: times.len(),
        medians: [med(0), med(1)],
        t_raw,
        t_max,
        crop_at,
        mde: 4.5 * se,
        equal,
        verdict,
    };
    println!(
        "{name:<44} n={:>8}  median fixed/random = {:>9}/{:>9}  t_raw={t_raw:>8.2}  max|t|={t:>8.2} (crop p={crop_at:.3})  MDE={:>8.1}  equal crops={equal:>3}  {verdict}",
        r.n, r.medians[0], r.medians[1], r.mde,
    );
    r
}

/// The verdict on |t|: undefined (NaN) for every kind; otherwise by the thresholds, where an
/// infinite |t| (classes constant at different values) is the largest leak. An A/A run is the
/// noise floor: above 4.5 it is noise, never a warning or a leak.
fn verdict(kind: Kind, t: f64) -> &'static str {
    match (kind, t > 10.0, t > 4.5) {
        _ if t.is_nan() => "UNDEFINED (is the timer too coarse?)",
        (Kind::Control, true, _) => "leak detected (control: expected)",
        (Kind::Control, false, _) => "CONTROL NOT DETECTED",
        (Kind::AA, _, true) => "noise (A/A, informational)",
        (_, true, _) => "LEAK",
        (_, false, true) => "warning",
        _ => "no leak detected",
    }
}

/// Whether |t| fails the run: an undefined statistic for every kind (it is no evidence either
/// way), a constant-time class above 10, a control at or below 10.
fn fails(kind: Kind, t: f64) -> bool {
    t.is_nan()
        || match kind {
            Kind::Ct => t > 10.0,
            Kind::Control => t <= 10.0,
            Kind::AA => false,
        }
}

/// The largest |t|, or NaN if any is NaN (`f64::max` drops a NaN).
fn max_abs(ts: impl IntoIterator<Item = f64>) -> f64 {
    ts.into_iter().fold(0.0, |m: f64, t| {
        if m.is_nan() || t.is_nan() {
            f64::NAN
        } else {
            m.max(t.abs())
        }
    })
}

/// The largest |t| over the constant-time classes, as the run reports it: "none measured" if
/// no constant-time class ran (a run of controls or A/A runs alone), not a maximum of 0; NaN
/// if any of them is undefined.
fn max_ct_text(ts: impl IntoIterator<Item = (Kind, f64)>) -> String {
    let ct: Vec<f64> = ts
        .into_iter()
        .filter(|&(kind, _)| kind == Kind::Ct)
        .map(|(_, t)| t)
        .collect();
    if ct.is_empty() {
        "none measured".into()
    } else {
        format!("{:.2}", max_abs(ct))
    }
}

/// The reports as a Markdown table (for `CT_REPORT`).
fn markdown(timer: &str, reports: &[Report], max_ct: &str) -> String {
    let mut s = format!(
        "Timer: {timer}. Constant-time classes: |t| > 4.5 warns, |t| > 10 fails; controls must \
         exceed 10; A/A runs are informational (the noise floor); an undefined statistic fails \
         every kind.\n\n\
         | Test | Kind | n | Median fixed / random | t (raw) | max \\|t\\| | Crop p | MDE | Equal crops | Verdict |\n\
         | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n"
    );
    for r in reports {
        let kind = match r.kind {
            Kind::Ct => "constant time",
            Kind::AA => "A/A",
            Kind::Control => "control",
        };
        s += &format!(
            "| {} | {kind} | {} | {} / {} | {:.2} | {:.2} | {:.3} | {:.1} | {} | {} |\n",
            r.name,
            r.n,
            r.medians[0],
            r.medians[1],
            r.t_raw,
            r.t_max.abs(),
            r.crop_at,
            r.mde,
            r.equal,
            r.verdict
        );
    }
    s + &format!("\nmax |t| over the constant-time classes: {max_ct}\n")
}

/// The timer's name and resolution.
fn timer() -> String {
    #[cfg(target_arch = "x86_64")]
    return "rdtsc (cycles)".into();
    #[cfg(target_arch = "aarch64")]
    {
        let f: u64;
        // SAFETY: reads the counter's frequency, which Linux lets user space read.
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
        format!("cntvct_el0 (ticks of {:.1} MHz)", f as f64 / 1e6)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return "Instant (ns)".into();
}

/// The statistic on synthetic times, without timing anything: an undefined crop must make the
/// result undefined, and a plain difference must show.
fn self_test() {
    let mut r = SplitMix(9);
    let n = 20_000;
    let classes: Vec<u8> = (0..n).map(|_| (r.next_u32() & 1) as u8).collect();
    // A fast operation: half the times are the timer's minimum, 100, two fifths 101, the rest
    // spread. The crops at percentiles in (0.5, 0.9] keep only the 100s: equal, no statistic;
    // the others decide.
    let fast: Vec<u64> = (0..n)
        .map(|i| match i % 10 {
            0..=4 => 100,
            5..=8 => 101,
            _ => 102 + r.next_u64() % 50,
        })
        .collect();
    let (_, t_max, _, equal, _) = statistic(&classes, &fast);
    assert!(equal > 0, "the crops of only 100s are equal");
    assert!(
        t_max.is_finite() && t_max.abs() < 4.5,
        "the other crops decide: {t_max}"
    );
    // A coarse timer: every time is 100 but one in twenty, 101. Every crop with enough
    // samples holds only 100s: no crop has a statistic, so the test's is undefined.
    let coarse: Vec<u64> = (0..n)
        .map(|i| if i % 20 == 0 { 101 } else { 100 })
        .collect();
    let (t_raw, t_max, _, _, _) = statistic(&classes, &coarse);
    assert!(t_raw.is_finite(), "the raw times have variance: {t_raw}");
    assert!(
        t_max.is_nan(),
        "all crops equal must make t undefined, got {t_max}"
    );
    // A timer coarser still: three times of 101 among 20,000, the rest 100. Every percentile is
    // 100, so no crop has a time (none is below 100): undefined, not the raw t's verdict.
    let outliers: Vec<u64> = (0..n)
        .map(|i| if i % 9_999 == 0 { 101 } else { 100 })
        .collect();
    let (t_raw, t_max, _, _, _) = statistic(&classes, &outliers);
    assert!(t_raw.is_finite(), "the raw times have variance: {t_raw}");
    assert!(
        t_max.is_nan(),
        "no crop with enough samples must make t undefined, got {t_max}"
    );
    // Each class constant at its own value (100 and 101) below the crops at 102: an
    // infinite |t|, a leak.
    let split: Vec<u64> = classes
        .iter()
        .enumerate()
        .map(|(i, &c)| match i % 100 {
            0..=94 => 100 + u64::from(c),
            95..=97 => 102,
            _ => 200 + r.next_u64() % 50,
        })
        .collect();
    let (_, t_max, _, _, _) = statistic(&classes, &split);
    assert!(
        t_max.is_infinite(),
        "constant but different classes must leak: {t_max}"
    );
    // Each class constant at its own value, with nothing else: the raw t is infinite and no
    // crop has both classes (the crops below 101 hold only class 0), so the raw t decides, a
    // leak; not undefined.
    let constant: Vec<u64> = classes.iter().map(|&c| 100 + u64::from(c)).collect();
    let (t_raw, t_max, _, _, _) = statistic(&classes, &constant);
    assert!(
        t_raw.is_infinite() && t_max.is_infinite(),
        "constant classes alone must leak: raw {t_raw}, max {t_max}"
    );
    assert_eq!(verdict(Kind::Ct, t_max.abs()), "LEAK");
    assert!(fails(Kind::Ct, t_max.abs()));
    assert_eq!(
        verdict(Kind::Control, t_max.abs()),
        "leak detected (control: expected)"
    );
    assert!(!fails(Kind::Control, t_max.abs()));
    // The thresholds, below, at and above 4.5 and 10, for a constant-time class and a control:
    // (|t|, the class's verdict and whether it fails, the control's verdict and whether it
    // fails). A finite control at or below 10 is not detected, and fails the run.
    let detected = "leak detected (control: expected)";
    let missed = "CONTROL NOT DETECTED";
    for (t, ct, ct_fails, control, control_fails) in [
        (0.0, "no leak detected", false, missed, true),
        (4.4, "no leak detected", false, missed, true),
        (4.5, "no leak detected", false, missed, true),
        (4.6, "warning", false, missed, true),
        (9.9, "warning", false, missed, true),
        (10.0, "warning", false, missed, true),
        (10.1, "LEAK", true, detected, false),
        (11.0, "LEAK", true, detected, false),
        (1000.0, "LEAK", true, detected, false),
        (f64::INFINITY, "LEAK", true, detected, false),
    ] {
        assert_eq!(verdict(Kind::Ct, t), ct, "a constant-time class at {t}");
        assert_eq!(fails(Kind::Ct, t), ct_fails, "a constant-time class at {t}");
        assert_eq!(verdict(Kind::Control, t), control, "a control at {t}");
        assert_eq!(fails(Kind::Control, t), control_fails, "a control at {t}");
    }
    // The reported maximum: over the constant-time classes only, NaN if one is undefined, and
    // "none measured" without one.
    assert_eq!(
        max_ct_text([(Kind::Ct, 3.0), (Kind::Control, 50.0), (Kind::Ct, -7.25)]),
        "7.25"
    );
    assert_eq!(max_ct_text([(Kind::Ct, 3.0), (Kind::Ct, f64::NAN)]), "NaN");
    assert_eq!(
        max_ct_text([(Kind::Control, 50.0), (Kind::AA, 2.0)]),
        "none measured"
    );
    assert_eq!(max_ct_text([]), "none measured");
    for kind in [Kind::Ct, Kind::AA, Kind::Control] {
        assert!(verdict(kind, f64::NAN).starts_with("UNDEFINED") && fails(kind, f64::NAN));
    }
    // A/A: informational at any defined |t|, and never a warning (dudect.sh annotates those).
    assert_eq!(verdict(Kind::Ct, 5.0), "warning");
    for t in [1.0, 5.0, 11.0, f64::INFINITY] {
        assert!(!verdict(Kind::AA, t).ends_with("warning") && !fails(Kind::AA, t));
    }
    assert_eq!(verdict(Kind::AA, 5.0), "noise (A/A, informational)");
    // CT_SCALE: the parser of the harness and dudect.sh.
    for ok in ["1", "0.5", "4", "+2", "1.", ".5", "1e2", "100", "1E-3"] {
        assert!(parse_scale(ok).is_some(), "{ok} is a scale");
    }
    for bad in [
        "", "0", "-1", "NaN", "inf", "infinity", "1e308", "100.5", "1_0", " 1", "x", "0x10",
    ] {
        assert!(parse_scale(bad).is_none(), "{bad:?} is not a scale");
    }
    // one sign at most, as dudect.sh's float() takes it
    for bad in ["++1", "+-1", "-+1", "++0.00001", "+"] {
        assert!(parse_scale(bad).is_none(), "{bad:?} is not a scale");
    }
    // CT_SCALE in the environment: unset or empty is 1, as in dudect.sh; anything else, the
    // parser's
    use std::env::VarError;
    assert_eq!(scale_of(Err(VarError::NotPresent)), Ok(1.0));
    assert_eq!(scale_of(Ok(String::new())), Ok(1.0));
    assert_eq!(scale_of(Ok("0.5".into())), Ok(0.5));
    for bad in [" ", "0", "x"] {
        assert!(scale_of(Ok(bad.into())).is_err(), "{bad:?} is not a scale");
    }
    // The exit status: a report that couldn't be written exits 2, even when a test failed.
    assert_eq!(exit_status(true, false), 2);
    assert_eq!(exit_status(false, false), 2);
    assert_eq!(exit_status(true, true), 1);
    assert_eq!(exit_status(false, true), 0);
    // An undefined class stays in the maximum, whatever comes after it.
    assert!(max_abs([1.0, f64::NAN, 2.0]).is_nan());
    assert_eq!(max_abs([1.0, -3.0, 2.0]), 3.0);
    // Class 1 slower by 5 on a spread of 100: detected.
    let leaky: Vec<u64> = classes
        .iter()
        .map(|&c| 1000 + r.next_u64() % 100 + 5 * u64::from(c))
        .collect();
    let (_, t_max, _, _, _) = statistic(&classes, &leaky);
    assert!(t_max.abs() > 10.0, "a difference of 5 must show: {t_max}");
    // No difference: not detected.
    let flat: Vec<u64> = classes.iter().map(|_| 1000 + r.next_u64() % 100).collect();
    let (_, t_max, _, _, _) = statistic(&classes, &flat);
    assert!(t_max.abs() < 4.5, "no difference must not show: {t_max}");
    println!(
        "ok: self-test: equal crops are counted, all crops equal or none with enough samples is \
         undefined, constant classes \
         apart leak (a LEAK; a control detected), with or without other times, a difference \
         shows, no difference doesn't, the thresholds of both kinds around 4.5 and 10, the \
         maximum over the constant-time classes (undefined if one is, or none measured), A/A is \
         informational, CT_SCALE's parser and its unset or empty value, a report error's exit \
         status first"
    );
}

/// The timed call: never inlined, so that the assembly check (`ct_asm_check.py --dudect`) can
/// find it between the two timer reads, and so that none of `f`'s work is scheduled outside
/// them.
#[inline(never)]
fn timed<I, O>(f: &mut impl FnMut(&I) -> O, x: &I) -> O {
    f(x)
}

/// Times `f` on each class-labelled input.
fn run<I, O>(
    name: &'static str,
    kind: Kind,
    inputs: &[(u8, I)],
    mut f: impl FnMut(&I) -> O,
) -> Report {
    for (_, x) in inputs.iter().take(inputs.len().min(1000)) {
        black_box(f(black_box(x)));
    }
    let mut times = Vec::with_capacity(inputs.len());
    for (_, x) in inputs {
        let x = black_box(x);
        let t0 = cycles();
        let o = timed(&mut f, x);
        let t1 = cycles();
        black_box(o);
        times.push(t1.wrapping_sub(t0));
    }
    let classes: Vec<u8> = inputs.iter().map(|(c, _)| *c).collect();
    analyse(name, kind, &classes, &times)
}

fn labelled<I>(
    n: usize,
    r: &mut SplitMix,
    fixed: impl Fn() -> I,
    mut random: impl FnMut(&mut SplitMix) -> I,
) -> Vec<(u8, I)> {
    (0..n)
        .map(|_| {
            let c = (r.next_u32() & 1) as u8;
            (c, if c == 0 { fixed() } else { random(r) })
        })
        .collect()
}

fn aa<I>(n: usize, r: &mut SplitMix, mut random: impl FnMut(&mut SplitMix) -> I) -> Vec<(u8, I)> {
    (0..n)
        .map(|_| ((r.next_u32() & 1) as u8, random(r)))
        .collect()
}

fn bytes32(r: &mut SplitMix) -> [u8; 32] {
    let mut b = [0u8; 32];
    r.fill_bytes(&mut b);
    b
}

fn rand_fp(r: &mut SplitMix) -> Fp {
    Fp::from_bytes_be_checked(&bytes32(r)).0
}

fn rand_fs(r: &mut SplitMix) -> Fs {
    Fs::from_bytes_be_checked(&bytes32(r)).0
}

/// The big-endian bytes of a random valid secret key.
fn rand_key(r: &mut SplitMix) -> [u8; 32] {
    rand_fs(r).to_bytes_be()
}

/// The arkworks Stark curve, for the positive controls.
mod ark {
    use ark_ec::{short_weierstrass, short_weierstrass::SWCurveConfig, CurveConfig};
    use ark_ff::{Fp256, MontBackend, MontConfig, MontFp};

    #[derive(MontConfig)]
    #[modulus = "3618502788666131213697322783095070105623107215331596699973092056135872020481"]
    #[generator = "3"]
    pub struct BaseFieldConfig;

    #[derive(MontConfig)]
    #[modulus = "3618502788666131213697322783095070105526743751716087489154079457884512865583"]
    #[generator = "3"]
    pub struct ScalarFieldConfig;

    pub type BaseField = Fp256<MontBackend<BaseFieldConfig, 4>>;
    pub type ScalarField = Fp256<MontBackend<ScalarFieldConfig, 4>>;
    pub type Affine = short_weierstrass::Affine<StarkCurve>;

    pub struct StarkCurve;

    impl CurveConfig for StarkCurve {
        const COFACTOR: &'static [u64] = &[1];
        const COFACTOR_INV: ScalarField = MontFp!("1");
        type BaseField = BaseField;
        type ScalarField = ScalarField;
    }

    impl SWCurveConfig for StarkCurve {
        const COEFF_A: BaseField = MontFp!("1");
        const COEFF_B: BaseField =
            MontFp!("3141592653589793238462643383279502884197169399375105820974944592307816406665");
        const GENERATOR: Affine = Affine {
            x: MontFp!(
                "874739451078007766457464989774322083649278607533249481151382481072868806602"
            ),
            y: MontFp!(
                "152666792071518830868575557812948353041420400780739481342941381225525861407"
            ),
            infinity: false,
        };
    }
}

/// The tests, selected by prefix on the command line.
const PREFIXES: [&str; 19] = [
    "fp_mul",
    "fp_aa",
    "fs_mul",
    "fp_add",
    "fs_add",
    "fp_inv",
    "sqrt_ratio",
    "permute",
    "poseidon_key",
    "ladder_unblinded",
    "ladder_extreme",
    "ladder_blinded",
    "ladder_aa",
    "key",
    "map",
    "prove_key",
    "prove_alpha",
    "prove_aa",
    "control",
];

/// The largest CT_SCALE: the largest class then takes 10^8 samples, which still fit in memory.
const MAX_SCALE: f64 = 100.0;
const SCALE_USAGE: &str =
    "CT_SCALE must be a decimal number in (0, 100]: 1 for the harness's counts";

/// The scale from CT_SCALE (`std::env::var`): unset or empty, 1, as dudect.sh's
/// `${CT_SCALE:-1}` takes it; otherwise [`parse_scale`]'s value, or the usage error to print.
fn scale_of(var: Result<String, std::env::VarError>) -> Result<f64, String> {
    match var {
        Err(std::env::VarError::NotPresent) => Ok(1.0),
        Ok(s) if s.is_empty() => Ok(1.0),
        Err(std::env::VarError::NotUnicode(s)) => {
            Err(format!("CT_SCALE={s:?} is not text; {SCALE_USAGE}"))
        }
        Ok(s) => parse_scale(&s).ok_or_else(|| format!("CT_SCALE={s:?}; {SCALE_USAGE}")),
    }
}

/// The exit status at the end of a run: 2 if the report couldn't be written (a usage error,
/// like a CT_REPORT that can't be created, which exits 2 before measuring), whatever the
/// results; else 1 if a test failed; else 0.
fn exit_status(failed: bool, written: bool) -> i32 {
    if !written {
        2
    } else if failed {
        1
    } else {
        0
    }
}

/// CT_SCALE's value: a decimal number, ASCII digits with an optional `+`, point and exponent
/// (as `str::parse::<f64>` reads it, but no `inf` or `nan`, and no space), in (0, MAX_SCALE].
/// dudect.sh checks the same before it builds anything.
fn parse_scale(s: &str) -> Option<f64> {
    // One optional leading `+`, as Python's float() takes it: a second sign is refused.
    let digits = s.strip_prefix('+').unwrap_or(s);
    if digits.is_empty()
        || digits.starts_with(['+', '-'])
        || !digits
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
    {
        return None;
    }
    let v: f64 = digits.parse().ok()?;
    (v > 0.0 && v <= MAX_SCALE).then_some(v)
}

fn main() {
    use ark_ec::{short_weierstrass::SWCurveConfig, CurveGroup};
    use ark_ff::{Field, PrimeField};

    let args: Vec<String> = std::env::args().skip(1).collect();
    println!("timer: {}", timer());
    if args == ["--self-test"] {
        self_test();
        return;
    }
    let unknown: Vec<&String> = args
        .iter()
        .filter(|a| !PREFIXES.iter().any(|p| p.starts_with(a.as_str())))
        .collect();
    if !unknown.is_empty() {
        println!("FAIL: no test matches {unknown:?}; the prefixes are: {PREFIXES:?}");
        std::process::exit(2);
    }
    let want = |name: &str| args.is_empty() || args.iter().any(|a| name.starts_with(a.as_str()));
    let scale: f64 = scale_of(std::env::var("CT_SCALE")).unwrap_or_else(|e| {
        println!("FAIL: {e}");
        std::process::exit(2);
    });
    // The report's file, created now: a path that can't be written fails before measuring.
    let mut report = std::env::var_os("CT_REPORT")
        .filter(|p| !p.is_empty())
        .map(|path| match std::fs::File::create(&path) {
            Ok(f) => (path, f),
            Err(e) => {
                println!("FAIL: CT_REPORT={path:?}: {e}");
                std::process::exit(2);
            }
        });
    let n = |base: usize| ((base as f64) * scale).max(1000.0) as usize;
    let mut r = SplitMix(0xC7);
    let g = GENERATOR;
    let h: Affine = ct::ladder::ct_mul(&g, &rand_fs(&mut r), &mut r).unwrap();
    let mut reports = vec![];

    // ---- field and Poseidon ----
    if want("fp_mul") {
        let y = rand_fp(&mut r);
        let ins = labelled(n(1_000_000), &mut r, || Fp::ZERO, rand_fp);
        reports.push(run("fp_mul (x=0 vs random)", Kind::Ct, &ins, |x| x.mul(&y)));
        let pm1 = Fp::ONE.neg();
        let ins = labelled(n(1_000_000), &mut r, || pm1, rand_fp);
        reports.push(run("fp_mul (x=p-1 vs random)", Kind::Ct, &ins, |x| {
            x.mul(&y)
        }));
    }
    if want("fp_aa") {
        let y = rand_fp(&mut r);
        let ins = aa(n(1_000_000), &mut r, rand_fp);
        reports.push(run("fp_mul A/A (random vs random)", Kind::AA, &ins, |x| {
            x.mul(&y)
        }));
    }
    if want("fs_mul") {
        let y = rand_fs(&mut r);
        let ins = labelled(n(1_000_000), &mut r, || Fs::ZERO, rand_fs);
        reports.push(run("fs_mul (x=0 vs random)", Kind::Ct, &ins, |x| x.mul(&y)));
    }
    if want("fp_add") {
        let y = rand_fp(&mut r);
        let ins = labelled(n(1_000_000), &mut r, || Fp::ZERO, rand_fp);
        reports.push(run("fp_add+sub (x=0 vs random)", Kind::Ct, &ins, |x| {
            x.add(&y).sub(&y.double())
        }));
    }
    if want("fs_add") {
        let y = rand_fs(&mut r);
        let ins = labelled(n(1_000_000), &mut r, || Fs::ZERO, rand_fs);
        reports.push(run("fs_add+sub (x=0 vs random)", Kind::Ct, &ins, |x| {
            x.add(&y).sub(&y.double())
        }));
    }
    if want("fp_inv") {
        let ins = labelled(n(100_000), &mut r, || Fp::ONE, rand_fp);
        reports.push(run("Fp::invert (x=1 vs random)", Kind::Ct, &ins, |x| {
            x.invert()
        }));
        let ins = labelled(n(100_000), &mut r, || Fp::ZERO, rand_fp);
        reports.push(run("Fp::invert (x=0 vs random)", Kind::Ct, &ins, |x| {
            x.invert()
        }));
    }
    if want("sqrt_ratio") {
        let v = rand_fp(&mut r);
        let ins = labelled(n(10_000), &mut r, || Fp::ONE, rand_fp);
        reports.push(run("sqrt_ratio (u=1 vs random)", Kind::Ct, &ins, |u| {
            Fp::sqrt_ratio(u, &v)
        }));
    }
    if want("permute") {
        let ins = labelled(
            n(300_000),
            &mut r,
            || [Fp::ZERO; 3],
            |r| [rand_fp(r), rand_fp(r), rand_fp(r)],
        );
        reports.push(run("poseidon permute (0 vs random)", Kind::Ct, &ins, |s| {
            let mut s = *s;
            ct::poseidon::permute(&mut s);
            s
        }));
    }
    if want("poseidon_key") {
        // the suite's nonce hash (the specification, section 8): Hash(DST_NONCE, x, H.x, H.y),
        // for a fixed or random key x
        let (hx, hy, dst) = (h.x, h.y, rand_fp(&mut r));
        let ins = labelled(n(200_000), &mut r, || Fp::ONE, rand_fp);
        reports.push(run(
            "poseidon hash of a key (x=1 vs random)",
            Kind::Ct,
            &ins,
            |x| {
                let mut hs = ct::poseidon::Hasher::new();
                hs.update(&dst).update(x).update(&hx).update(&hy);
                hs.finalize()
            },
        ));
    }

    // ---- the ladder ----
    if want("ladder_unblinded") {
        let ins = labelled(n(20_000), &mut r, || Fs::ONE, rand_fs);
        reports.push(run(
            "ct_mul G, no blinding (k=1 vs random)",
            Kind::Ct,
            &ins,
            |k| ct::ladder::ct_mul(&g, k, &mut ZeroRng),
        ));
        let nm1 = Fs::ONE.neg();
        let ins = labelled(n(20_000), &mut r, || nm1, rand_fs);
        reports.push(run(
            "ct_mul G, no blinding (k=n-1 vs random)",
            Kind::Ct,
            &ins,
            |k| ct::ladder::ct_mul(&g, k, &mut ZeroRng),
        ));
    }
    if want("ladder_extreme") {
        // With r = 1 the ladder runs on k + n. kA = 2^252 - n gives k + n = 2^252 (one set
        // bit); kB = kA - 1 gives 2^252 - 1 (252 set bits): the most different bit patterns.
        let m = StarkN::M;
        let two252 = [0u64, 0, 0, 1 << 60];
        let mut ka = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d, b1) = two252[i].overflowing_sub(m[i]);
            let (d, b2) = d.overflowing_sub(borrow);
            ka[i] = d;
            borrow = u64::from(b1 || b2);
        }
        let ka = Fs::from_canonical(&ka);
        let kb = ka.sub(&Fs::ONE);
        let ins: Vec<(u8, Fs)> = (0..n(20_000))
            .map(|_| {
                let c = (r.next_u32() & 1) as u8;
                (c, if c == 0 { ka } else { kb })
            })
            .collect();
        reports.push(run(
            "ct_mul G, r=1 (k+n=2^252 vs 2^252-1)",
            Kind::Ct,
            &ins,
            |k| ct::ladder::ct_mul(&g, k, &mut ZeroRng),
        ));
    }
    if want("ladder_blinded") {
        let mut br = SplitMix(1);
        let ins = labelled(n(20_000), &mut r, || Fs::ONE, rand_fs);
        reports.push(run(
            "ct_mul G, blinded (k=1 vs random)",
            Kind::Ct,
            &ins,
            |k| ct::ladder::ct_mul(&g, k, &mut br),
        ));
        let ins = labelled(n(20_000), &mut r, || Fs::ONE, rand_fs);
        reports.push(run(
            "ct_mul H, blinded (k=1 vs random)",
            Kind::Ct,
            &ins,
            |k| ct::ladder::ct_mul(&h, k, &mut br),
        ));
    }
    if want("ladder_aa") {
        let ins = aa(n(20_000), &mut r, rand_fs);
        reports.push(run(
            "ct_mul A/A, no blinding (random vs random)",
            Kind::AA,
            &ins,
            |k| ct::ladder::ct_mul(&g, k, &mut ZeroRng),
        ));
    }

    // ---- key construction ----
    if want("key") {
        let one = Fs::ONE.to_bytes_be();
        let mut br = SplitMix(2);
        let mut x = SecretScalar::new(Fs::ZERO);
        let ins = labelled(n(20_000), &mut r, || one, rand_key);
        reports.push(run(
            "key from bytes, blinded (x=1 vs random)",
            Kind::Ct,
            &ins,
            |b| ct::secret::key_from_bytes_be(b, &mut br, &mut x),
        ));
        let ins = labelled(n(20_000), &mut r, || one, rand_key);
        reports.push(run(
            "key from bytes, no blinding (x=1 vs random)",
            Kind::Ct,
            &ins,
            |b| ct::secret::key_from_bytes_be(b, &mut ZeroRng, &mut x),
        ));
    }

    // ---- the map and its hint ----
    if want("map") {
        // a fixed u in each branch: 0 (the exceptional case, first branch), 1 (second
        // branch), and the first u >= 2 whose g(x1) is a square (the hint is then H.y)
        let first_branch = (2u64..)
            .map(|v| Fp::from_canonical(&[v, 0, 0, 0]))
            .find(|u| {
                let (h, hint) = ct::map::map_to_curve_ct(u);
                h.y.eq_mask(&hint) == !0
            })
            .unwrap();
        for (name, fixed) in [
            ("map_to_curve_ct (u=0 vs random)", Fp::ZERO),
            ("map_to_curve_ct (u=1, 2nd branch, vs random)", Fp::ONE),
            ("map_to_curve_ct (u in 1st branch vs random)", first_branch),
        ] {
            let ins = labelled(n(10_000), &mut r, || fixed, rand_fp);
            reports.push(run(name, Kind::Ct, &ins, ct::map::map_to_curve_ct));
        }
        let ins = aa(n(10_000), &mut r, rand_fp);
        reports.push(run(
            "map_to_curve_ct A/A (random vs random)",
            Kind::AA,
            &ins,
            ct::map::map_to_curve_ct,
        ));
    }

    // ---- prove (the specification, section 11), with its self-check ----
    // A key and its public key, from 32 bytes (the key construction's own blinding fixed).
    let key = |b: &[u8; 32]| {
        let mut x = SecretScalar::new(Fs::ZERO);
        let y = ct::secret::key_from_bytes_be(b, &mut SplitMix(3), &mut x).unwrap();
        (x, y)
    };
    let alpha_fixed = [rand_fp(&mut r).to_bytes_be()];
    if want("prove_key") {
        // a fixed key (x = 1) against random ones, alpha fixed: blinded, then with the
        // blinding off (an all-zero RNG)
        let one = Fs::ONE.to_bytes_be();
        let mut br = SplitMix(4);
        let ins = labelled(n(10_000), &mut r, || key(&one), |r| key(&rand_key(r)));
        reports.push(run(
            "prove, blinded (x=1 vs random)",
            Kind::Ct,
            &ins,
            |(x, y)| ct::vrf::prove(x, y, &alpha_fixed, &mut br),
        ));
        let ins = labelled(n(10_000), &mut r, || key(&one), |r| key(&rand_key(r)));
        reports.push(run(
            "prove, no blinding (x=1 vs random)",
            Kind::Ct,
            &ins,
            |(x, y)| ct::vrf::prove(x, y, &alpha_fixed, &mut ZeroRng),
        ));
    }
    if want("prove_alpha") {
        // alpha's value, two felts: all zero against random, the key fixed
        let (x, y) = key(&rand_key(&mut r));
        let mut br = SplitMix(5);
        let ins = labelled(
            n(10_000),
            &mut r,
            || [[0u8; 32]; 2],
            |r| [rand_fp(r).to_bytes_be(), rand_fp(r).to_bytes_be()],
        );
        reports.push(run(
            "prove (alpha=[0, 0] vs random, 2 felts)",
            Kind::Ct,
            &ins,
            |a| ct::vrf::prove(&x, &y, &a[..], &mut br),
        ));
    }
    if want("prove_aa") {
        let mut br = SplitMix(6);
        let ins = aa(n(10_000), &mut r, |r| key(&rand_key(r)));
        reports.push(run(
            "prove A/A (random x vs random x)",
            Kind::AA,
            &ins,
            |(x, y)| ct::vrf::prove(x, y, &alpha_fixed, &mut br),
        ));
    }

    // ---- positive controls: arkworks' variable-time code on the same classes ----
    if want("control") {
        let ag = ark::StarkCurve::GENERATOR;
        let rand_ark_fs = |r: &mut SplitMix| ark::ScalarField::from_be_bytes_mod_order(&bytes32(r));
        let ins = labelled(
            n(20_000),
            &mut r,
            || ark::ScalarField::from(1u64),
            rand_ark_fs,
        );
        reports.push(run(
            "CONTROL ark G*k (k=1 vs random)",
            Kind::Control,
            &ins,
            |k| (ag * k).into_affine(),
        ));
        // a fixed sparse k (65 set bits, 251 bits long) against random ones
        let sparse =
            ark::ScalarField::from_bigint(ark_ff::BigInt([u64::MAX, 0, 0, 1 << 58])).unwrap();
        let ins = labelled(n(20_000), &mut r, || sparse, rand_ark_fs);
        reports.push(run(
            "CONTROL ark G*k (sparse k vs random)",
            Kind::Control,
            &ins,
            |k| (ag * k).into_affine(),
        ));
        let x3 = ark::BaseField::from(3u64);
        let ins = labelled(
            n(100_000),
            &mut r,
            || x3,
            |r| ark::BaseField::from_be_bytes_mod_order(&bytes32(r)),
        );
        reports.push(run(
            "CONTROL ark inverse (x=3 vs random)",
            Kind::Control,
            &ins,
            |x| x.inverse(),
        ));
    }

    if reports.is_empty() {
        println!("FAIL: no test matches {args:?}; the prefixes are: {PREFIXES:?}");
        std::process::exit(2);
    }
    let max_ct = max_ct_text(reports.iter().map(|r| (r.kind, r.t_max)));
    let failed: Vec<&str> = reports
        .iter()
        .filter(|r| fails(r.kind, r.t_max.abs()))
        .map(|r| r.name)
        .collect();
    println!("max |t| over the constant-time classes: {max_ct}");
    let mut written = true;
    if let Some((path, f)) = report.as_mut() {
        use std::io::Write;
        if let Err(e) = f.write_all(markdown(&timer(), &reports, &max_ct).as_bytes()) {
            println!("FAIL: CT_REPORT={path:?}: {e}");
            written = false;
        }
    }
    if !failed.is_empty() {
        println!("FAIL: {failed:?}");
    }
    std::process::exit(exit_status(!failed.is_empty(), written));
}
