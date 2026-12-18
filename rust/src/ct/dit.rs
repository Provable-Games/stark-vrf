//! Arm's data-independent timing (FEAT_DIT): with PSTATE.DIT set, Arm guarantees that the
//! timing of data-processing instructions, the 64-bit multiplies of the field arithmetic
//! included, does not depend on the values they process. Without it, constant time on Arm
//! rests on how the core happens to be built. PSTATE is per thread. On other architectures,
//! and on Arm cores without FEAT_DIT, nothing here does anything.

use core::marker::PhantomData;

/// Sets PSTATE.DIT on the calling thread, if the CPU has FEAT_DIT, and leaves it set: for a
/// caller that wants it for the whole thread. True if set; false on other CPUs and
/// architectures.
pub(crate) fn enable_dit() -> bool {
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("dit") {
        // SAFETY: the CPU has FEAT_DIT, checked above.
        unsafe { aarch64::set_dit() };
        return true;
    }
    false
}

/// Whether PSTATE.DIT is set on the calling thread: `None` where the CPU has no FEAT_DIT or
/// the architecture is not aarch64. For the tests and the assembly probe.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn dit_enabled() -> Option<bool> {
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("dit") {
        // SAFETY: the CPU has FEAT_DIT, checked above.
        return Some(unsafe { aarch64::read_dit() });
    }
    None
}

/// Sets PSTATE.DIT for its lifetime, on aarch64 with FEAT_DIT, and restores it when dropped:
/// cleared again if it was clear before. For the operations on secrets (key construction,
/// proving). Not `Send`: PSTATE belongs to the thread that set it.
pub(crate) struct DitGuard {
    /// Whether to clear DIT on drop: this guard set it.
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    restore: bool,
    _not_send: PhantomData<*const ()>,
}

impl DitGuard {
    pub(crate) fn new() -> Self {
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("dit") {
            // SAFETY: the CPU has FEAT_DIT, checked above.
            let was_set = unsafe { aarch64::read_dit() };
            if !was_set {
                // SAFETY: as above.
                unsafe { aarch64::set_dit() };
            }
            return Self {
                restore: !was_set,
                _not_send: PhantomData,
            };
        }
        Self {
            restore: false,
            _not_send: PhantomData,
        }
    }
}

impl Drop for DitGuard {
    fn drop(&mut self) {
        #[cfg(target_arch = "aarch64")]
        if self.restore {
            // SAFETY: `restore` is set only after FEAT_DIT was detected.
            unsafe { aarch64::clear_dit() };
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod aarch64 {
    // `set_dit` and `clear_dit` are never inlined, and their `asm!` may touch memory (no
    // `nomem`), so that each is a barrier the compiler can't move the guarded arithmetic's
    // loads and stores across, even in a build where FEAT_DIT is enabled at compile time.

    /// `msr dit, #1`.
    ///
    /// # Safety
    /// The CPU must have FEAT_DIT.
    #[inline(never)]
    #[target_feature(enable = "dit")]
    pub(super) unsafe fn set_dit() {
        // SAFETY: sets PSTATE.DIT only.
        unsafe { core::arch::asm!("msr dit, #1", options(nostack, preserves_flags)) };
    }

    /// `msr dit, #0`.
    ///
    /// # Safety
    /// The CPU must have FEAT_DIT.
    #[inline(never)]
    #[target_feature(enable = "dit")]
    pub(super) unsafe fn clear_dit() {
        // SAFETY: clears PSTATE.DIT only.
        unsafe { core::arch::asm!("msr dit, #0", options(nostack, preserves_flags)) };
    }

    /// PSTATE.DIT: bit 24 of the DIT register.
    ///
    /// # Safety
    /// The CPU must have FEAT_DIT.
    #[target_feature(enable = "dit")]
    pub(super) unsafe fn read_dit() -> bool {
        let v: u64;
        // SAFETY: reads PSTATE.DIT only.
        unsafe {
            core::arch::asm!(
                "mrs {}, dit",
                out(reg) v,
                options(nomem, nostack, preserves_flags)
            )
        };
        v & (1 << 24) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DIT is set where the CPU has it, and reads back; the guard sets it and restores the
    /// previous state; elsewhere nothing is set. On a new thread each time, since PSTATE is
    /// per thread.
    #[test]
    fn dit_is_set_and_restored_where_the_cpu_has_it() {
        std::thread::spawn(|| {
            #[cfg(target_arch = "aarch64")]
            let has = std::arch::is_aarch64_feature_detected!("dit");
            #[cfg(not(target_arch = "aarch64"))]
            let has = false;
            let before = dit_enabled();
            assert_eq!(before.is_some(), has);
            {
                let _g = DitGuard::new();
                assert_eq!(dit_enabled(), has.then_some(true));
                {
                    let _inner = DitGuard::new();
                    assert_eq!(dit_enabled(), has.then_some(true));
                }
                assert_eq!(dit_enabled(), has.then_some(true), "nested guard kept it");
            }
            assert_eq!(dit_enabled(), before, "restored");
            assert_eq!(enable_dit(), has);
            assert_eq!(dit_enabled(), has.then_some(true));
            {
                let _g = DitGuard::new();
            }
            assert_eq!(
                dit_enabled(),
                has.then_some(true),
                "a guard keeps a DIT it didn't set"
            );
        })
        .join()
        .unwrap();
    }
}
