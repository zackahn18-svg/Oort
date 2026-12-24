#![allow(dead_code)]

use core::fmt;
use core::sync::atomic::{Ordering, compiler_fence};

/// Deterministically overwrites every byte in `buf` with zero so the compiler
/// cannot elide the wipe as a dead store.
pub fn securezero(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }

    #[cfg(target_arch = "x86_64")]
    {
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        // SAFETY: `ptr` is valid for writes of `len` bytes and `buf` is exclusively borrowed.
        // The ABI guarantees DF=0 on entry; omitting `readonly`/`nomem` prevents dead-store elision.
        unsafe {
            core::arch::asm!(
                "rep stosb",
                inout("rdi") ptr => _,
                inout("rcx") len => _,
                in("al") 0u8,
                options(nostack, preserves_flags),
            );
        }
        compiler_fence(Ordering::SeqCst);
    }

    #[cfg(target_arch = "aarch64")]
    {
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        // SAFETY: `ptr` is valid for writes of `len` bytes, `len > 0`, and `buf` is exclusively borrowed.
        // Omitting `readonly`/`nomem` prevents dead-store elision.
        unsafe {
            core::arch::asm!(
                "2:",
                "strb wzr, [{ptr}], #1",
                "subs {len}, {len}, #1",
                "b.ne 2b",
                ptr = inout(reg) ptr => _,
                len = inout(reg) len => _,
                options(nostack),
            );
        }
        compiler_fence(Ordering::SeqCst);
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        for byte in buf.iter_mut() {
            // SAFETY: Each reference in `buf` is valid for a single-byte volatile write.
            unsafe {
                core::ptr::write_volatile(byte, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Compares two byte slices in constant time with respect to their contents.
/// Returns `false` immediately if their lengths differ.
pub fn cteq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a.is_empty() {
        return true;
    }

    #[cfg(target_arch = "x86_64")]
    let diff = {
        // SAFETY: `a` and `b` have identical non-zero length `a.len()`.
        unsafe { ctdiff_x86_64(a.as_ptr(), b.as_ptr(), a.len()) }
    };

    #[cfg(target_arch = "aarch64")]
    let diff = {
        // SAFETY: `a` and `b` have identical non-zero length `a.len()`.
        unsafe { ctdiff_aarch64(a.as_ptr(), b.as_ptr(), a.len()) }
    };

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let diff = ctdiff_fallback(a, b);

    diff == 0
}

#[cfg(target_arch = "x86_64")]
unsafe fn ctdiff_x86_64(a: *const u8, b: *const u8, len: usize) -> u8 {
    let mut acc: u64 = 0;
    let mut idx: usize = 0;
    // SAFETY: Caller guarantees `a` and `b` are valid for reads of `len` bytes and `len > 0`.
    unsafe {
        core::arch::asm!(
            "2:",
            "movzx {va}, byte ptr [{a} + {idx}]",
            "movzx {vb}, byte ptr [{b} + {idx}]",
            "xor {va}, {vb}",
            "or {acc}, {va}",
            "inc {idx}",
            "cmp {idx}, {len}",
            "jb 2b",
            a = in(reg) a,
            b = in(reg) b,
            len = in(reg) len,
            idx = inout(reg) idx,
            acc = inout(reg) acc,
            va = out(reg) _,
            vb = out(reg) _,
            options(nostack, readonly),
        );
    }
    let _ = idx;
    acc as u8
}

#[cfg(target_arch = "aarch64")]
unsafe fn ctdiff_aarch64(a: *const u8, b: *const u8, len: usize) -> u8 {
    let mut acc: u64 = 0;
    // SAFETY: Caller guarantees `a` and `b` are valid for reads of `len` bytes and `len > 0`.
    unsafe {
        core::arch::asm!(
            "2:",
            "ldrb {va:w}, [{a}], #1",
            "ldrb {vb:w}, [{b}], #1",
            "eor {va:w}, {va:w}, {vb:w}",
            "orr {acc:w}, {acc:w}, {va:w}",
            "subs {len}, {len}, #1",
            "b.ne 2b",
            a = inout(reg) a => _,
            b = inout(reg) b => _,
            len = inout(reg) len => _,
            acc = inout(reg) acc,
            va = out(reg) _,
            vb = out(reg) _,
            options(nostack, readonly),
        );
    }
    acc as u8
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn ctdiff_fallback(a: &[u8], b: &[u8]) -> u8 {
    let mut acc: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= core::hint::black_box(x ^ y);
    }
    core::hint::black_box(acc)
}

/// Fixed-size secret byte container that deterministically zeroizes RAM on drop
/// and redacts its contents in debug output.
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    pub fn zeroed() -> Self {
        Self([0u8; N])
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    pub fn as_array(&self) -> &[u8; N] {
        &self.0
    }

    pub fn zeroize(&mut self) {
        securezero(&mut self.0);
    }

    pub fn cteq(&self, other: &Self) -> bool {
        cteq(&self.0, &other.0)
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        securezero(&mut self.0);
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes<{N}>([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn securezero_clears_buffer_and_handles_empty() {
        let mut empty: [u8; 0] = [];
        securezero(&mut empty);

        let mut buf = [0xA5u8; 64];
        securezero(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn cteq_matches_and_rejects_single_bit_differences() {
        let left = [0x42u8; 32];
        let mut right = [0x42u8; 32];
        assert!(cteq(&left, &right));
        assert!(cteq(&[], &[]));

        right[0] ^= 0x01;
        assert!(!cteq(&left, &right));

        right[0] ^= 0x01;
        right[31] ^= 0x80;
        assert!(!cteq(&left, &right));

        assert!(!cteq(&left, &right[..31]));
    }

    #[test]
    fn secret_bytes_redacts_debug_and_zeroizes() {
        let mut secret = SecretBytes::new([0x7Fu8; 32]);
        let same = SecretBytes::new([0x7Fu8; 32]);
        assert!(secret.cteq(&same));
        assert_eq!(format!("{secret:?}"), "SecretBytes<32>([REDACTED])");

        secret.zeroize();
        assert!(secret.as_slice().iter().all(|&b| b == 0));
        assert!(!secret.cteq(&same));
    }
}
