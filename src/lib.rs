//! Minimal AEGIS-128X4 stream cipher (keystream-generation only).
//!
//! This crate deliberately exposes nothing beyond [`AegisState`], [`AegisState::init`]
//! and [`AegisState::step`]. It implements only the stream-cipher part of
//! AEGIS-128X4 (as used by, e.g., `aegis128x4_stream` in libaegis): the
//! absorbed message is always all-zero, so this is not suitable for
//! authenticated encryption -- only as a fast keystream / RNG backend.
//!
//! Hardware backends (AES-NI, VAES+AVX2, VAES+AVX512, ARM crypto NEON) are
//! selected at runtime via CPU feature detection. **On hardware without any
//! of those** (no AES-NI/VAES/NEON crypto extension), the fallback is
//! scalar ChaCha8 rather than AEGIS-128X4 in software: `AegisState`'s
//! output in that case is a completely different cipher and will *not*
//! match libaegis or this crate's own hardware backends. ChaCha8 was chosen
//! over software AES for that fallback because it's substantially faster
//! with no tables or bitslicing -- see this crate's benchmarks. If you need
//! AEGIS-128X4 specifically even in the no-hardware-AES case (e.g. for
//! interop), that AES-based software fallback still exists (built on the
//! `softaes` crate) but is no longer used by `AegisState`; see `soft` in
//! this crate's source and its `bench-internals`-gated benchmarks.

mod chacha8;
mod lane;

// Only reachable via `internals` (bench-internals feature) and the
// cross-backend KAT test now that `chacha8` is AegisState's real fallback;
// kept as a benchmark/testing reference point for AEGIS-128X4-in-software.
#[allow(dead_code)]
mod soft;

#[cfg(feature = "bench-internals")]
mod soft_fast;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

#[cfg(target_arch = "aarch64")]
mod aarch64;

/// Unsafe, feature-gated escape hatch around runtime CPU dispatch, so
/// `benches/` can force-measure a specific backend even on a machine (like
/// the one this crate was benchmarked on) whose dispatch would otherwise
/// always pick the fastest available one. Not part of the public API: no
/// stability guarantees, and callers are responsible for only invoking a
/// backend the current CPU actually supports.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod internals {
    pub fn soft_init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
        crate::soft::init(key, iv)
    }

    pub fn soft_step(bytes: &mut [[u8; 64]; 8]) -> [u8; 512] {
        crate::soft::step(bytes)
    }

    /// Scalar ChaCha8 -- the backend `AegisState` actually falls back to
    /// when no hardware AES is available (a different cipher from
    /// AEGIS-128X4; see the crate-level docs). Exposed here (rather than
    /// only reachable indirectly through `AegisState` on AES-less
    /// hardware) so it can be benchmarked directly on any machine.
    pub fn chacha8_init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
        crate::chacha8::init(key, iv)
    }

    /// See [`chacha8_init`].
    pub fn chacha8_step(bytes: &mut [[u8; 64]; 8]) -> [u8; 512] {
        crate::chacha8::step(bytes)
    }

    /// Same as `soft_init`/`soft_step`, but using `softaes::unprotected`
    /// (classic T-table AES) instead of the default constant-time
    /// implementation. NOT side-channel safe -- benchmark-only, never use
    /// this for anything that touches a real secret key.
    pub fn soft_fast_init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
        crate::soft_fast::init(key, iv)
    }

    /// See [`soft_fast_init`].
    pub fn soft_fast_step(bytes: &mut [[u8; 64]; 8]) -> [u8; 512] {
        crate::soft_fast::step(bytes)
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub mod x86 {
        /// # Safety
        /// Caller must ensure the CPU supports SSE2 + AES-NI.
        pub unsafe fn sse_init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
            crate::x86::sse::init(key, iv)
        }
        /// # Safety
        /// Caller must ensure the CPU supports SSE2 + AES-NI.
        pub unsafe fn sse_step(bytes: &mut [[u8; 64]; 8]) -> [u8; 512] {
            crate::x86::sse::step(bytes)
        }

        /// # Safety
        /// Caller must ensure the CPU supports AVX2 + VAES.
        pub unsafe fn avx2_init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
            crate::x86::avx2::init(key, iv)
        }
        /// # Safety
        /// Caller must ensure the CPU supports AVX2 + VAES.
        pub unsafe fn avx2_step(bytes: &mut [[u8; 64]; 8]) -> [u8; 512] {
            crate::x86::avx2::step(bytes)
        }

        /// # Safety
        /// Caller must ensure the CPU supports AVX512F + VAES.
        pub unsafe fn avx512_init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
            crate::x86::avx512::init(key, iv)
        }
        /// # Safety
        /// Caller must ensure the CPU supports AVX512F + VAES.
        pub unsafe fn avx512_step(bytes: &mut [[u8; 64]; 8]) -> [u8; 512] {
            crate::x86::avx512::step(bytes)
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub mod aarch64 {
        /// # Safety
        /// Caller must ensure the CPU supports the NEON crypto extension.
        pub unsafe fn neon_init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
            crate::aarch64::neon::init(key, iv)
        }
        /// # Safety
        /// Caller must ensure the CPU supports the NEON crypto extension.
        pub unsafe fn neon_step(bytes: &mut [[u8; 64]; 8]) -> [u8; 512] {
            crate::aarch64::neon::step(bytes)
        }
    }
}

/// The full internal state of a keystream generator instance, 512 bytes
/// total. With a hardware AES backend this is AEGIS-128X4's 8 "wide" AES
/// blocks (four parallel 128-bit lanes each); on the scalar-ChaCha8
/// fallback (no hardware AES available) only the first 64 bytes hold live
/// state (ChaCha8's 16 32-bit words) and the rest is unused padding, kept
/// so this type is a uniform 512 bytes regardless of backend. Which layout
/// applies is determined once, in `init`, by CPU feature detection -- see
/// the crate-level docs.
#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(C, align(64))]
pub struct AegisState {
    blocks: [[u8; 64]; 8],
}

const _: () = assert!(core::mem::size_of::<AegisState>() == 512);

impl AegisState {
    /// Initializes the stream cipher from a 128-bit key and a 128-bit IV
    /// (nonce), each broadcast across AEGIS-128X4's four parallel lanes --
    /// unless no hardware AES backend is available, in which case this
    /// initializes scalar ChaCha8 instead (see the crate-level docs).
    pub fn init(key: u128, iv: u128) -> Self {
        let key = key.to_le_bytes();
        let iv = iv.to_le_bytes();

        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if let Some(blocks) = x86::init(&key, &iv) {
                return AegisState { blocks };
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if let Some(blocks) = aarch64::init(&key, &iv) {
                return AegisState { blocks };
            }
        }
        AegisState {
            blocks: chacha8::init(&key, &iv),
        }
    }

    /// Steps the stream cipher, producing 512 bytes of keystream and
    /// advancing the internal state accordingly. With a hardware AES
    /// backend, this is four native 128-byte AEGIS-128X4 rate blocks
    /// (assuming an all-zero absorbed message); without one, it's 8
    /// 64-byte scalar ChaCha8 blocks instead (see the crate-level docs) --
    /// either way exactly 512 bytes, matching whichever backend `init`
    /// picked for this instance.
    pub fn step(&mut self) -> [u8; 512] {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if let Some(out) = x86::step(&mut self.blocks) {
                return out;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if let Some(out) = aarch64::step(&mut self.blocks) {
                return out;
            }
        }
        chacha8::step(&mut self.blocks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each vector: (key hex, iv hex, expected 1024-byte keystream hex).
    /// Generated by `kat/kat_harness.c` from libaegis, and cross-checked
    /// there against its soft, aesni, avx2, avx512 backends and its runtime
    /// dispatcher all agreeing bit-for-bit.
    const VECTORS: &[(&str, &str, &str)] = &[
        (
            "000102030405060708090a0b0c0d0e0f",
            "808182838485868788898a8b8c8d8e8f",
            include_str!("../tests/vectors/sequential.hex"),
        ),
        (
            "00000000000000000000000000000000",
            "00000000000000000000000000000000",
            include_str!("../tests/vectors/all_zero.hex"),
        ),
        (
            "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0",
            "01080f161d242b323940474e555c636a",
            include_str!("../tests/vectors/mixed.hex"),
        ),
    ];

    fn expected_keystream(vector: &(&str, &str, &str)) -> (u128, u128, Vec<u8>) {
        let key_bytes = hex::decode(vector.0).unwrap();
        let iv_bytes = hex::decode(vector.1).unwrap();
        let key = u128::from_le_bytes(key_bytes[..16].try_into().unwrap());
        let iv = u128::from_le_bytes(iv_bytes[..16].try_into().unwrap());
        let expected = hex::decode(vector.2.trim()).unwrap();
        assert_eq!(expected.len(), 1024);
        (key, iv, expected)
    }

    #[test]
    fn matches_libaegis_kat() {
        for vector in VECTORS {
            let (key, iv, expected) = expected_keystream(vector);

            let mut state = AegisState::init(key, iv);
            let block1 = state.step();
            let block2 = state.step();

            assert_eq!(&block1[..], &expected[0..512]);
            assert_eq!(&block2[..], &expected[512..1024]);
        }
    }

    /// The benchmark-only `soft_fast` backend (T-table AES via
    /// `softaes::unprotected`) must match the KAT too, before its benchmark
    /// numbers can be trusted.
    #[cfg(feature = "bench-internals")]
    #[test]
    fn soft_fast_matches_kat() {
        for vector in VECTORS {
            let (_, _, expected) = expected_keystream(vector);
            let key_bytes: [u8; 16] = hex::decode(vector.0).unwrap().try_into().unwrap();
            let iv_bytes: [u8; 16] = hex::decode(vector.1).unwrap().try_into().unwrap();

            let mut bytes = soft_fast::init(&key_bytes, &iv_bytes);
            let block1 = soft_fast::step(&mut bytes);
            let block2 = soft_fast::step(&mut bytes);
            assert_eq!(&block1[..], &expected[0..512], "soft_fast backend");
            assert_eq!(&block2[..], &expected[512..1024], "soft_fast backend");
        }
    }

    /// Exercise every backend directly (bypassing runtime dispatch), and
    /// confirm each one matches the libaegis KAT bit-for-bit. This is what
    /// actually validates the SIMD backends on a machine (like this one)
    /// that supports all of them, rather than just whichever one runtime
    /// dispatch happens to pick.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn all_x86_backends_match_kat() {
        for vector in VECTORS {
            let (_, _, expected) = expected_keystream(vector);
            let key_bytes: [u8; 16] = hex::decode(vector.0).unwrap().try_into().unwrap();
            let iv_bytes: [u8; 16] = hex::decode(vector.1).unwrap().try_into().unwrap();

            let mut soft_bytes = soft::init(&key_bytes, &iv_bytes);
            let soft_block1 = soft::step(&mut soft_bytes);
            let soft_block2 = soft::step(&mut soft_bytes);
            assert_eq!(&soft_block1[..], &expected[0..512], "soft backend");
            assert_eq!(&soft_block2[..], &expected[512..1024], "soft backend");

            if is_x86_feature_detected!("sse2") && is_x86_feature_detected!("aes") {
                let mut bytes = unsafe { x86::sse::init(&key_bytes, &iv_bytes) };
                let block1 = unsafe { x86::sse::step(&mut bytes) };
                let block2 = unsafe { x86::sse::step(&mut bytes) };
                assert_eq!(&block1[..], &expected[0..512], "sse backend");
                assert_eq!(&block2[..], &expected[512..1024], "sse backend");
            }

            if is_x86_feature_detected!("avx2") && is_x86_feature_detected!("vaes") {
                let mut bytes = unsafe { x86::avx2::init(&key_bytes, &iv_bytes) };
                let block1 = unsafe { x86::avx2::step(&mut bytes) };
                let block2 = unsafe { x86::avx2::step(&mut bytes) };
                assert_eq!(&block1[..], &expected[0..512], "avx2 backend");
                assert_eq!(&block2[..], &expected[512..1024], "avx2 backend");
            }

            if is_x86_feature_detected!("avx512f") && is_x86_feature_detected!("vaes") {
                let mut bytes = unsafe { x86::avx512::init(&key_bytes, &iv_bytes) };
                let block1 = unsafe { x86::avx512::step(&mut bytes) };
                let block2 = unsafe { x86::avx512::step(&mut bytes) };
                assert_eq!(&block1[..], &expected[0..512], "avx512 backend");
                assert_eq!(&block2[..], &expected[512..1024], "avx512 backend");
            }
        }
    }

    /// Exercise the NEON backend directly (bypassing runtime dispatch, which
    /// would otherwise already pick it under emulation), confirming it
    /// matches the libaegis KAT bit-for-bit. Run under QEMU user-mode
    /// aarch64 emulation (`-cpu max`, which emulates the crypto extension)
    /// since no physical aarch64 hardware was available.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn neon_backend_matches_kat() {
        assert!(
            std::arch::is_aarch64_feature_detected!("aes"),
            "this test requires NEON AES emulation/hardware"
        );
        for vector in VECTORS {
            let (_, _, expected) = expected_keystream(vector);
            let key_bytes: [u8; 16] = hex::decode(vector.0).unwrap().try_into().unwrap();
            let iv_bytes: [u8; 16] = hex::decode(vector.1).unwrap().try_into().unwrap();

            let mut bytes = unsafe { aarch64::neon::init(&key_bytes, &iv_bytes) };
            let block1 = unsafe { aarch64::neon::step(&mut bytes) };
            let block2 = unsafe { aarch64::neon::step(&mut bytes) };
            assert_eq!(&block1[..], &expected[0..512], "neon backend");
            assert_eq!(&block2[..], &expected[512..1024], "neon backend");
        }
    }

    #[test]
    fn step_advances_state() {
        let mut state = AegisState::init(0, 0);
        let a = state.step();
        let b = state.step();
        assert_ne!(&a[..], &b[..]);
    }
}
