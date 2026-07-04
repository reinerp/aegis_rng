//! VAES+AVX2 backend: two 256-bit registers, each holding two parallel
//! 128-bit AES lanes.

#[cfg(target_arch = "x86")]
use std::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

use crate::lane::{self, Lane, State};

#[derive(Copy, Clone)]
pub(crate) struct Avx2Lane(__m256i, __m256i);

impl Lane for Avx2Lane {
    #[target_feature(enable = "avx2,vaes")]
    #[inline]
    unsafe fn load(bytes: &[u8; 64]) -> Self {
        let p = bytes.as_ptr();
        Avx2Lane(
            _mm256_loadu_si256(p as *const __m256i),
            _mm256_loadu_si256(p.add(32) as *const __m256i),
        )
    }

    #[target_feature(enable = "avx2,vaes")]
    #[inline]
    unsafe fn store(self, bytes: &mut [u8; 64]) {
        let p = bytes.as_mut_ptr();
        _mm256_storeu_si256(p as *mut __m256i, self.0);
        _mm256_storeu_si256(p.add(32) as *mut __m256i, self.1);
    }

    #[target_feature(enable = "avx2,vaes")]
    #[inline]
    unsafe fn xor(self, other: Self) -> Self {
        Avx2Lane(
            _mm256_xor_si256(self.0, other.0),
            _mm256_xor_si256(self.1, other.1),
        )
    }

    #[target_feature(enable = "avx2,vaes")]
    #[inline]
    unsafe fn and(self, other: Self) -> Self {
        Avx2Lane(
            _mm256_and_si256(self.0, other.0),
            _mm256_and_si256(self.1, other.1),
        )
    }

    #[target_feature(enable = "avx2,vaes")]
    #[inline]
    unsafe fn aesenc(self, round_key: Self) -> Self {
        Avx2Lane(
            _mm256_aesenc_epi128(self.0, round_key.0),
            _mm256_aesenc_epi128(self.1, round_key.1),
        )
    }
}

#[target_feature(enable = "avx2,vaes")]
pub(crate) unsafe fn init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
    let state: State<Avx2Lane> = lane::init(key, iv);
    let mut bytes = [[0u8; 64]; 8];
    lane::store_state(state, &mut bytes);
    bytes
}

#[target_feature(enable = "avx2,vaes")]
pub(crate) unsafe fn step(bytes: &mut [[u8; 64]; 8]) -> [u8; 512] {
    let mut state: State<Avx2Lane> = lane::load_state(bytes);
    let out = lane::step(&mut state);
    lane::store_state(state, bytes);
    out
}
