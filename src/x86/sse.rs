//! AES-NI backend: four independent 128-bit AES lanes (SSE2 registers).

#[cfg(target_arch = "x86")]
use std::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

use crate::lane::{self, Lane, State};

#[derive(Copy, Clone)]
pub(crate) struct SseLane(__m128i, __m128i, __m128i, __m128i);

impl Lane for SseLane {
    #[target_feature(enable = "sse2,aes")]
    #[inline]
    unsafe fn load(bytes: &[u8; 64]) -> Self {
        let p = bytes.as_ptr();
        SseLane(
            _mm_loadu_si128(p as *const __m128i),
            _mm_loadu_si128(p.add(16) as *const __m128i),
            _mm_loadu_si128(p.add(32) as *const __m128i),
            _mm_loadu_si128(p.add(48) as *const __m128i),
        )
    }

    #[target_feature(enable = "sse2,aes")]
    #[inline]
    unsafe fn store(self, bytes: &mut [u8; 64]) {
        let p = bytes.as_mut_ptr();
        _mm_storeu_si128(p as *mut __m128i, self.0);
        _mm_storeu_si128(p.add(16) as *mut __m128i, self.1);
        _mm_storeu_si128(p.add(32) as *mut __m128i, self.2);
        _mm_storeu_si128(p.add(48) as *mut __m128i, self.3);
    }

    #[target_feature(enable = "sse2,aes")]
    #[inline]
    unsafe fn xor(self, other: Self) -> Self {
        SseLane(
            _mm_xor_si128(self.0, other.0),
            _mm_xor_si128(self.1, other.1),
            _mm_xor_si128(self.2, other.2),
            _mm_xor_si128(self.3, other.3),
        )
    }

    #[target_feature(enable = "sse2,aes")]
    #[inline]
    unsafe fn and(self, other: Self) -> Self {
        SseLane(
            _mm_and_si128(self.0, other.0),
            _mm_and_si128(self.1, other.1),
            _mm_and_si128(self.2, other.2),
            _mm_and_si128(self.3, other.3),
        )
    }

    #[target_feature(enable = "sse2,aes")]
    #[inline]
    unsafe fn aesenc(self, round_key: Self) -> Self {
        SseLane(
            _mm_aesenc_si128(self.0, round_key.0),
            _mm_aesenc_si128(self.1, round_key.1),
            _mm_aesenc_si128(self.2, round_key.2),
            _mm_aesenc_si128(self.3, round_key.3),
        )
    }
}

#[target_feature(enable = "sse2,aes")]
pub(crate) unsafe fn init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
    let state: State<SseLane> = lane::init(key, iv);
    let mut bytes = [[0u8; 64]; 8];
    lane::store_state(state, &mut bytes);
    bytes
}

#[target_feature(enable = "sse2,aes")]
pub(crate) unsafe fn step(bytes: &mut [[u8; 64]; 8]) -> [u8; 512] {
    let mut state: State<SseLane> = lane::load_state(bytes);
    let out = lane::step(&mut state);
    lane::store_state(state, bytes);
    out
}
