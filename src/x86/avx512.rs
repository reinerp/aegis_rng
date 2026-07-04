//! VAES+AVX512 backend: a single 512-bit register holding all four parallel
//! 128-bit AES lanes.

#[cfg(target_arch = "x86")]
use std::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

use crate::lane::{self, Lane, State};

#[derive(Copy, Clone)]
pub(crate) struct Avx512Lane(__m512i);

impl Lane for Avx512Lane {
    #[target_feature(enable = "avx512f,vaes")]
    #[inline]
    unsafe fn load(bytes: &[u8; 64]) -> Self {
        Avx512Lane(_mm512_loadu_si512(bytes.as_ptr() as *const _))
    }

    #[target_feature(enable = "avx512f,vaes")]
    #[inline]
    unsafe fn store(self, bytes: &mut [u8; 64]) {
        _mm512_storeu_si512(bytes.as_mut_ptr() as *mut _, self.0);
    }

    #[target_feature(enable = "avx512f,vaes")]
    #[inline]
    unsafe fn xor(self, other: Self) -> Self {
        Avx512Lane(_mm512_xor_si512(self.0, other.0))
    }

    #[target_feature(enable = "avx512f,vaes")]
    #[inline]
    unsafe fn and(self, other: Self) -> Self {
        Avx512Lane(_mm512_and_si512(self.0, other.0))
    }

    #[target_feature(enable = "avx512f,vaes")]
    #[inline]
    unsafe fn aesenc(self, round_key: Self) -> Self {
        Avx512Lane(_mm512_aesenc_epi128(self.0, round_key.0))
    }
}

#[target_feature(enable = "avx512f,vaes")]
pub(crate) unsafe fn init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
    let state: State<Avx512Lane> = lane::init(key, iv);
    let mut bytes = [[0u8; 64]; 8];
    lane::store_state(state, &mut bytes);
    bytes
}

#[target_feature(enable = "avx512f,vaes")]
pub(crate) unsafe fn step(bytes: &mut [[u8; 64]; 8]) -> [u8; 512] {
    let mut state: State<Avx512Lane> = lane::load_state(bytes);
    let out = lane::step(&mut state);
    lane::store_state(state, bytes);
    out
}
