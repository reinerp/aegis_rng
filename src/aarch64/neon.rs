//! ARM crypto extension backend: four independent 128-bit AES lanes (NEON
//! registers), using the `aese`+`aesmc`+`eor` sequence since AArch64 has no
//! single fused "AES round" instruction like x86's AESENC/VAES.

use std::arch::aarch64::*;

use crate::lane::{self, Lane, State};

#[derive(Copy, Clone)]
pub(crate) struct NeonLane(uint8x16_t, uint8x16_t, uint8x16_t, uint8x16_t);

impl Lane for NeonLane {
    #[target_feature(enable = "neon,aes")]
    #[inline]
    unsafe fn load(bytes: &[u8; 64]) -> Self {
        let p = bytes.as_ptr();
        NeonLane(
            vld1q_u8(p),
            vld1q_u8(p.add(16)),
            vld1q_u8(p.add(32)),
            vld1q_u8(p.add(48)),
        )
    }

    #[target_feature(enable = "neon,aes")]
    #[inline]
    unsafe fn store(self, bytes: &mut [u8; 64]) {
        let p = bytes.as_mut_ptr();
        vst1q_u8(p, self.0);
        vst1q_u8(p.add(16), self.1);
        vst1q_u8(p.add(32), self.2);
        vst1q_u8(p.add(48), self.3);
    }

    #[target_feature(enable = "neon,aes")]
    #[inline]
    unsafe fn xor(self, other: Self) -> Self {
        NeonLane(
            veorq_u8(self.0, other.0),
            veorq_u8(self.1, other.1),
            veorq_u8(self.2, other.2),
            veorq_u8(self.3, other.3),
        )
    }

    #[target_feature(enable = "neon,aes")]
    #[inline]
    unsafe fn and(self, other: Self) -> Self {
        NeonLane(
            vandq_u8(self.0, other.0),
            vandq_u8(self.1, other.1),
            vandq_u8(self.2, other.2),
            vandq_u8(self.3, other.3),
        )
    }

    #[target_feature(enable = "neon,aes")]
    #[inline]
    unsafe fn aesenc(self, round_key: Self) -> Self {
        // AESE does SubBytes(ShiftRows(data XOR key)); passing a zero key
        // reduces it to SubBytes(ShiftRows(data)). AESMC then does
        // MixColumns, and the final XOR adds the round key -- together
        // exactly matching `_mm_aesenc_si128(data, round_key)`.
        let zero = vmovq_n_u8(0);
        NeonLane(
            veorq_u8(vaesmcq_u8(vaeseq_u8(self.0, zero)), round_key.0),
            veorq_u8(vaesmcq_u8(vaeseq_u8(self.1, zero)), round_key.1),
            veorq_u8(vaesmcq_u8(vaeseq_u8(self.2, zero)), round_key.2),
            veorq_u8(vaesmcq_u8(vaeseq_u8(self.3, zero)), round_key.3),
        )
    }
}

#[target_feature(enable = "neon,aes")]
pub(crate) unsafe fn init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
    let state: State<NeonLane> = lane::init(key, iv);
    let mut bytes = [[0u8; 64]; 8];
    lane::store_state(state, &mut bytes);
    bytes
}

#[target_feature(enable = "neon,aes")]
pub(crate) unsafe fn step(bytes: &mut [[u8; 64]; 8]) -> [u8; 512] {
    let mut state: State<NeonLane> = lane::load_state(bytes);
    let out = lane::step(&mut state);
    lane::store_state(state, bytes);
    out
}
