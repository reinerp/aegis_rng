//! Benchmark-only variant of the soft backend, using `softaes::unprotected`
//! (classic T-table AES) instead of the default constant-time bitslice
//! implementation. Not used by [`crate::AegisState`]'s real fallback path --
//! T-tables are vulnerable to cache-timing side-channel attacks recovering
//! the key, which defeats the point of a "soft fallback" for a crypto RNG.
//! Exists only so `benches/` can quantify that tradeoff.

use crate::lane::{self, Lane, State};
use softaes::unprotected::{Block, SoftAes};

#[derive(Copy, Clone)]
pub(crate) struct SoftFastLane([Block; 4]);

impl Lane for SoftFastLane {
    #[inline(always)]
    unsafe fn load(bytes: &[u8; 64]) -> Self {
        SoftFastLane([
            Block::from_slice(&bytes[0..16]),
            Block::from_slice(&bytes[16..32]),
            Block::from_slice(&bytes[32..48]),
            Block::from_slice(&bytes[48..64]),
        ])
    }

    #[inline(always)]
    unsafe fn store(self, bytes: &mut [u8; 64]) {
        bytes[0..16].copy_from_slice(&self.0[0].to_bytes());
        bytes[16..32].copy_from_slice(&self.0[1].to_bytes());
        bytes[32..48].copy_from_slice(&self.0[2].to_bytes());
        bytes[48..64].copy_from_slice(&self.0[3].to_bytes());
    }

    #[inline(always)]
    unsafe fn xor(self, other: Self) -> Self {
        SoftFastLane([
            self.0[0].xor(&other.0[0]),
            self.0[1].xor(&other.0[1]),
            self.0[2].xor(&other.0[2]),
            self.0[3].xor(&other.0[3]),
        ])
    }

    #[inline(always)]
    unsafe fn and(self, other: Self) -> Self {
        SoftFastLane([
            self.0[0].and(&other.0[0]),
            self.0[1].and(&other.0[1]),
            self.0[2].and(&other.0[2]),
            self.0[3].and(&other.0[3]),
        ])
    }

    #[inline(always)]
    unsafe fn aesenc(self, round_key: Self) -> Self {
        SoftFastLane([
            SoftAes::block_encrypt(&self.0[0], &round_key.0[0]),
            SoftAes::block_encrypt(&self.0[1], &round_key.0[1]),
            SoftAes::block_encrypt(&self.0[2], &round_key.0[2]),
            SoftAes::block_encrypt(&self.0[3], &round_key.0[3]),
        ])
    }
}

pub(crate) fn init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
    unsafe {
        let state: State<SoftFastLane> = lane::init(key, iv);
        let mut bytes = [[0u8; 64]; 8];
        lane::store_state(state, &mut bytes);
        bytes
    }
}

pub(crate) fn step(bytes: &mut [[u8; 64]; 8]) -> [u8; 512] {
    unsafe {
        let mut state: State<SoftFastLane> = lane::load_state(bytes);
        let out = lane::step(&mut state);
        lane::store_state(state, bytes);
        out
    }
}
