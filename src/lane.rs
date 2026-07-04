//! Backend-agnostic AEGIS-128X4 core, generic over a hardware "lane": four
//! parallel 128-bit AES blocks packed into 64 bytes, matching libaegis's
//! `aes_block_t`.
//!
//! Each concrete backend (soft/sse/avx2/avx512/neon) only needs to provide
//! [`Lane::load`], [`Lane::store`], [`Lane::xor`], [`Lane::and`] and
//! [`Lane::aesenc`]; the AEGIS-128X4 init/update/squeeze logic below is
//! shared and mirrors libaegis's `aegis128x4_common.h` exactly.

/// The AEGIS-128X4 constants (C0, C1), each a 16-byte pattern repeated across
/// the four lanes.
const C0_16: [u8; 16] = [
    0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62,
];
const C1_16: [u8; 16] = [
    0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd,
];

fn splat16(pattern: &[u8; 16]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for i in 0..4 {
        out[i * 16..i * 16 + 16].copy_from_slice(pattern);
    }
    out
}

/// One "wide" AES block: four parallel 128-bit AES lanes, 64 bytes total.
///
/// # Safety
///
/// Implementors must ensure that [`Lane::aesenc`] performs, independently on
/// each of the four 128-bit lanes, a single standard AES round (SubBytes,
/// ShiftRows, MixColumns) on `self`, XORed at the end with `round_key` --
/// i.e. the same operation as `_mm_aesenc_si128(self, round_key)`.
pub(crate) trait Lane: Copy {
    unsafe fn load(bytes: &[u8; 64]) -> Self;
    unsafe fn store(self, bytes: &mut [u8; 64]);
    unsafe fn xor(self, other: Self) -> Self;
    unsafe fn and(self, other: Self) -> Self;
    unsafe fn aesenc(self, round_key: Self) -> Self;
}

/// The 8-lane AEGIS-128X4 state.
pub(crate) type State<L> = [L; 8];

#[inline(always)]
unsafe fn update<L: Lane>(state: &mut State<L>, d1: L, d2: L) {
    let tmp = state[7];
    state[7] = state[6].aesenc(state[7]);
    state[6] = state[5].aesenc(state[6]);
    state[5] = state[4].aesenc(state[5]);
    state[4] = state[3].aesenc(state[4]);
    state[3] = state[2].aesenc(state[3]);
    state[2] = state[1].aesenc(state[2]);
    state[1] = state[0].aesenc(state[1]);
    state[0] = tmp.aesenc(state[0]);

    state[0] = state[0].xor(d1);
    state[4] = state[4].xor(d2);
}

/// Squeeze 128 bytes of keystream from the current (pre-update) state.
#[inline(always)]
unsafe fn squeeze<L: Lane>(state: &State<L>) -> [u8; 128] {
    let tmp0 = state[6].xor(state[1]).xor(state[2].and(state[3]));
    let tmp1 = state[5].xor(state[2]).xor(state[6].and(state[7]));

    let mut out = [0u8; 128];
    let (out0, out1) = out.split_at_mut(64);
    tmp0.store(out0.try_into().unwrap());
    tmp1.store(out1.try_into().unwrap());
    out
}

#[inline(always)]
pub(crate) unsafe fn init<L: Lane>(key: &[u8; 16], iv: &[u8; 16]) -> State<L> {
    let k = L::load(&splat16(key));
    let n = L::load(&splat16(iv));
    let c0 = L::load(&splat16(&C0_16));
    let c1 = L::load(&splat16(&C1_16));

    // Per-lane domain separation: lane `i` gets bytes [i, 0x03] at the start
    // of its 16-byte block, all other bytes zero.
    let mut context_bytes = [0u8; 64];
    for i in 0..4u8 {
        context_bytes[i as usize * 16] = i;
        context_bytes[i as usize * 16 + 1] = 0x03;
    }
    let context = L::load(&context_bytes);

    let mut state: State<L> = [
        k.xor(n),
        c1,
        c0,
        c1,
        k.xor(n),
        k.xor(c0),
        k.xor(c1),
        k.xor(c0),
    ];
    for _ in 0..10 {
        state[3] = state[3].xor(context);
        state[7] = state[7].xor(context);
        update(&mut state, n, k);
    }
    state
}

/// Squeeze 512 bytes of keystream (four native 128-byte AEGIS-128X4 rate
/// blocks), advancing `state` by four rounds, assuming an all-zero absorbed
/// message.
#[inline(always)]
pub(crate) unsafe fn step<L: Lane>(state: &mut State<L>) -> [u8; 512] {
    let zero = L::load(&[0u8; 64]);
    let mut out = [0u8; 512];
    for i in 0..4 {
        let block = squeeze(state);
        out[i * 128..i * 128 + 128].copy_from_slice(&block);
        update(state, zero, zero);
    }
    out
}

/// Convert a backend-independent 512-byte state to lanes.
#[inline(always)]
pub(crate) unsafe fn load_state<L: Lane>(bytes: &[[u8; 64]; 8]) -> State<L> {
    [
        L::load(&bytes[0]),
        L::load(&bytes[1]),
        L::load(&bytes[2]),
        L::load(&bytes[3]),
        L::load(&bytes[4]),
        L::load(&bytes[5]),
        L::load(&bytes[6]),
        L::load(&bytes[7]),
    ]
}

/// Convert lanes back to the backend-independent 512-byte representation.
#[inline(always)]
pub(crate) unsafe fn store_state<L: Lane>(state: State<L>, bytes: &mut [[u8; 64]; 8]) {
    for i in 0..8 {
        state[i].store(&mut bytes[i]);
    }
}
