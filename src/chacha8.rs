//! Scalar ChaCha8, used as the portable fallback when no hardware AES
//! backend (AES-NI, VAES, or NEON crypto) is available.
//!
//! This is a **different cipher from AEGIS-128X4**: on hardware without AES
//! acceleration, [`crate::AegisState`]'s output will not match libaegis's
//! AEGIS-128X4 keystream (see the crate-level docs). ChaCha8 is used here
//! purely as a fast, simple, well-studied keystream generator -- it only
//! needs add/xor/rotate on 32-bit words, so it's far faster than emulating
//! AES in software (no S-box tables, no bitslicing), at the cost of that
//! bit-for-bit compatibility.
//!
//! Layout follows Bernstein's original ChaCha (a 4x4 matrix of `u32`s:
//! 4 constants, 8 key words, a 64-bit block counter, a 64-bit nonce fixed
//! to zero), rather than RFC 8439's 96-bit-nonce/32-bit-counter variant --
//! chosen so the counter cannot realistically wrap (2^64 blocks), since a
//! fresh 256-bit key is derived per `init` call anyway. The block transform
//! itself (quarter round, double-round schedule, output serialization) is
//! unmodified standard ChaCha and is checked against the RFC 8439 ChaCha20
//! test vector in this module's tests (with the round count overridden to
//! 20 only for that one check).

const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
const ROUNDS: usize = 8;

#[inline(always)]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// Runs `rounds` rounds (an odd `rounds` performs a trailing column round
/// with no matching diagonal round; only even values are meaningful ChaCha
/// configurations) over `input`, returning `input` plus the working state
/// (the standard ChaCha block function).
#[inline(always)]
fn block(input: &[u32; 16], rounds: usize) -> [u32; 16] {
    let mut working = *input;
    let mut remaining = rounds;
    while remaining >= 2 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
        remaining -= 2;
    }
    let mut out = [0u32; 16];
    for i in 0..16 {
        out[i] = working[i].wrapping_add(input[i]);
    }
    out
}

fn increment_counter(words: &mut [u32; 16]) {
    let (lo, carry) = words[12].overflowing_add(1);
    words[12] = lo;
    if carry {
        words[13] = words[13].wrapping_add(1);
    }
}

fn initial_words(key: &[u8; 16], iv: &[u8; 16]) -> [u32; 16] {
    let mut words = [0u32; 16];
    words[0..4].copy_from_slice(&CONSTANTS);
    for i in 0..4 {
        words[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 0..4 {
        words[8 + i] = u32::from_le_bytes(iv[i * 4..i * 4 + 4].try_into().unwrap());
    }
    // words[12..14]: 64-bit counter, starts at 0.
    // words[14..16]: 64-bit nonce, fixed at 0 (a fresh 256-bit key is
    // derived from `key`/`iv` on every `init`, so nonce reuse across
    // distinct keys is not a concern the way it would be for a fixed key).
    words
}

/// Matches the other backends' `init`/`step` signature so `AegisState` can
/// dispatch to this the same way: the 64-byte ChaCha state lives in
/// `blocks[0]`; `blocks[1..8]` are unused (zeroed) padding to keep
/// `AegisState` at a uniform 512 bytes across all backends.
pub(crate) fn init(key: &[u8; 16], iv: &[u8; 16]) -> [[u8; 64]; 8] {
    let mut blocks = [[0u8; 64]; 8];
    let words = initial_words(key, iv);
    for i in 0..16 {
        blocks[0][i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
    }
    blocks
}

pub(crate) fn step(blocks: &mut [[u8; 64]; 8]) -> [u8; 512] {
    let mut words = [0u32; 16];
    for i in 0..16 {
        words[i] = u32::from_le_bytes(blocks[0][i * 4..i * 4 + 4].try_into().unwrap());
    }

    let mut out = [0u8; 512];
    for i in 0..8 {
        let block_words = block(&words, ROUNDS);
        for (j, word) in block_words.iter().enumerate() {
            out[i * 64 + j * 4..i * 64 + j * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        increment_counter(&mut words);
    }

    for i in 0..16 {
        blocks[0][i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8439 section 2.3.2's ChaCha20 test vector, using its own
    /// constants/key/counter/nonce word layout directly (not this module's
    /// `initial_words`, which uses a different counter/nonce split): this
    /// checks the shared block transform (quarter round, double-round
    /// schedule, little-endian serialization) against an official published
    /// vector, independent of how `init` derives its 16 words. ChaCha20 and
    /// ChaCha8 differ only in round count, so this is strong evidence the
    /// `ROUNDS = 8` configuration this module actually uses is correct too.
    #[test]
    fn block_transform_matches_rfc8439_chacha20_vector() {
        #[rustfmt::skip]
        let input: [u32; 16] = [
            0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
            0x0302_0100, 0x0706_0504, 0x0b0a_0908, 0x0f0e_0d0c,
            0x1312_1110, 0x1716_1514, 0x1b1a_1918, 0x1f1e_1d1c,
            0x0000_0001, 0x0900_0000, 0x4a00_0000, 0x0000_0000,
        ];

        #[rustfmt::skip]
        let expected: [u32; 16] = [
            0xe4e7_f110, 0x1559_3bd1, 0x1fdd_0f50, 0xc471_20a3,
            0xc7f4_d1c7, 0x0368_c033, 0x9aaa_2204, 0x4e6c_d4c3,
            0x4664_82d2, 0x09aa_9f07, 0x05d7_c214, 0xa202_8bd9,
            0xd19c_12b5, 0xb94e_16de, 0xe883_d0cb, 0x4e3c_50a2,
        ];

        assert_eq!(block(&input, 20), expected);
    }

    #[test]
    fn deterministic_and_seed_sensitive() {
        let mut a = init(&[1; 16], &[2; 16]);
        let mut b = init(&[1; 16], &[2; 16]);
        assert_eq!(step(&mut a), step(&mut b), "same key/iv must match");

        let mut c = init(&[1; 16], &[3; 16]);
        assert_ne!(
            step(&mut a),
            step(&mut c),
            "different iv must not match (a has already advanced one step, but still)"
        );
    }

    #[test]
    fn step_advances_state() {
        let mut state = init(&[9; 16], &[9; 16]);
        let first = step(&mut state);
        let second = step(&mut state);
        assert_ne!(&first[..], &second[..]);
    }

    #[test]
    fn counter_carries_into_high_word() {
        // `step` emits 8 chacha blocks (counter 0..=7 relative to the
        // state's starting counter). Start 4 below a u32 wraparound so the
        // low word carries into the high word partway through the step,
        // and check the arithmetic directly (not by re-deriving through
        // `block`/`increment_counter`, which would just restate the
        // implementation).
        let mut words = initial_words(&[5; 16], &[6; 16]);
        words[12] = u32::MAX - 3; // + 8 wraps past u32::MAX once
        words[13] = 0x1000_0000;
        let mut blocks = [[0u8; 64]; 8];
        for i in 0..16 {
            blocks[0][i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
        }
        step(&mut blocks);

        let stored_lo = u32::from_le_bytes(blocks[0][48..52].try_into().unwrap());
        let stored_hi = u32::from_le_bytes(blocks[0][52..56].try_into().unwrap());
        assert_eq!(stored_lo, 4, "(u32::MAX - 3) + 8, wrapped");
        assert_eq!(
            stored_hi, 0x1000_0001,
            "high word incremented by the one carry"
        );
    }

    #[test]
    fn each_of_the_8_blocks_in_a_step_uses_a_distinct_counter() {
        // Independently reproduce what `step` should compute for the first
        // and last of its 8 blocks (by calling `block` directly at counter
        // 0 and 7), and check those appear at the right offsets in `step`'s
        // 512-byte output -- this is what actually confirms the counter is
        // threaded through per-block rather than reused.
        let words = initial_words(&[7; 16], &[8; 16]);
        let block0 = block(&words, ROUNDS);
        let mut expected_first = [0u8; 64];
        for (j, word) in block0.iter().enumerate() {
            expected_first[j * 4..j * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }

        let mut seventh_words = words;
        for _ in 0..7 {
            increment_counter(&mut seventh_words);
        }
        let block7 = block(&seventh_words, ROUNDS);
        let mut expected_last = [0u8; 64];
        for (j, word) in block7.iter().enumerate() {
            expected_last[j * 4..j * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }

        let mut blocks = init(&[7; 16], &[8; 16]);
        let out = step(&mut blocks);

        assert_eq!(&out[0..64], &expected_first[..]);
        assert_eq!(&out[7 * 64..8 * 64], &expected_last[..]);
        assert_ne!(&expected_first[..], &expected_last[..]);
    }
}
