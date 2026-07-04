//! x86/x86_64 hardware backends: AES-NI (SSE), VAES+AVX2, VAES+AVX512.

pub(crate) mod avx2;
pub(crate) mod avx512;
pub(crate) mod sse;

pub(crate) fn init(key: &[u8; 16], iv: &[u8; 16]) -> Option<[[u8; 64]; 8]> {
    if is_x86_feature_detected!("avx512f") && is_x86_feature_detected!("vaes") {
        return Some(unsafe { avx512::init(key, iv) });
    }
    if is_x86_feature_detected!("avx2") && is_x86_feature_detected!("vaes") {
        return Some(unsafe { avx2::init(key, iv) });
    }
    if is_x86_feature_detected!("sse2") && is_x86_feature_detected!("aes") {
        return Some(unsafe { sse::init(key, iv) });
    }
    None
}

pub(crate) fn step(bytes: &mut [[u8; 64]; 8]) -> Option<[u8; 512]> {
    if is_x86_feature_detected!("avx512f") && is_x86_feature_detected!("vaes") {
        return Some(unsafe { avx512::step(bytes) });
    }
    if is_x86_feature_detected!("avx2") && is_x86_feature_detected!("vaes") {
        return Some(unsafe { avx2::step(bytes) });
    }
    if is_x86_feature_detected!("sse2") && is_x86_feature_detected!("aes") {
        return Some(unsafe { sse::step(bytes) });
    }
    None
}
