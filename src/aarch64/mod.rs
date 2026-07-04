//! aarch64 hardware backend: ARM crypto extension (NEON AES).
//!
//! Note: this backend was verified against the libaegis KAT under QEMU
//! user-mode aarch64 emulation (`qemu-aarch64 -cpu max`), not on physical
//! aarch64 hardware -- no such hardware was available in the development
//! environment used to write this crate. QEMU's TCG emulation of the ARMv8
//! crypto extension is instruction-accurate, so this is meaningfully
//! stronger than a compile-only check, but real hardware was never
//! exercised.

pub(crate) mod neon;

pub(crate) fn init(key: &[u8; 16], iv: &[u8; 16]) -> Option<[[u8; 64]; 8]> {
    if std::arch::is_aarch64_feature_detected!("aes") {
        return Some(unsafe { neon::init(key, iv) });
    }
    None
}

pub(crate) fn step(bytes: &mut [[u8; 64]; 8]) -> Option<[u8; 512]> {
    if std::arch::is_aarch64_feature_detected!("aes") {
        return Some(unsafe { neon::step(bytes) });
    }
    None
}
