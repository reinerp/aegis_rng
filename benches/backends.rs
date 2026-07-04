//! Benchmarks each AEGIS-128X4 backend directly, bypassing runtime CPU
//! dispatch (see `crate::internals`, gated behind the `bench-internals`
//! feature). Without this, `AegisState::step` on any machine that supports
//! AVX-512+VAES would only ever measure the AVX-512 backend, since that's
//! what dispatch always picks.
//!
//! Run with: `cargo bench --features bench-internals`
//!
//! `sse`/`avx2`/`avx512` are only benchmarked if the CPU running this
//! actually supports them (checked at runtime) -- forcing a backend the CPU
//! doesn't support would be illegal-instruction UB, not just a slow result.
//! NEON is not benchmarked here: it was only ever run under QEMU emulation
//! in this crate's development environment, and emulated timings aren't
//! meaningful throughput numbers.
//!
//! `soft_fast` additionally benchmarks `softaes::unprotected` (classic
//! T-table AES) in place of the default backend's constant-time bitslice
//! implementation, to quantify the cost of that side-channel protection.
//! It is NOT used by `AegisState`'s real fallback and is not side-channel
//! safe -- benchmark-only.
//!
//! `chacha8` benchmarks the scalar ChaCha8 backend -- unlike `soft` and
//! `soft_fast`, this one *is* what `AegisState` actually falls back to on
//! hardware without AES-NI/VAES/NEON (a different cipher from AEGIS-128X4;
//! see the crate-level docs), so it's benchmarked here directly since
//! `dispatch` on this machine will never pick it.

use aegis_rng::{internals, AegisState};
use criterion::{criterion_group, criterion_main, Criterion, Throughput};

const STEP_BYTES: u64 = 512;

fn bench_dispatch(c: &mut Criterion) {
    let mut group = c.benchmark_group("step");
    group.throughput(Throughput::Bytes(STEP_BYTES));
    group.bench_function("dispatch (best available)", |b| {
        let mut state = AegisState::init(0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210);
        b.iter(|| std::hint::black_box(state.step()));
    });
    group.finish();
}

fn bench_soft(c: &mut Criterion) {
    let mut group = c.benchmark_group("step");
    group.throughput(Throughput::Bytes(STEP_BYTES));
    group.bench_function("soft", |b| {
        let mut state = internals::soft_init(&[0x11; 16], &[0x22; 16]);
        b.iter(|| std::hint::black_box(internals::soft_step(&mut state)));
    });
    // NOT side-channel safe (T-table AES, cache-timing leaks the key) --
    // benchmarked only to quantify the cost of the default backend's
    // constant-time protection. Never use for anything with a real key.
    group.bench_function("soft_fast (unprotected, NOT side-channel safe)", |b| {
        let mut state = internals::soft_fast_init(&[0x11; 16], &[0x22; 16]);
        b.iter(|| std::hint::black_box(internals::soft_fast_step(&mut state)));
    });
    group.bench_function("chacha8 (real fallback, NOT AEGIS-128X4)", |b| {
        let mut state = internals::chacha8_init(&[0x11; 16], &[0x22; 16]);
        b.iter(|| std::hint::black_box(internals::chacha8_step(&mut state)));
    });
    group.finish();
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn bench_x86(c: &mut Criterion) {
    let mut group = c.benchmark_group("step");
    group.throughput(Throughput::Bytes(STEP_BYTES));

    if is_x86_feature_detected!("sse2") && is_x86_feature_detected!("aes") {
        group.bench_function("sse (aes-ni)", |b| {
            let mut state = unsafe { internals::x86::sse_init(&[0x11; 16], &[0x22; 16]) };
            b.iter(|| unsafe { std::hint::black_box(internals::x86::sse_step(&mut state)) });
        });
    }

    if is_x86_feature_detected!("avx2") && is_x86_feature_detected!("vaes") {
        group.bench_function("avx2 (vaes)", |b| {
            let mut state = unsafe { internals::x86::avx2_init(&[0x11; 16], &[0x22; 16]) };
            b.iter(|| unsafe { std::hint::black_box(internals::x86::avx2_step(&mut state)) });
        });
    }

    if is_x86_feature_detected!("avx512f") && is_x86_feature_detected!("vaes") {
        group.bench_function("avx512 (vaes)", |b| {
            let mut state = unsafe { internals::x86::avx512_init(&[0x11; 16], &[0x22; 16]) };
            b.iter(|| unsafe { std::hint::black_box(internals::x86::avx512_step(&mut state)) });
        });
    }

    group.finish();
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
criterion_group!(benches, bench_dispatch, bench_soft, bench_x86);
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
criterion_group!(benches, bench_dispatch, bench_soft);
criterion_main!(benches);
