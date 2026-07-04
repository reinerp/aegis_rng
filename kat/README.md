# KAT generation harness

`kat_harness.c` links directly against libaegis's AEGIS-128X4 sources (not
its build system -- libaegis is designed for direct source inclusion) and
dumps 1024-byte all-zero-message keystreams for a few key/IV pairs, from its
`soft`, `aesni`, `avx2`, `avx512` backends and its runtime-dispatching public
API, asserting all four agree before printing. This is the external ground
truth that `aegis_rng`'s tests check against (see
`aegis_rng/tests/vectors/*.hex` and `aegis_rng/src/lib.rs`'s `tests` module).

To regenerate:

```sh
git clone --depth 1 https://github.com/aegis-aead/libaegis.git
gcc -O2 -std=c11 \
  -I libaegis/src/include \
  -I libaegis/src/aegis128x4 -I libaegis/src/aegis256 -I libaegis/src/aegis128l \
  -I libaegis/src/aegis256x4 -I libaegis/src/aegis256x2 -I libaegis/src/aegis128x2 \
  -I libaegis/src/common \
  kat_harness.c \
  $(find libaegis/src -maxdepth 2 -name "*.c" | grep -v raf | grep -v test) \
  -o kat_harness
./kat_harness > kat_vectors.json
```
