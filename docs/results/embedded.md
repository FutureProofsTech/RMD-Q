# Results: Embedded suitability (Cortex-M class)

Reproduce: `make -C c m4-check` (needs `arm-none-eabi-gcc`).

## Footprint (Cortex-M4, `-Os`, `-Werror` clean)

| Object | text | bss |
|--------|------|-----|
| `rmdq.o` (ring, sampling, codec) | 2540 B | 0 |
| `blake3.o` (BLAKE3 hash/XOF) | 1588 B | 0 |
| `chacha20.o` (ChaCha20 streams) | 436 B | 0 |
| `ntt.o` (NTT backend) | 4904 B | 24 KB shared static |
| **Crypto core objects** | **9468 B** | — |
| **Linked core** (`m4-footprint`, gc-sections) | **7456 B** | — |

K8 portable-path additions (2026-10-18): +672 B vs K7 (scalar fast
pack/unpack + canonicality checks); the K8 AVX2 kernels are host-only
`#ifdef` and absent from this build. K5 suite swap (2026-10-18): +404 B
vs the Keccak core (`fips202.o` was 1620 B); evidence
`docs/audit/evidence/k5-m4-size.log`.

Stack frames (`-fstack-usage`, 2026-10-18): streaming path ≤ 64 B
(`poly_mul_stream` 28 B, `mat_vec_stream` 56 B, NTT fwd 64 B / inv 112 B);
BLAKE3 ≤ 312 B, ChaCha20 248 B; NTT matrix-vector ≤ 1104 B; batch
schoolbook `poly_mul` 2096 B (2048 B local accumulator). No malloc, no
float, strict C90 throughout (the Keccak `uint64_t` exception retired
with K5).

## The 24 KB honesty note

`ntt.o` bss was 60 KB of per-function statics — dieted to one 24 KB shared
workspace (single-threaded). Still too fat for small MCUs: the streaming
path (`poly_mul_stream` 28 B / `mat_vec_stream` 56 B frames, no 24 KB
static) is the embedded story until buffers become caller-provided. Both
backends coexist with automatic fallback.

## Execution evidence status

- Static: sizes, frames, Thumb-2 disassembly with single-cycle hardware
  multiplies in hot loops — all measured on the M4 target triple.
- Not available on site: bare-metal execution (qemu-arm can't run M-profile
  firmware; no hardware), M4 cycle counts (projections in
  `ref/m4_cycles.py` only), power measurements.
