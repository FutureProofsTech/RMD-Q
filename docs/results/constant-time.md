# Results: Constant-time posture and hygiene

> No formal timing proof exists (out of scope v0). What follows is measured.

## Timing inventory (`docs/04-ct-audit.md`)

| Component | Shape | Status |
|-----------|-------|--------|
| NTT butterflies (CT twins) | Masked adds/subs, Barrett-only | Branch-free; 0 sign-jumps |
| Basemul / accumulation | Barrett + masked | Branch-free |
| CBD sampling | Fixed loops, bit ops | Fixed-shape |
| Pack/unpack, Keccak | Fixed loops | Fixed-shape |
| Schoolbook mul/matvec (default) | Zero-skips | Variable-time (speed path) |
| Sparse sampler | Fisher-Yates on secret stream, rejection loop | **Variable-time, on production secret path (see finding below)** |
| Python reference | Everything | Variable-time by design |
| Toy fallbacks (`%`, `if`) | Data-dependent | Toy-only, documented |

## Phase-1 finding (K2): variable-time sampler is on the production secret path

The earlier framing ("CBD is the fixed-shape option") does not hold:

- `rmdq_sample_sparse_rb` (c/rmdq.c:250) branches on the secret-derived stream:
  the rejection `do { ... } while (b >= bound)` loop, the `cnt > w` gate, and
  secret-indexed `sel[j]` accesses. It also cycles the stream (`used % rblen`)
  with **no termination bound** — a constant rejecting stream wedges it
  (observed live during `sample_probe` bring-up; for SHAKE-derived streams the
  wedge event is ~2^-512 per call, but it disappears entirely under a
  fixed-schedule replacement).
- Callers (c/rmdq_api.c): keygen `s` at :78 uses it in **every** flavor
  (CBD does not cover `s`); sparse flavor additionally uses it for `e` (:91),
  `r` (:131), `e1` (:144), `e2` (:155) — i.e. encaps and, via FO
  re-encryption, decaps (CCA-relevant). Suspended sig paths :611/:623.
- `kem256.c` CBD mode exempts `r/e1/e2` (:315-332), but `kem256.c` has no
  keygen; the production keygen (`rmdq_kem_keygen`, rmdq_api.c) cannot avoid
  the sampler in any mode, and `RMDQ_NO_LEGACY` (which retires the sampler
  only for the encaps-side KAT binary; the API layer is not built with it)
  does not change that.
- Doc mismatch to fix in K2.3: c/rmdq.h:59-63 describes the sampler as
  insertion-sort "test-only" while the body is Fisher-Yates on a production
  path.

### Measured evidence (`c/sample_probe`, gcc -O2 -mavx2, rdtsc+lfence)

n=256, q=3329, eta=2, w=128, 512 B streams:

```
P1 20000 random streams: consumed bytes min=404 max=473
   consumed [400,425): n=3359  mean_cycles=4767
   consumed [425,450): n=15859 mean_cycles=5104
   consumed [450,475): n=782   mean_cycles=5545
P2 no-FY(v=0) consumed=256 mean=1910 min=1897
P2 FY-no-rej  consumed=384 mean=3446 min=3421
P2 FY-rej     consumed=426 mean=3645 min=3561
P2 random     consumed=425 mean=3726 min=3644
```

~13 cycles per extra stream byte; ~1.9x between FY-off and FY-on input
classes; cycle spread within one random distribution ~20%. Host-specific
numbers; the shape (data-dependent runtime) is the finding.

### Fix direction (K2.3, in progress)

Fixed-schedule selection: sort `(key16, value)` pairs with a fixed bitonic
comparator network (mask-based swaps, no branches, no secret indices), keep
the first `w` positions. Uniform w-subset exactly (index tiebreak), fixed
`3n` bytes consumed per poly, no rejection loop — output distribution
unchanged (security analysis unaffected), non-termination corner removed.
Requires C + Python mirror + KAT regeneration.

## Automated checks

- `make timing-smoke`: objdump scan — 0 sign-jumps in all 4 CT functions;
  reference twin still shows its jump (proves sensitivity).
- `make ct-test`: all KATs rebuilt branch-free, byte-identical outputs.
- `make strict`: strict-C90 + `-Wconversion -Wpedantic` clean (rmdq.c;
  fips202 needs C99 `uint64_t` — standard Keccak practice, documented).
- `make analyze`: GCC analyzer silent.
- ASan + UBSan: clean on all KAT binaries. valgrind: 0 errors
  (selftest, kem_fo, kem256).

## Costs

CT penalty 1.04–1.17× (measured). The CT-NTT is counterintuitively as fast
as the branching twin because the inverse table killed its `pow()` calls.

## Accepted residuals

Formal object-level proof (HOL-Light style), power/EM/fault analysis,
`>>31` shift semantics portability note, single-thread-only statics.
