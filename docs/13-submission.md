# RMD-Q submission package (milestone M5): a stranger's guide

> This document is written for someone who has never seen this repository.
> It tells you what to build, what to run, and what the outputs prove.
> No repository internals are required beyond this file.

## What is submitted

A post-quantum key-encapsulation mechanism (RMD-Q-KEM) at three parameter
sets targeting NIST Categories I/III/V, with a public C API, deterministic
known-answer tests, and a one-command verifier. Plus a production signature
track (mechanism + C verification; C signing is the remaining M4 item and
is labeled as such everywhere).

## Build (POSIX + gcc + clang + Python 3)

```
bash run_all.sh
```

That single command regenerates every test vector deterministically,
rebuilds all C (default, constant-time, no-legacy, hardened, strict,
analyzer, sanitizer, M4 cross-compile, timing smoke), and runs every
suite, ending in `ALL_OK` or a named failure. Toolchain needs:
gcc, clang (tidy/sanitizers), python3 (+hashlib only for KATs),
arm-none-eabi-gcc (M4 check only). No network, no downloads.

## The public API (the only files an integrator needs)

- `c/rmdq_api.h`, `c/rmdq_api.c` + core (`rmdq.c`, `ntt.c`, `ntt_avx2.c`,
  `fips202.c`, headers). Strict C90 (Keccak needs C99 `uint64_t`;
  AVX2 file is x86-64-only and compiles to an empty TU elsewhere).
- `rmdq_kem_keygen(k, cbd, w, eta_e, seedA, seedP, seedS, pk, sk)`
- `rmdq_kem_encaps(k, cbd, w, eta_e, comp, pk, m, ct, K)`
- `rmdq_kem_decaps(k, cbd, w, eta_e, comp, sk, ct, K)` → 1 valid / 0 reject
- `rmdq_sig_keygen(k, t, m, w, eta_e, seedA, seedP, seedS, pk, sk)`
  (SHAKE-stream planted MQ, byte-exact vs Python stream KATs)
- `rmdq_sig_sign(k, t, m, sk, msg, msglen, rnd_or_NULL, sig, &siglen)`
- `rmdq_sig_verify(k, t, m, pk, msg, msglen, sig, siglen)` → 1 / 0 / -1
- Key formats: `pk = seed_A || seed_P || pack12(b)`;
  `sk = pack12(s) || pk_hash || sigma || pk`;
  `ct` = frozen wire (`(10,4)` packed at k=2, 12-bit otherwise).
- Randomness: caller supplies all coins (16-byte seeds; fresh 32-byte
  message per encapsulation). Deterministic = testable.

## The blind KAT bundle (proof, not promises)

`c/kat_verify.c` uses ONLY the public API above and checks, per vector:
keygen pk byte-exactness, encaps K match, decaps roundtrip, blind-tamper
rejection, and exact reject-key replication of the bundle's tamper.
`make -C c test-api` runs all 8 production KEM vectors:

| vector | set | flavor | wire |
|--------|-----|--------|------|
| kat_kem256(.json) | 512 | sparse / CBD | 12-bit raw |
| kat_kem768(.json) | 768 | sparse / CBD | 12-bit |
| kat_kem1024(.json) | 1024 | sparse / CBD | 12-bit |
| kat_kem256_comp(.json) | 512 | sparse / CBD | (10,4), 768 B |

Signature KATs (`kat_sigprod_*.json`, v3 hints) verify through
`make -C c test-sigprod` (API-driven: keygen/sign/verify each compared
field-by-field to the bundle, plus tamper rejection).

## Parameters, claims, and non-claims (one page)

- Sets: RMD-Q-512/768/1024, `(n,q) = (256,3329)`, `k = 2/3/4`; see
  `spec/03-parameters.md` for the frozen table and per-column rationale.
- Sizes: pk 800/1184/1568 B; ct 768/1536/1920 B; sig 1727/2573/3429 B.
- Lattice-leg estimates in-model: 2^115 / 2^207 / 2^304 classical
  (explicitly models, not claims; tolerances published).
- Failure rates (exact): 2^-185 / 2^-329 / 2^-260 per KEM.
- NOT claimed: any NIST category, deployment readiness, formal proofs,
  side channels beyond timing shape, external review. The full non-claim
  list is yellowpaper Section 6; the audit record is `docs/audit/REPORT.md`.

## What remains (labeled work, not hidden gaps)

Formal proof sketches exist with gap tables (`docs/14-proof-sketches.md`;
closing G-A2/G-A3/G-B1/G-B3 is genuine research, the M6 program).
Independent cryptanalysis and implementation review (M6 -- the only
milestone that confers trust).
