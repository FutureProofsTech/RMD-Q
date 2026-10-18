# RMD-Q: Restricted Module Decoding with Quadratic Constraint

> **Status: research prototype — NOT for production use.**
> The underlying assumption is conjectured and under active kill-phase
> cryptanalysis. No NIST security category is claimed. External review
> (milestone M6) is open and invited.
> **P0 (2026-10-17): the signature production track is BROKEN as
> specified** — v3 verification has no response-norm bound and is
> existentially forgeable with public data only (confirmed on both
> implementations). Signature track suspended pending redesign; the KEM
> is unaffected. Finding: [`docs/audit/P0-signature-forgery.md`](docs/audit/P0-signature-forgery.md).
> See [Security posture](#security-posture-honest-version).

A new post-quantum hardness assumption coupling a noisy module-lattice
relation with a multivariate-quadratic constraint over the same secret —
plus a key-encapsulation mechanism and (suspended, see P0 above) a
signature scheme built from it, with independently cross-checked C and
Python implementations, a public C API proven blind against every test
vector, and head-to-head metric tables against ML-KEM, ML-DSA, Falcon,
and SLH-DSA.

Breaking an instance needs a lattice decoder **and** an MQ solver
together; neither alone suffices. **One assumption, two primitives, one
shared codebase** — constant-time by default, with an AVX2 backend on
x86-64 and a streaming fallback for microcontrollers.

```
                    +-----------------+   +-----------------+
                    |   b = As + e    |   |    P(s) = 0     |
                    |   lattice leg   |   |     MQ leg      |
                    +--------+--------+   +--------+--------+
                             \                 /
                              \               /
                               v             v
                        +-- one sparse secret s --+
                        |                         |
                   FO-KEM (exchange)    Fiat-Shamir (sign)
                        |                         |
                        +-- one CT codebase -----+
```

---

## Table of contents

- [Why this project exists](#why-this-project-exists)
- [Metric tables vs the NIST standards](#metric-tables-vs-the-nist-standards)
- [Repository layout](#repository-layout)
- [Quick start](#quick-start)
- [Public API](#public-api)
- [Parameter sets](#parameter-sets)
- [Constructions in 60 seconds](#constructions-in-60-seconds)
- [Verification: every tool, every verdict](#verification-every-tool-every-verdict)
- [Performance](#performance)
- [Security posture (honest version)](#security-posture-honest-version)
- [Documentation map](#documentation-map)
- [Attack this project (M6)](#attack-this-project-m6)
- [Citation / License](#citation--license)

---

## Why this project exists

1. **Two stacks for every device.** A sensor that needs key exchange
   *and* signatures must carry two separate post-quantum stacks. On
   flash- and battery-constrained hardware, that duplication decides
   whether PQC gets deployed at all. RMD-Q derives both primitives from
   one assumption in one codebase.
2. **Assumption monoculture.** Efficient PQC is almost entirely module
   lattices plus hash-based backups. NIST itself pursues diversity
   through its additional-signatures process — diversity needs *new*
   assumptions, and new assumptions need years of public attack. This
   repository publishes everything needed to attempt it.
3. **Papers without prototypes.** Every number below names the script,
   command, and file that produced it. `bash run_all.sh` reproduces all
   of it (fresh-clone verified green).

---

## Metric tables vs the NIST standards

RMD-Q numbers measured in this repository; standard numbers are published
FIPS values. Full discussion in the [whitepaper](paper/whitepaper.pdf)
and conference [paper](paper/paper.pdf).

### KEM vs ML-KEM (FIPS 203)

| | ML-KEM-512 | RMD-Q-512 | ML-KEM-768 | RMD-Q-768 | ML-KEM-1024 | RMD-Q-1024 |
|---|---|---|---|---|---|---|
| Public key | 800 B | **800 B** | 1184 B | **1184 B** | 1568 B | **1568 B** |
| Ciphertext | 768 B | **768 B** | 1088 B | 1248 B | 1568 B | 1664 B |
| Secret key | 1632 B | **1632 B** | 1632 B | **2400 B** | 3168 B | **3168 B** |
| Lattice leg (classical) | 2^115 | **2^115** | 2^203 | **2^207** | 2^298 | **2^304** |
| Failure rate | < 2^-138 | **2^-184.9** | < 2^-138 | **2^-192.7** | < 2^-138 | **2^-205.3** |

Model outputs, not claims: lattice numbers are dual-BKZ proxies; per-N
deviations vs published references (−3/+20/+42 bits at N=512/768/1024) and
corrected absolutes are stated in `docs/results/security-estimates.md`.
RMD-Q secret keys embed the full public key by design (decaps re-expands);
a seed-only re-derivation variant would reach ~250/430/670 B but is not
implemented. Category I ciphertext ties ML-KEM-512 exactly; III/V trail by
160/96 B (structural at the frozen weights, final).

### Signatures vs ML-DSA / Falcon / SLH-DSA

> **SUSPENDED — P0 BREAK (2026-10-17).** The v3 signature is existentially
> forgeable with public data only (no norm bound on the response;
> confirmed on Python and C). The table below is kept for the redesign
> record only; the RMD-Q column is the shipped C serializer (measured,
> every field byte-exact), with the 2-bit-w1 Python projection at
> 1727/2573/3429 B (see [`docs/audit/P0-signature-forgery.md`](docs/audit/P0-signature-forgery.md), P2 item).

| Standard | RMD-Q v3 (suspended) |
|---|---|
| ML-DSA-44: 2420 B | **2158 B** (shipped C serializer) |
| ML-DSA-65: 3309 B | **3208 B** (shipped C serializer) |
| ML-DSA-87: 4627 B | **4275 B** (shipped C serializer) |
| Falcon-512: ~666 B | 2158 B (structural gap, documented) |
| Falcon-1024: ~1280 B | 4275 B (structural gap, documented) |
| SLH-DSA-128s: 7856 B | **2158 B** (shipped C serializer) |
| One codebase for KEM + sig: No | KEM stands; sig suspended |

> The row that dwarfs the tables: the standards carry years of hostile
> third-party review; RMD-Q carries a self-audit and zero external
> review. A 5-bit model lead means nothing until strangers fail to break
> it. That is milestone M6, and it is open.

---

## Repository layout

| Path | Contents |
|------|----------|
| `c/` | C implementation: core (`rmdq.c`), BLAKE3 + ChaCha20 (`blake3.c`, `chacha20.c`), NTT scalar (`ntt.c`) + AVX2 (`ntt_avx2.c`), public API (`rmdq_api.h/.c`), KAT harnesses, attack/measurement tools, Makefile-as-verification |
| `ref/` | Independent Python reference, deterministic KAT generators, attack + analysis scripts |
| `tests/` | Known-answer vectors (`kat_*.json`) + test suites |
| `spec/` | v0.1 spec + v0.2 NIST-target sets (frozen, K4.1) |
| `docs/` | Design notes `00`–`15` (plan, proofs, joint-hardness, submission guide), per-topic [`results/`](docs/results/), full [`audit/REPORT.md`](docs/audit/REPORT.md) |
| `challenges/` | Public break-me instances L1–L4 (lattice + MQ tracks) with hashes and [`verify.py`](challenges/verify.py) |
| `paper/` | Conference [paper](paper/paper.pdf) · [whitepaper](paper/whitepaper.pdf) · [yellowpaper](paper/yellowpaper.pdf) |
| `run_all.sh` | One-command full verification (ends `ALL_OK`) |

---

## Quick start

Requirements: `gcc`, `python3` (3.10+), `make`.
Optional: `arm-none-eabi-gcc` (M4 check), `valgrind`, `clang` (tidy/sanitizers),
`msolve`/`fpylll`/`SINGULAR` (attack calibration), `pdflatex` (papers).

```bash
# Full verification: regen all KATs + every C build/test + all Python suites
bash run_all.sh            # ends ALL_OK or names the failure

# Just the C test matrix
make -C c test test768 test1024 test-sigprod test-api

# Constant-time, hardened, strict, analyzer, timing, M4, sanitizers
make -C c ct-test hardened strict analyze timing-smoke m4-check sanitize

# Benchmarks
./c/bench                  # NTT speedups, mat-vec timings
./c/trial_kem 20000 cbd    # full-trial failure batch (~0.10 ms/trial)
```

---

## Public API

The submission interface (`c/rmdq_api.h`, strict C90, coins-explicit
randomness — deterministic, therefore testable). Proven blind against
every vector by `c/kat_verify.c` (KEM 12/12) and API-driven signature
checks at all three sets.

```c
#include "rmdq_api.h"

/* --- KEM: k = 2/3/4, cbd = 0/1, comp = 0 raw / 1 frozen (10,4) at k=2 --- */
int rmdq_kem_keygen(int k, int cbd, int w, int eta_e,
                    const unsigned char seedA[16],
                    const unsigned char seedP[16],
                    const unsigned char seedS[16],
                    unsigned char *pk, unsigned char *sk);
int rmdq_kem_encaps(int k, int cbd, int w, int eta_e, int comp,
                    const unsigned char *pk,
                    const unsigned char m[32],
                    unsigned char *ct, unsigned char K[32]);
int rmdq_kem_decaps(int k, int cbd, int w, int eta_e, int comp,
                    const unsigned char *sk,
                    const unsigned char *ct,
                    unsigned char K[32]);   /* 1 valid / 0 implicit-reject */

/* --- Signatures v3: t/m per set, D=10 hints --- */
int rmdq_sig_keygen(int k, int t, int m, int w, int eta_e, /* seeds... */);
int rmdq_sig_sign(int k, int t, int m, /* sk, msg, rnd-or-NULL... */);
int rmdq_sig_verify(int k, int t, int m, /* pk, msg, sig... */);
```

Key formats: `pk = seeds || pack12(b)` (+ packed MQ triples for sig);
`sk` embeds secrets, hashes, and the full `pk` (kept verbatim, so decaps
re-expands nothing). Feed fresh random `m` per encapsulation in production.
Full layouts: [yellowpaper](paper/yellowpaper.pdf) §API.

---

## Parameter sets

| Set | NIST target | k | W (total weight) | t/m | Wire | Failure |
|-----|-------------|---|------------------|-----|------|---------|
| RMD-Q-512 | Category I | 2 | 256 | 8/12 | (10,4) | 2^-184.9 |
| RMD-Q-768 | Category III | 3 | 480 | 10/12 | (12,3) | 2^-192.7 |
| RMD-Q-1024 | Category V | 4 | 640 | 12/16 | (12,4) | 2^-205.3 |
| TOY-16 / TOY-32 | — (attack calibration, kept permanently) | 1 | 4/6 | 2/4, 3/6 | raw | — |

All share `(n,q) = (256,3329)`, `η = η_e = 2`. The wire rule is measured:
the smallest wire whose exact per-set failure clears 2^-160. The K4
full-grid sweep (`docs/audit/evidence/k4-failure-sweep.log`) tightened
III/V to `(12,3)`/`(12,4)` (lossless `u`, compressed `v` — no weight
change needed), so the ML-KEM ciphertext gap is 160 B at III and 96 B at
V (was 448/352 B), still recorded openly.

---

## Constructions in 60 seconds

- **CPA-PKE**: textbook module-LWE (`b = As+e`, ephemeral `r`,
  `u = Aᵀr+e₁`, `v = bᵀr+e₂+encode(m)`). Deliberately boring — novelty
  lives in the assumption.
- **FO-KEM**: Fujisaki-Okamoto with implicit rejection (the ML-KEM
  recipe); tampered ciphertexts yield a pseudorandom reject key.
  MQ jointness lives in keygen (planted `P`).
- **Signatures v3 (SUSPENDED — P0 break)**: Fiat-Shamir with one uniform
  mask (zero aborts), dual opening (`z_lat` lattice + `z_mq` MQ),
  Dilithium-tier challenges (τ=39/49/60), signed-hint commitments.
  The uniform mask removed the response bound, which made single-transcript
  forgeries trivial (`attack/forge_sig.py`); bounded-mask FS-with-aborts
  is infeasible at q=3329 (needs q ≈ 80k+ at k=2). Redesign pending —
  see [`docs/audit/P0-signature-forgery.md`](docs/audit/P0-signature-forgery.md).
- Found by testing, enforced by design: homogeneous-quadratics only
  (linear parts break the opening — audit A-02) and signed-not-unsigned
  hints (unsigned confuses wraps with crossings).

---

## Verification: every tool, every verdict

| Tool | Verdict |
|------|---------|
| `run_all.sh` (KAT regen + all builds + all suites) | `ALL_OK`, fresh-clone green |
| CBMC | 3,626 all-inputs core checks + 3,531 challenge-sampler checks, 0 failed |
| GCC analyzer / clang-tidy / cppcheck / semgrep | silent / clean / zero errors / 0 findings |
| `strict` (`-Wconversion -Wpedantic -Werror`) | clean incl. API + AVX2 |
| ASan + UBSan / valgrind | clean, exit-code checked |
| libFuzzer 262k + atheris 177M / hypothesis | zero crashes / green |
| Timing smoke (0 sign-jumps) + Welch t=−1.65 | no leakage signal |
| flawfinder / bandit / pip-audit / trufflehog | 0 high; test-only remainder accepted in record |
| Kill-phase attacks | toys fall (172-try brute force → 114 GB OOM wall); prod unbroken |
| Unavailable (recorded, not hidden) | AFL++, Sage, Magma, qemu M-profile, power/EM/fault HW, network baselines |

Full record with severities and evidence: [`docs/audit/REPORT.md`](docs/audit/REPORT.md).

---

## Performance

| Operation | Measurement |
|---|---|
| NTT multiply (n=256) | 4.2 µs (**11.8×** over schoolbook, `make bench`, fresh run 2026-10-18) |
| Matrix-vector (k=2, n=256) | 15.2 µs cold / 9.4 µs Ahat-hot (same run) |
| KEM keygen/encap/decap (same-box, pinned) | k=2 12/8/11 µs, k=3 20/13/14 µs, k=4 29/19/20 µs (K11: 16-bit Montgomery, whole transform) |
| AVX2 NTT forward / inverse (n=256) | 0.13 µs / 0.12 µs (K11 16-bit Montgomery, tails+pointwise included; ~8-10× vs K7) |
| Signature sign / verify (n=256) | 0.02 s / 0.02 s Python; C verify NTT-speed — track suspended (P0) |
| CT penalty | 1.07–1.12× at n=256 (`make bench` ratios) |
| Cortex-M4 | 7.3 KiB linked core text (-Os, `--gc-sections`), frames ≤ 56 B, 24 KiB core workspace |
| AVX2 backend | byte-identical: NTT twins + shared-transform encaps/decaps + fully 16-bit Montgomery NTT (wide + tail + pointwise + inv scaling, `basemul16`) + AVX2 compress/CBD + BLAKE3/ChaCha20 8-block kernels; `timing-smoke` 0 sign-jumps; portable C90 path unchanged off x86_64 |

Same-box vs OpenSSL 3.5.9 ML-KEM as-shipped (`taskset -c 2` pinned
medians, 3000 reps, pooled over five interleaved runs; evidence
`docs/audit/evidence/k11-simd-bench.log`, plus K5/K7/K8/K9/K10 history in
`k5-parity-bench.log`, `k7-simd-bench.log`, `k8-simd-bench.log`,
`k9-simd-bench.log`, `k10-simd-bench.log`): RMD-Q is
now **ahead in 9 of 9 op/size cells (0.44×–0.67× of OpenSSL)**. The K11
round cut the K10 build by keygen −10..−15%, encaps −20..−24%, decaps
−23..−27% (tail layers len 4/2 and pointwise moved to 16-bit Montgomery
REDC, `basemul16` + one `fix16` per block; the 32-bit `barrett8` chain
is gone); K10 had cut the K9 build by keygen −9..−10%, encaps −15%,
decaps −17..−18% (wide NTT layers now 16-bit Montgomery REDC, 16
lanes/ymm, zetas pre-folded via `ref/ntt_mont_tables.py`); K9 had cut K8 by
keygen −8..−16%, encaps −1..−13%, decaps −14..−21% (all four `barrett8`
products now `vpmaddwd`, 2× `vpmulld` throughput; ChaCha20 tail kernel);
K8 had cut K7 by keygen −29..−43%, encaps −50..−67%, decaps −54..−67%.
Since K5 the implementation uses BLAKE3 + ChaCha20 while OpenSSL
ML-KEM uses Keccak, so this is a cross-primitive reference; OpenSSL's
ML-KEM internals were not audited.

---

## Security posture (honest version)

- The RMD-Q and planted-MQ assumptions are **conjectures**. Lattice-leg
  estimates are **models with stated tolerances**, validated within 3
  bits on ML-KEM-512 and regression-pinned — see
  [`spec/06-security.md`](spec/06-security.md) for claims made *and
  explicitly not made*.
- Proof sketches exist with **gap tables** naming exactly what is open
  ([`docs/14-proof-sketches.md`](docs/14-proof-sketches.md)); closing the
  hard gaps is genuine research (the M6 program), not paperwork.
- Every attack tried at toy scale either broke the toy or stalled with
  measured scaling — [`docs/results/cryptanalysis.md`](docs/results/cryptanalysis.md).
- Milestones M1–M5 done (freeze, KEM, CT-only, signature+proofs,
  submission package). **M6 external review is the only milestone that
  confers trust — and it is open.**

---

## Documentation map

| Reader | Start here |
|--------|-----------|
| Vision + full engineering detail | [whitepaper](paper/whitepaper.pdf) |
| Exact formats, algorithms, tables | [yellowpaper](paper/yellowpaper.pdf) |
| Conference narrative + metrics + proofs | [paper](paper/paper.pdf) |
| Results by topic (9 files) | [`docs/results/`](docs/results/) |
| NIST-grade plan with milestone checks | [`docs/11-nist-grade-plan.md`](docs/11-nist-grade-plan.md) |
| Stranger's guide (build → API → bundle) | [`docs/13-submission.md`](docs/13-submission.md) |
| Full spec (8 files, incl. frozen v0.2 sets) | [`spec/`](spec/) |

---

## Attack this project (M6)

The challenge instances ([`challenges/`](challenges/), L1–L4), reference
code, attack scripts, estimator
models, KAT vectors, audit harnesses, and open-problem list are all in
this repository. If the assumption falls, we want to know first — the
kill-phase log shows breaks reported as prominently as wins, including
our own design bugs.

---

## Citation / License

```bibtex
@misc{rmdq2026,
  author = {nul0 (Future Proofs Tech)},
  title  = {RMD-Q: Restricted Module Decoding with Quadratic Constraint},
  year   = {2026},
  note   = {v0.3 research report}
}
```

[GPLv3](LICENSE) — © 2026 nul0 (Future Proofs Tech). Free software:
share and modify, with source and the same freedoms passed on.
