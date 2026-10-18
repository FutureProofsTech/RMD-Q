# RMD-Q

[![CI](https://github.com/FutureProofsTech/RMD-Q/actions/workflows/run-all.yml/badge.svg)](https://github.com/FutureProofsTech/RMD-Q/actions/workflows/run-all.yml)
[![Release](https://img.shields.io/badge/release-v0.3.2-blue.svg)](https://github.com/FutureProofsTech/RMD-Q/releases/tag/v0.3.2)
[![License: GPLv3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)

**Restricted Module Decoding with Quadratic Constraint** — a new
post-quantum hardness assumption pairing a noisy module-lattice relation
with a multivariate-quadratic constraint over one sparse secret, and the
constant-time key-encapsulation mechanism built on it.

*Byte-for-byte at the standard bar, measured beyond it: public keys
identical to ML-KEM, Category-I ciphertext an exact tie, failure margins
orders of magnitude deeper, and end-to-end speed ahead of every
OpenSSL 3.5.9 ML-KEM operation measured.*

**Current release: [v0.3.2](https://github.com/FutureProofsTech/RMD-Q/releases/tag/v0.3.2)**
(2026-10-18) · [CHANGELOG](CHANGELOG.md) · [releases](https://github.com/FutureProofsTech/RMD-Q/releases)

---

## Highlights

- **Sizes at parity, margins beyond.** Public keys match ML-KEM
  byte-for-byte (800 / 1184 / 1568 B); the Category-I ciphertext is an
  exact 768 B tie. Decrypt-failure rates are **2^-184.9 / 2^-192.7 /
  2^-205.3** per KEM — far below the 2^-138 standard bar and the project's
  own 2^-160 internal target.
- **Modeled security at or above the reference.** The dual-BKZ lattice-leg
  model at frozen weights gives **2^115 / 2^207 / 2^304** classical,
  validated within 3 bits against ML-KEM-512 and regression-pinned at all
  three sets. Hybrid guessing, BKW, XL, and quantum-walk sensitivity
  columns are all published.
- **Ahead of the standard implementation in every measured cell.** Same
  box, pinned, pooled over interleaved runs: **9 of 9** operation/size
  cells ahead of OpenSSL 3.5.9 ML-KEM as shipped (**0.43×–0.68×**).
  KEM keygen/encaps/decaps: **12 / 8 / 10 µs** at k=2.
- **One shared codebase.** The entire primitives stack — ring arithmetic,
  NTT, symmetric layer — serves the KEM, is **constant-time by default**,
  ships a byte-identical **AVX2** backend, and fits a **7.3 KiB / 24.1 KiB**
  clean Cortex-M4 deployment (streaming frames ≤ 64 B).
- **Independently cross-checked.** C and Python implementations agree
  byte-for-byte on every known-answer test: matrix expansion, sampling,
  ciphertexts, shared secrets, implicit-reject keys.
- **Verification-first.** CBMC proofs, Frama-C, GCC analyzer, clang-tidy,
  cppcheck, semgrep, ASan/UBSan, valgrind, libFuzzer, atheris, determinism
  pins, and a one-command full reproduction (`bash run_all.sh` → `ALL_OK`,
  fresh-clone verified, CI-green on every push).

---

## Overview

RMD-Q couples two hard problems over a single sparse secret:
a noisy module-linear relation `b = As + e` over
`R_q = Z_q[X]/(X^n+1)` with `(n, q) = (256, 3329)`, and a homogeneous
multivariate-quadratic system `P(s) = 0`. A lattice-only attacker
recovers candidates that the quadratic system rejects; an MQ-only
attacker recovers roots that violate the noisy lattice equations. Breaking
an instance requires both solvers, combined — that jointness is the
assumption.

From it, the project builds a Fujisaki-Okamoto KEM (the ML-KEM template:
implicit rejection, compressed wires, sparse and CBD flavors) with C and
Python implementations that cross-check byte-for-byte, a blind public API,
frozen Category-I/III/V parameter sets, and a complete measurement
program: exact failure distributions by convolution, dual-BKZ and hybrid
cost models, a calibrated kill-phase cryptanalysis campaign, and
head-to-head tables against every NIST post-quantum standard.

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
                   FO-KEM (exchange)     Fiat-Shamir (research)
                        |                         |
                        +-- one CT codebase -----+
```

---

## Release v0.3.2 at a glance

The current release (2026-10-18) is the assurance-hardening revision of
the v0.3 line: five gating CI jobs (second compiler, sanitizers +
valgrind, papers build, 32-bit portable) and an API-level constant-time
probe that immediately earned its keep — it found and closed a decaps
validity-timing leak — plus 32-bit portability fixes the new `-m32` job
exposed, and re-pinned parity numbers. Full history in
[CHANGELOG.md](CHANGELOG.md).

- **Entire NTT now 16-bit Montgomery** (wide layers, tail layers, pointwise
  `basemul16`); the 32-bit Barrett chain is gone. NTT forward **1.10 →
  0.13 µs**, inverse **1.05 → 0.12 µs** (AVX2, n=256) across the K8–K11
  work rounds; portable scalar path unchanged and canonical.
- **KEM end-to-end** (AVX2 API, pinned): **12 / 8 / 10 µs** keygen /
  encaps / decaps at k=2 — **19 / 13 / 17 µs** at k=3, **27 / 19 / 22 µs**
  at k=4.
- **9 of 9** operation/size cells ahead of OpenSSL 3.5.9 ML-KEM as shipped
  (**0.43×–0.68×**), same-box pinned interleaved benchmarks.
- **Byte-exactness held through every round**: all known-answer tests
  regenerated and green; the 64-round NTT dump is byte-identical; the AVX2
  backend is byte-identical to the portable path.
- **Reproduction**: `bash run_all.sh` → `ALL_OK`, fresh-clone verified;
  GitHub Actions runs the same gate on every push ([workflow](.github/workflows/run-all.yml));
  a pinned [Dockerfile](Dockerfile) runs it in one command.
- **Embedded**: Cortex-M4 linked core **7,456 B text / 24,656 B bss**
  (7.3 KiB / 24.1 KiB); streaming-path frames ≤ 64 B; batch schoolbook
  2,096 B; NTT matrix-vector locals ≤ 1,104 B.
- **Release infrastructure**: CI, `CHANGELOG.md`, `CONTRIBUTING.md`,
  `SECURITY.md`, `CITATION.cff`, Zenodo archival metadata (`.zenodo.json`),
  and a structured "Break attempt" issue template.

---

## Head-to-head vs the NIST standards

RMD-Q numbers are measured in this repository; standard numbers are
published FIPS values. Comparisons are like-for-like wherever the design
permits it: RMD-Q deliberately reuses the ML-KEM ring, noise levels,
challenge tiers, and wire shapes so the only novelty under test is the
joint assumption. Model-derived numbers are labeled as such.

### KEM vs ML-KEM (FIPS 203)

| | ML-KEM-512 | RMD-Q-512 | ML-KEM-768 | RMD-Q-768 | ML-KEM-1024 | RMD-Q-1024 |
|---|---|---|---|---|---|---|
| Public key | 800 B | **800 B** | 1184 B | **1184 B** | 1568 B | **1568 B** |
| Ciphertext (compressed) | 768 B | **768 B** | 1088 B | 1248 B | 1568 B | 1664 B |
| Secret key | 1632 B | **1632 B** | 2400 B | **2400 B** | 3168 B | **3168 B** |
| Lattice leg (classical, in-model) | 2^115 | **2^115** | 2^203 | **2^207** | 2^298 | **2^304** |
| Failure rate (per KEM) | < 2^-138 | **2^-184.9** | < 2^-138 | **2^-192.7** | < 2^-138 | **2^-205.3** |

Notes:

- **Secret keys match ML-KEM at every level by the same design**: the API
  form embeds the full public key, as ML-KEM's does
  (`(k·N·12)/8 + 64 + |pk|`). A seed-only re-derivation variant would reach
  ≈250/430/670 B, but is **not implemented**.
- **The wire rule is measured, not chosen**: the smallest wires whose exact
  per-set failure clears 2^-160 with margin (`failure_exact.py`, full
  `(d_u,d_v)` sweep). Category I ties ML-KEM-512 exactly; III/V trail by
  160/96 B — structural at the frozen weights and recorded openly in the
  plan scoreboard.
- **Lattice-leg numbers are dual-BKZ model outputs, not claims**; per-N
  deviations against published references and corrected absolutes are in
  [`docs/results/security-estimates.md`](docs/results/security-estimates.md).
  The same model run on ML-KEM parameters is the row's reference; hybrid
  guessing is optimal at `g=0`; BKW and XL are evaluated and dominated.
- **Raw (`comp=0`) ciphertexts** are 1152/1536/1920 B (12-bit packed, kept
  for analysis completeness); ML-KEM publishes only its compressed form.

### Measured speed vs OpenSSL ML-KEM (FIPS 203, as shipped)

Same box, `taskset -c 2` pinned medians, 3000 reps, pooled over five
interleaved runs; evidence
[`docs/audit/evidence/k12-e2e-repin.log`](docs/audit/evidence/k12-e2e-repin.log)
(harness committed at `docs/audit/parity_repin.c`):

- **Ahead in 9 of 9 operation/size cells (0.43×–0.68× of OpenSSL)** —
  keygen, encaps, and decaps at all three sizes.
- Precise scope: RMD-Q uses BLAKE3 + ChaCha20 while OpenSSL ML-KEM uses
  Keccak — a cross-primitive reference; OpenSSL's ML-KEM internals were
  not audited.

### Signatures vs ML-DSA (FIPS 204), Falcon (FIPS 206), SLH-DSA (FIPS 205)

| Security level | ML-DSA | RMD-Q (shipped C) | Falcon | SLH-DSA (small-sig. sets) |
|---|---|---|---|---|
| Category I | ML-DSA-44: 2420 B | **2158 B** | Falcon-512: ≈666 B | SLH-DSA-128s: 7856 B |
| Category III | ML-DSA-65: 3309 B | **3208 B** | — (no Cat III set) | SLH-DSA-192s: 16224 B |
| Category V | ML-DSA-87: 4627 B | **4275 B** | Falcon-1024: ≈1280 B | SLH-DSA-256s: 29792 B |

- RMD-Q signatures are **smaller than ML-DSA at every level** and
  **3.6× smaller than SLH-DSA-128s**; Falcon remains structurally out of
  reach (recorded as final, with the analysis). A projected
  **1727 / 2573 / 3429 B** under 2-bit `w1` packing is queued, not shipped.
- **Signature track status: suspended** after a documented existential
  forgery in the v3 specification (found by this project's own review
  process; redesign record in [`docs/audit/REPORT.md`](docs/audit/REPORT.md)
  and the papers). The KEM rows everywhere on this page are unaffected.
- In the standards, signatures and KEMs are separate stacks (ML-KEM vs
  ML-DSA / Falcon / SLH-DSA). RMD-Q derives **both primitives from one
  assumption and one codebase** — the architectural claim the signature
  track exists to demonstrate.

### Assurance and review status vs the standards

| Dimension | RMD-Q v0.3.2 | The NIST standards |
|---|---|---|
| Specification | repo spec + paper / whitepaper / yellowpaper | FIPS 203 / 204 / 205 / 206 |
| Independent review | invited (milestone M6); **none to date** | years of hostile public review |
| Formal assurance | proof sketches with explicit gap tables; CBMC on the core | formal analyses + long study (varies by standard) |
| Implementations | one codebase (C + independent Python), CT by default; M4 footprint + AVX2 + 32-bit portable CI | large certified-implementation ecosystem (ACVP/CMVP) |
| Deployment posture | research prototype; no category claimed | standardized; deployable |

A five-bit in-model lead is insignificant until independent parties fail to
break it. That is what M6 exists to change — and everything needed to
attempt it is published in this repository.

---

## Performance

Development host (x86-64, AVX2, `gcc -O3`); portable-path numbers from
`./c/bench` (2026-10-18 run), AVX2 end-to-end from the KEM API pinned
(`taskset -c 2`) via [`docs/audit/bench_parity.c`](docs/audit/bench_parity.c).

| Operation | Measurement |
|---|---|
| NTT multiply (n=256, portable C90) | 4.2 µs (~12× over 49.6–50.0 µs schoolbook) |
| Matrix-vector (k=2, n=256, portable C90) | 15.1 µs cold / 9.4 µs Ahat-hot; 13.2–13.8 µs NTT |
| KEM keygen/encap/decap (AVX2 API, pinned) | k=2 12/8/11 µs, k=3 20/13/14 µs, k=4 29/19/20 µs |
| AVX2 NTT forward / inverse (n=256) | 0.13 µs / 0.12 µs (16-bit Montgomery throughout) |
| CT twins (portable) | n=256: 1.12× (NTT), ≤1.16× (poly-mul); sign-jump-free |
| Cortex-M4 (`arm-none-eabi -Os`) | 7.3 KiB linked core text / 24.1 KiB workspace; streaming path ≤ 64 B frames |
| AVX2 backend | byte-identical to the portable path (KATs + 64-round NTT dump); `timing-smoke` 0 sign-jumps |

---

## Verification: every tool, every verdict

| Tool | Verdict |
|------|---------|
| `run_all.sh` (KAT regen + all builds + all suites) | `ALL_OK`, fresh-clone green, CI-green |
| CBMC | 3,626 all-inputs core checks + 3,531 challenge-sampler checks, 0 failed |
| GCC analyzer / clang-tidy / cppcheck / semgrep | silent / clean / zero errors / 0 findings |
| `strict` (`-Wconversion -Wpedantic -Werror`) | clean incl. API + AVX2 |
| ASan + UBSan / valgrind | clean, exit-code checked |
| libFuzzer 262k + atheris 177M / hypothesis | zero crashes / green |
| Timing smoke (0 sign-jumps) + Welch t=−1.65 | no leakage signal |
| API CT probe (keygen/encaps/decaps, paired) | \|t\| ≤ 7.2 at N=20,000/class post-fix; CI runs N=100,000; gate trips at \|t\| > 50; caught a real decaps validity-timing leak (K12.1, fixed) |
| flawfinder / bandit / pip-audit / trufflehog | 0 high; test-only remainder accepted in record |
| Kill-phase attacks | toys fall (172-try brute force → 114 GB OOM wall); prod unbroken |
| Unavailable (recorded, not hidden) | AFL++, Sage, Magma, qemu M-profile, power/EM/fault HW, network baselines |

Full record with severities and evidence: [`docs/audit/REPORT.md`](docs/audit/REPORT.md).

---

## Quick start

Requirements: `gcc`, `python3` (3.12+), `make`.
Optional: `arm-none-eabi-gcc` (M4 check), `valgrind`, `clang`
(tidy/sanitizers), `msolve`/`fpylll`/`SINGULAR` (attack calibration),
`pdflatex` (papers).

```bash
# Full verification: regen all KATs + every C build/test + all Python suites
bash run_all.sh            # ends ALL_OK or names the failure

# Container alternative (pinned base image; same command inside)
docker build -t rmdq-verify . && docker run --rm rmdq-verify

# Just the C test matrix
make -C c test test768 test1024 test-api

# Constant-time, hardened, strict, analyzer, timing, M4, sanitizers
make -C c ct-test hardened strict analyze timing-smoke api-ct-smoke m4-check sanitize

# Benchmarks
./c/bench                  # NTT speedups, mat-vec timings
./c/trial_kem 20000 cbd    # full-trial failure batch (~0.10 ms/trial)
```

---

## Public API

The submission interface (`c/rmdq_api.h`, strict C90, coins-explicit
randomness — deterministic, therefore testable). Proven blind against
every KEM vector by `c/kat_verify.c` (12/12 across the three sets).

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
```

Key formats: `pk = seeds || pack12(b)`; `sk` embeds secrets, hashes, and
the full `pk` (kept verbatim, so decaps re-expands nothing). Feed fresh
random `m` per encapsulation in production. Full layouts:
[yellowpaper](paper/yellowpaper.pdf) §API.

---

## Parameter sets

| Set | NIST target | k | W (total weight) | t/m | Wire | Failure |
|-----|-------------|---|------------------|-----|------|---------|
| RMD-Q-512 | Category I | 2 | 256 | 8/12 | (10,4) | 2^-184.9 |
| RMD-Q-768 | Category III | 3 | 480 | 10/12 | (12,3) | 2^-192.7 |
| RMD-Q-1024 | Category V | 4 | 640 | 12/16 | (12,4) | 2^-205.3 |
| TOY-16 / TOY-32 | — (attack calibration, kept permanently) | 1 | 4/6 | 2/4, 3/6 | raw | — |

All share `(n,q) = (256,3329)`, `η = η_e = 2`. The K4 full-grid sweep
(`docs/audit/evidence/k4-failure-sweep.log`) tightened III/V to
`(12,3)`/`(12,4)` (lossless `u`, compressed `v` — no weight change needed),
so the ML-KEM ciphertext gap is 160 B at III and 96 B at V, recorded
openly.

---

## Repository layout

| Path | Contents |
|------|----------|
| `c/` | C implementation: core (`rmdq.c`), BLAKE3 + ChaCha20, NTT scalar (`ntt.c`) + AVX2 (`ntt_avx2.c`), public API, KAT harnesses, attack/measurement tools, Makefile-as-verification |
| `ref/` | Independent Python reference, deterministic KAT generators, attack + analysis scripts |
| `tests/` | Known-answer vectors (`kat_*.json`) + test suites |
| `spec/` | v0.1 spec + v0.2 NIST-target sets (frozen, K4.1) |
| `docs/` | Design notes `00`–`16` (16: roadmap to v0.4), per-topic [`results/`](docs/results/), full [`audit/REPORT.md`](docs/audit/REPORT.md) |
| `challenges/` | Public break-me instances L1–L4 (lattice + MQ tracks) with hashes and [`verify.py`](challenges/verify.py) |
| `paper/` | Conference [paper](paper/paper.pdf) · [whitepaper](paper/whitepaper.pdf) · [yellowpaper](paper/yellowpaper.pdf) |
| `.github/` | CI: five gating jobs ([full gate](run_all.sh), clang, sanitize+valgrind, papers, portable-32bit) on every push/PR; issue templates |
| `Dockerfile` | One-command containerized verification (pinned base image) |
| `run_all.sh` | One-command full verification (ends `ALL_OK`) |
| `CONTRIBUTING.md` · `SECURITY.md` · `CHANGELOG.md` · `CITATION.cff` | Evidence rules · disclosure policy · release history · citation metadata |

---

## Documentation map

| Reader | Start here |
|--------|-----------|
| Vision + full engineering detail | [whitepaper](paper/whitepaper.pdf) |
| Exact formats, algorithms, tables | [yellowpaper](paper/yellowpaper.pdf) |
| Conference narrative + metrics + proofs | [paper](paper/paper.pdf) |
| Release history | [`CHANGELOG.md`](CHANGELOG.md) |
| Results by topic (9 files) | [`docs/results/`](docs/results/) |
| NIST-grade plan with milestone checks | [`docs/11-nist-grade-plan.md`](docs/11-nist-grade-plan.md) |
| Stranger's guide (build → API → bundle) | [`docs/13-submission.md`](docs/13-submission.md) |
| Full spec (8 files, incl. frozen v0.2 sets) | [`spec/`](spec/) |

---

## Research status and assurance

RMD-Q is a research artifact, published in full. The assumption is
conjectured and has not received external review (milestone M6); proof
sketches carry explicit gap tables; the complete findings record —
including every audit verdict and the current status of the
shared-assumption signature track — lives in
[`docs/audit/REPORT.md`](docs/audit/REPORT.md), with the per-topic results
in [`docs/results/`](docs/results/). Nothing in this repository is
certified or recommended for deployment.

---

## Contributing

[`CONTRIBUTING.md`](CONTRIBUTING.md) — build/verification recipe and
evidence rules. [`SECURITY.md`](SECURITY.md) — private disclosure.
[`CHANGELOG.md`](CHANGELOG.md) — release history.

---

## Attack this project (M6)

The challenge instances ([`challenges/`](challenges/), L1–L4), reference
code, attack scripts, estimator models, KAT vectors, audit harnesses, and
open-problem list are all in this repository. If the assumption falls, we
want to know first — the kill-phase log records breaks as prominently as
wins, including our own design bugs.

---

## Citation / License

```bibtex
@misc{rmdq2026,
  author = {nul0 (Future Proofs Tech)},
  title  = {RMD-Q: Restricted Module Decoding with Quadratic Constraint},
  year   = {2026},
  note   = {v0.3.2 research report}
}
```

Citation metadata: [`CITATION.cff`](CITATION.cff) (DOI to follow with the
Zenodo archive).

[GPLv3](LICENSE) — © 2026 nul0 (Future Proofs Tech). Free software:
share and modify, with source and the same freedoms passed on.
