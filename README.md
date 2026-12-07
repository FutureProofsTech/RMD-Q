# RMD-Q

### Post-quantum key encapsulation, lattice signatures, and a two-family hybrid — specified, implemented, measured, and reproducible.

[![CI](https://github.com/FutureProofsTech/RMD-Q/actions/workflows/run-all.yml/badge.svg)](https://github.com/FutureProofsTech/RMD-Q/actions/workflows/run-all.yml)
[![Release](https://img.shields.io/badge/release-v0.4.0-blue.svg)](https://github.com/FutureProofsTech/RMD-Q/releases/tag/v0.4.0)
[![License: GPLv3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![Paper](https://img.shields.io/badge/paper-white%20%7C%20yellow-6f42c1.svg)](paper/)
[![Tests](https://img.shields.io/badge/run__all-ALL__OK-2ea44f.svg)](run_all.sh)

> **Research-grade cryptography, published in full.** RMD-Q is a compact
> post-quantum toolkit built around **fixed-weight-secret module-LWE** over
> the ML-KEM ring `(n, q) = (256, 3329)`. It ships a constant-time KEM, a
> lattice-only v5 signature, and the HYB1 composite (v5 + MAYO), with
> byte-exact C/Python references, frozen KATs, formal-analysis harnesses,
> same-box benchmarks, and an explicit list of what is and is not claimed.

**Status:** KEM frozen; v5 signatures on `main`; HYB1 is the v0.5.0 product
path; current tagged release is [v0.4.0](https://github.com/FutureProofsTech/RMD-Q/releases/tag/v0.4.0).
The K20 hardening pass (2026-12-07) is included in the current tree.

---

## Contents

- [What this repository is](#what-this-repository-is)
- [At a glance](#at-a-glance)
- [Scope, naming, and the honest short version](#scope-naming-and-the-honest-short-version)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [The KEM](#the-kem)
- [The v5 signature](#the-v5-signature)
- [The HYB1 hybrid](#the-hyb1-hybrid)
- [Parameters and sizes](#parameters-and-sizes)
- [Performance](#performance)
- [Security posture and assurance](#security-posture-and-assurance)
- [Comparison with the standards](#comparison-with-the-standards)
- [Public API](#public-api)
- [Repository layout](#repository-layout)
- [Documentation map](#documentation-map)
- [Reproducing the evidence](#reproducing-the-evidence)
- [Limitations and open problems](#limitations-and-open-problems)
- [Citation, license, and disclosure](#citation-license-and-disclosure)

---

## What this repository is

RMD-Q is a complete, self-contained research stack:

| Component | What ships | Assumption | Status |
|---|---|---|---|
| **RMD-Q-KEM** | C90 + Python FO-KEM, raw and compressed wires, implicit rejection, constant-time KEM API | Fixed-weight-secret module-LWE over `R_q` | Frozen; KATs, CT, CBMC, fuzzing, benchmarks |
| **RMD-Q-SIG v5** | Lattice-only ML-DSA-shaped signature, `q = 8380417`, canonical wire, C + Python | Search fixed-weight module-LWE + ROM + collision resistance | On `main`; KATs and proof-sketch gap table |
| **HYB1** | `v5 || MAYO` composite envelope, both-leg verification, domain labels | EUF-CMA if either leg stands | Product path for v0.5.0; KATs + timings |
| **v3 / v4 records** | Broken/voided signature designs kept as regression corpora | — | Documented P0 / P0.2 findings |
| **Research record** | Original lattice + quadratic-constraint idea, kill-phase, jointness accounting | — | Retracted where the evidence requires it |

The repository is deliberately **evidence-first**:

- every public artifact is pinned by known-answer tests;
- the C implementation and the independent Python reference agree byte-for-byte;
- security numbers are labelled **model estimates** or **measured**;
- the audit report includes the project’s own breaks, not only its successes;
- `bash run_all.sh` is the single reproduction command and ends in `ALL_OK`.

---

## At a glance

- **KEM sizes at the standard bar.** Public keys are **800 / 1184 / 1568 B**,
  exactly ML-KEM-512/768/1024. Ciphertexts are **768 / 1248 / 1664 B**
  (the 512 set is an exact ML-KEM-512 tie; 768/1024 pay 160/96 B for the
  measured failure rule). Secret keys are **1632 / 2400 / 3168 B**.
- **Failure margins.** Exact per-KEM decrypt-failure probabilities
  **2^-184.9 / 2^-192.7 / 2^-205.3**, computed by convolution over the
  shipped distributions and cross-checked in C.
- **Measured speed.** On the same pinned host, the AVX2 KEM is ahead of
  OpenSSL 3.5.9 ML-KEM in **9 of 9** operation/size cells
  (**0.45×–0.66×** the OpenSSL time). At 512:
  **10.2 / 8.0 / 10.5 µs** keygen/encaps/decaps.
- **Small signatures.** v5 signatures are **1186 / 1762 / 2338 B**
  (`nh = 0`; +3 B at `nh = 1`) — **0.49× / 0.53× / 0.51×** ML-DSA-44/65/87.
  Same-box AVX2 v5-512: **0.029 / 0.044 / 0.032 ms** keygen/sign/verify.
- **Two-family hybrid.** HYB1-512 is **1653 B** signature, **3009 B** pk,
  **4649 B** sk, with **0.062 / 0.127 / 0.064 ms** keygen/sign/verify on
  the AVX2 MAYO build. Verification requires **both** v5 and MAYO.
- **One compact core.** The KEM core links at **7.3 KiB** on Cortex-M4
  (`-Os`, gc-sections), with a streaming path whose frames are ≤ 64 B.
  The same C90/Python discipline and symmetric layer serve the KEM and
  the v5 implementation; the two use separate NTT backends for their
  different primes.
- **Verification is part of the product.** CBMC all-inputs proofs,
  Frama-C WP/EVA, GCC analyzer, clang-tidy, cppcheck, semgrep, ASan/UBSan,
  valgrind, libFuzzer, atheris, timing gates, five CI jobs, and a
  one-command `run_all.sh`.
- **Honest correction.** The original “joint lattice + quadratic”
  hardness multiplier is **not claimed** for the shipped system. The KEM
  contains no quadratic system (`t = 0`), and v5 deletes the MQ leg after
  the P0/P0.2 findings. HYB1 adds an **independent** MAYO leg, never a
  fused secret. See [Scope, naming, and the honest short version](#scope-naming-and-the-honest-short-version).

---

## Scope, naming, and the honest short version

RMD-Q began as **Restricted Module Decoding with Quadratic Constraint**:
one sparse secret satisfying both a noisy module-lattice relation
`b = A·s + e` and a public quadratic system `P(s) = 0`. That idea is part
of the research record. The evidence changed the shipped system:

1. **The KEM has no quadratic system.** The production KEM parameter
   sets use no `P`; `seed_P` remains a 16-byte public domain-separation
   slot in the wire format. The KEM is **fixed-weight-secret module-LWE**
   with a sparse-value secret and CBD (or sparse) error. This is stated
   in `spec/06-security.md` (N8) and quantified in
   [`docs/15-joint-hardness.md`](docs/15-joint-hardness.md).
2. **v3 was existentially forgeable.** Verification had no response-norm
   bound, so public-data forgeries were accepted. The finding is recorded
   in [`docs/audit/P0-signature-forgery.md`](docs/audit/P0-signature-forgery.md).
3. **v4 repaired the bound but leaked the key.** Its dual opening let one
   signature recover `s` through the shared-mask difference and the
   linear polar opening. The working recovery script and write-up are
   [`attack/extract_sig4.py`](attack/extract_sig4.py) and
   [`docs/audit/P0.2-signature-key-recovery.md`](docs/audit/P0.2-signature-key-recovery.md).
4. **v5 is the shipped signature.** It deletes the MQ leg entirely:
   `pk = seed_A || pack23(b)`, wire `(c̃, z, hints)`, no `P`, no
   `seed_P`, no `z_mq`, no `c_scalar`, no `h`. It is
   ML-DSA-shaped and lattice-only.
5. **HYB1 is the two-family option.** It composes v5 with vendored MAYO
   round-3 using independent keys, independent randomness, and
   domain-separated labels. It is a hybrid, not a revival of the fused
   MQ design.

The name **RMD-Q** is retained for continuity. The shipped security claim
is the lattice claim, not a lattice×MQ multiplier. The repository states
this plainly because the measurements and the accounting do not support
the stronger story.

> **What is claimed:** byte-exact correctness against frozen KATs;
> measured sizes, speed, failure probabilities, and model estimates;
> constant-time KEM internals; canonical wire encodings; the stated
> HYB1 composition rule; reproducible tool evidence.
>
> **What is not claimed:** a NIST category, standardization, deployment
> readiness, a formal IND-CCA2 or EUF-CMA proof, a joint-hardness
> multiplier, or side-channel resistance beyond the measured software
> gates.

---

## Architecture

```mermaid
flowchart LR
    subgraph Lattice["Fixed-weight-secret module-LWE over R_q = Z_q[X]/(X^256+1)"]
        S["secret s<br/>wt ≤ w per poly, values in [-2,2]"]
        E["error e<br/>CBD(2) or sparse"]
        B["b = A·s + e"]
        S --> B
        E --> B
    end

    B --> KEM["RMD-Q-KEM<br/>FO + implicit rejection<br/>raw / compressed wire"]
    S --> SIG["RMD-Q-SIG v5<br/>ML-DSA-shaped Fiat-Shamir<br/>q = 8380417"]
    SIG --> HYB["HYB1 composite<br/>v5 + MAYO<br/>both must verify"]
    MQ["MAYO round-3<br/>independent MQ key"] --> HYB

    KEM --> API["C90 API + Python reference<br/>byte-exact KATs"]
    SIG --> API
    HYB --> API
```

The KEM and v5 signature **share the lattice family and implementation
discipline**, not a secret key. HYB1 uses a v5 key and a MAYO key; the two
legs sign different labels and are never fused.

---

## Quick start

Requirements: `gcc` or `clang`, `make`, `python3` (3.12+). Optional:
`arm-none-eabi-gcc` (Cortex-M4 check), `valgrind`, `cbmc`, `frama-c`,
`pdflatex` (papers), `cmake` (vendored MAYO build).

```bash
git clone https://github.com/FutureProofsTech/RMD-Q.git
cd RMD-Q

# Full verification: regenerate KATs, build every target, run every suite.
bash run_all.sh                 # ends in ALL_OK or names the failure

# Containerized verification (pinned base image):
docker build -t rmdq-verify . && docker run --rm rmdq-verify

# Core C test matrix:
make -C c test test768 test1024 test-api test-sig5 test-hyb1

# Assurance gates:
make -C c strict analyze sanitize ct-test timing-smoke api-ct-smoke m4-check
make -C c cbmc-sig5 cbmc-hyb1 formal-core   # formal targets (where installed)

# Benchmarks:
./c/bench
./c/trial_kem 20000 cbd

# Papers (LaTeX):
cd paper && pdflatex whitepaper && pdflatex whitepaper
cd paper && pdflatex yellowpaper && pdflatex yellowpaper
```

`run_all.sh` regenerates all KATs deterministically; stale vectors fail
loudly. The same command runs in CI on GCC, clang, ASan/UBSan, 32-bit
portable mode, and the paper build.

---

## The KEM

### Assumption and construction

Parameters: `R_q = Z_q[X]/(X^256+1)`, `q = 3329`, module rank
`k ∈ {2,3,4}`. The secret is sampled from `S(η, w)^k`: at most `w`
nonzero coefficients per polynomial, values from the exact modulo law
over `[-η, η]` (`η = 2`). The error is `CBD(η_e)` (`η_e = 2`) or the
sparse-error flavor. The public relation is

```
b = A·s + e  (mod q).
```

The KEM is a Fujisaki–Okamoto transform with implicit rejection, shaped
like ML-KEM:

- **KeyGen:** expand `A` from `seed_A`; sample `s` from `seed_S`; sample
  `e`; compute `b`; output `pk = seed_A || seed_P || pack12(b)` and a
  secret key embedding `s`, `pk_hash`, the rejection seed `σ`, and the
  full `pk`.
- **Encaps:** derive coins from `m || pk_hash`; sample `r, e1, e2`;
  compute `u = Aᵀr + e1`, `v = bᵀr + e2 + encode(m)`; compress to the
  frozen wire; derive `K` from `m` and the wire bytes.
- **Decaps:** recover `m' = decode(v − sᵀu)`; re-encrypt with the derived
  coins; compare the full wire in constant time; on mismatch derive the
  implicit-reject key from `σ` and the wire.

The KDF binds the **transmitted wire**, so raw (`comp=0`) and compressed
(`comp=1`) modes have distinct domains. `seed_P` is a public
domain-separation slot; no quadratic system is generated in the KEM.

### Parameters

| Set | `k` | `w`/poly | `W` | wire `(d_u,d_v)` | pk | ct | sk | failure |
|---|---:|---:|---:|---|---:|---:|---:|---:|
| **RMD-Q-512** | 2 | 128 | 256 | (10,4) | 800 B | **768 B** | 1632 B | **2^-184.9** |
| **RMD-Q-768** | 3 | 160 | 480 | (12,3) | 1184 B | 1248 B | 2400 B | **2^-192.7** |
| **RMD-Q-1024** | 4 | 160 | 640 | (12,4) | 1568 B | 1664 B | 3168 B | **2^-205.3** |

Raw (`comp=0`) ciphertexts are 1152/1536/1920 B (12-bit packed, kept for
analysis). The wire rule is measured: the smallest wire whose exact
per-set failure clears `2^-160` with margin. The full `(d_u,d_v)` sweep
is in [`docs/audit/evidence/k4-failure-sweep.log`](docs/audit/evidence/k4-failure-sweep.log).

### Security status

The KEM is **fixed-weight-secret MLWE**; no NIST category is claimed.
The dual-BKZ model gives **2^115 / 2^207 / 2^304** classical at the frozen
weights. The model is validated on ML-KEM-512 within 3 bits; at 768/1024
the same model is optimistic against published Core-SVP, and corrected
absolutes are reported in
[`docs/results/security-estimates.md`](docs/results/security-estimates.md).
Hybrid guessing is optimal at `g = 0`; BKW and XL are evaluated and
dominated. These are **model estimates**, not a security reduction.

The FO proof sketch, with explicit gaps (G-A1 ciphertext spreadness;
G-A2 sparse-secret decisional MLWE; FO/QROM instantiation), is in
[`docs/14-proof-sketches.md`](docs/14-proof-sketches.md) §A. No
IND-CCA2 proof is claimed.

---

## The v5 signature

### Design

v5 is lattice-only and ML-DSA-shaped, with `n = 256`, `q = 8380417`,
`η = 2`, and `k ∈ {2,3,4}`:

```
pk = seed_A(16) || pack23(b)
sk = pack23(s) || pack23(e) || pk
wire = c̃(32) || z(18 bits/coeff) || u16le(nh) || nh·u16le(pos) || ceil(nh/8)
```

- `s` is sparse-short (`w = 128/160/160` per polynomial, values in
  `[-2,2]`); `e` is sparse with the same value law; `b = A·s + e`.
- Signing samples one mask `y ← U([-γ₁+1, γ₁])^{kn}` per attempt
  (`γ₁ = 2^17`), computes `w = A·y`, `w1 = HighBits(w)`
  (`γ₂ = 95232`, values `{0..44}`), challenges
  `c̃ = H(dom_c || μ || pack_w1(w1))`, and `z = y + c·s`.
- The response is accepted iff `||z||∞ ≤ γ₁ − β` with `β = τ·η`
  (`78/98/120` for `τ = 39/49/60`). Hints encode the `HighBits` rounding
  between `w` and `w − c·e`.
- Verification **range-checks `z` first**, recomputes `c` from `c̃`,
  recovers `w1′` from `A·z − c·b` via the hints, and compares
  `H(dom_c || μ || pack_w1(w1′))` to `c̃`.
- The wire is canonical: hint positions strictly increase, sign bits are
  packed LSB-first, and the unused high bits of the final sign byte
  **must be zero**. K20 added that check; a padding-bit flip previously
  produced a second accepted encoding (sUF/uniqueness issue, not an
  existential forgery).

### Parameters

| Set | `k` | `τ` | `β` | sig (`nh=0`) | pk | sk | Rényi `log₂ R2` | acceptance |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **SIG5-512** | 2 | 39 | 78 | **1186 B** | 1552 B | 4624 B | ≤ 0.0028 bits | 0.739 |
| **SIG5-768** | 3 | 49 | 98 | **1762 B** | 2320 B | 6928 B | ≤ 0.0042 bits | 0.565 |
| **SIG5-1024** | 4 | 60 | 120 | **2338 B** | 3088 B | 9232 B | ≤ 0.0056 bits | 0.393 |

Expected attempts: 1.35 / 1.77 / 2.54. Signature sizes grow by 3 B at
`nh = 1`; the expected hint rate is about 0.1 entries per signature.

### Security status and history

v5 is **not** claimed to have a NIST category or a complete formal
EUF-CMA proof. The proof sketch in
[`docs/14-proof-sketches.md`](docs/14-proof-sketches.md) §B closes the
signature-side gaps that can be closed by this project:

- **G-B1′** hint-assisted commitment determinism — CBMC serializer
  canonicality and bounds (6 harnesses, 6,723 checks; K20 padding
  harness);
- **G-B2′** exact rejection-sampling Rényi constants;
- **G-B5** invertibility of `c − c′` — measured `2.55–3.27e-5 ≈ 256/q`,
  carried as an explicit additive extraction term;
- **G-B3′** vacuous (no planted `P` exists);
- **G-B4** QROM tightness explicitly out of scope.

The remaining ingredients are the standard reduction inputs (search
fixed-weight module-LWE, ROM forking, collision resistance of the
challenge hash) plus the stated `256/q` term. The earlier joint claim is
retracted; v5’s security is the lattice claim.

The history is part of the evidence:

- **v3 (P0):** no response-norm bound; public-data forgeries accepted.
- **v4 (P0.2):** bounded responses, but one signature leaked `s` through
  the shared-mask difference and the linear polar opening.
- **v5:** deletes the MQ leg; one bounded response; range-check-first
  verification; canonical wire.

The retargeted v3-shape forgery (`attack/forge_sig5.py`) is rejected by
the response bound and is gated by
[`tests/test_forge_rejected5.py`](tests/test_forge_rejected5.py).

---

## The HYB1 hybrid

HYB1 composes the v5 lattice signature with the vendored **MAYO round-3**
multivariate signature. The two legs use independent keys and independent
randomness; verification requires **both** to accept. The envelope is:

```
sig = 0x01 || u16le(len5) || v5_wire || mayo_sig
pk  = 0x01 || v5_pk || mayo_cpk
sk  = 0x01 || v5_sk || mayo_csk
```

The v5 leg signs `"RMDQ-HYB1-LAT-v1" || msg`; the MAYO leg signs
`"RMDQ-HYB1-MQ-v1" || msg`. The exact-length law, version bytes, and
label separation are normative in [`spec/08-hybrid-signature.md`](spec/08-hybrid-signature.md).
`MAXMSG = 4080` bytes. The verification order includes `pk[0] == 0x01`
and `sk[0] == 0x01`; K20 added those checks, and the tamper battery now
covers 14 verification rejects plus the sk-version signing case.

| Level | v5 `k` | MAYO set | pk | sk | sig (`nh=0`) | sig max | AVX2 keygen/sign/verify |
|---:|---:|---|---:|---:|---:|---:|---:|
| 0 / 512 | 2 | MAYO_1 | 3009 B | 4649 B | **1653 B** | 2741 B | **0.062 / 0.127 / 0.064 ms** |
| 1 / 768 | 3 | MAYO_3 | 5307 B | 6961 B | **2446 B** | 4078 B | 0.146 / 0.341 / 0.132 ms |
| 2 / 1024 | 4 | MAYO_5 | 8643 B | 9273 B | **3305 B** | 5481 B | compatibility/experimental |

Product guidance: **HYB1-512 is the default** when two-family
diversification is worth the larger key and the second signature; v5-only
remains the compact fast path; HYB1-1024 is compatibility/experimental.
The composite has the standard “EUF-CMA if either leg is EUF-CMA”
argument; MAYO is a round-3 candidate, and the project does not claim a
formal composite proof.

---

## Performance

Development host: x86-64, AVX2, `gcc -O3`; pinned medians, 3,000 reps,
interleaved runs unless stated. Portable numbers are without AVX2.

### KEM vs OpenSSL 3.5.9 ML-KEM

| Set | Operation | RMD-Q (AVX2) | OpenSSL ML-KEM | Ratio |
|---|---|---:|---:|---:|
| 512 | keygen / encaps / decaps | **10.20 / 7.95 / 10.50 µs** | 21.86 / 14.99 / 23.15 µs | 0.47 / 0.53 / 0.45 |
| 768 | keygen / encaps / decaps | **17.11 / 13.14 / 16.40 µs** | 33.66 / 20.94 / 32.84 µs | 0.51 / 0.63 / 0.50 |
| 1024 | keygen / encaps / decaps | **25.00 / 18.89 / 22.75 µs** | 51.76 / 28.54 / 43.75 µs | 0.48 / 0.66 / 0.52 |

All nine cells are ahead of OpenSSL on this host. **Scope:** RMD-Q uses
BLAKE3 + ChaCha20; OpenSSL ML-KEM uses Keccak. This is an as-shipped,
cross-primitive comparison, not a like-for-like implementation contest.

### Signatures and HYB1

| Scheme | pk | sk | sig | keygen | sign | verify |
|---|---:|---:|---:|---:|---:|---:|
| **RMD-Q v5-512** | 1552 | 4624 | **1186** | 0.029 ms | 0.044 ms | 0.032 ms |
| **RMD-Q v5-768** | 2320 | 6928 | **1762** | 0.059 ms | 0.162 ms | 0.062 ms |
| **RMD-Q v5-1024** | 3088 | 9232 | **2338** | 0.104 ms | 0.280 ms | 0.114 ms |
| **HYB1-512** | 3009 | 4649 | **1653** | 0.062 ms | 0.127 ms | 0.064 ms |
| **HYB1-768** | 5307 | 6961 | **2446** | 0.146 ms | 0.341 ms | 0.132 ms |
| ML-DSA-44 | 1312 | 2560 | 2420 | 0.065 ms | 0.350 ms | 0.069 ms |
| ML-DSA-65 | 1952 | 4032 | 3309 | 0.118 ms | 0.559 ms | 0.107 ms |
| ML-DSA-87 | 2592 | 4896 | 4627 | 0.162 ms | 0.662 ms | 0.169 ms |
| SLH-DSA-SHA2-128s | 32 | 64 | 7856 | 26.3 ms | 202 ms | 0.194 ms |
| MAYO-1 | 1456 | 24 | **464** | 0.034 ms | 0.082 ms | 0.037 ms |

ML-DSA/SLH-DSA numbers are OpenSSL 3.5.9 as shipped (`-O2`, generic
x86-64); RMD-Q and MAYO use the project’s AVX2 builds. Optimized
`mldsa-native` implementations will narrow the ML-DSA comparison. The
portable v5-512 build is **0.049 / 0.063 / 0.037 ms**; portable HYB1-512
is **1.08 / 1.77 / 0.93 ms**.

### Arithmetic and embedded

| Item | Measurement |
|---|---|
| NTT polynomial multiply, portable C90, n=256 | 4.2 µs (~12× schoolbook) |
| AVX2 forward / inverse NTT | 0.13 / 0.12 µs |
| Matrix-vector, k=2, portable | 15.1 µs cold / 9.4 µs Ahat-hot |
| Cortex-M4 linked core (`-Os`, gc-sections) | **7.3 KiB** text; 24.1 KiB shared NTT workspace |
| Cortex-M4 streaming frames | ≤ 64 B (`poly_mul_stream` 28 B, `mat_vec_stream` 56 B) |
| Cortex-M4 cycle projection | ~1.36M cycles KEM k=2 (static model, not hardware) |

The 24 KB NTT workspace is an honest embedded limitation; the streaming
path is the small-memory story. M4 evidence is static (size, stack,
Thumb-2 disassembly), not bare-metal execution.

---

## Security posture and assurance

### Claims and non-claims

| Question | Answer |
|---|---|
| Is there a NIST category claim? | **No.** Parameter sets target 128/192/256-bit classical classes; no category is asserted. |
| Is the KEM IND-CCA2 proven? | **No.** FO construction with implicit rejection; proof sketch with G-A1/G-A2 gaps. |
| Is v5 EUF-CMA proven? | **No.** ML-DSA-shaped proof sketch; signature-side gaps closed where possible, explicit `256/q` extraction term. |
| Is HYB1 proven? | **No formal composite proof.** Standard “EUF-CMA if either leg” composition; MAYO is round-3. |
| Is the original joint hardness claimed? | **No.** The KEM has no MQ system; v5 deletes the MQ leg; HYB1 adds an independent MAYO leg. |
| Is the implementation constant-time? | **KEM: by construction and audited.** Signature signing is variable-time by design; verification is shaped constant-time. |
| Is it deployment-ready? | **No.** Research artifact; API, integration, certification, and hardware side-channel work are outside scope. |

### Verification matrix

| Gate | Result |
|---|---|
| `bash run_all.sh` | **`ALL_OK`** (KAT regen, C builds, CT, no-legacy, strict, analyzer, Python fast/slow suites) |
| KATs | KEM raw + compressed + sparse + CBD at k=2/3/4; v5 at k=2/3/4 including hint and κ>0 vectors; HYB1 at levels 0/1/2 |
| C/Python equivalence | Byte-exact matrix expansion, sampling, ciphertexts, shared secrets, reject keys, signature wires |
| CBMC | **3,626** all-inputs core + **3,531** challenge-sampler + **4×1,740** v4 record + **6,723** v5 serializer/canonicality checks + **37** HYB1 envelope checks, 0 failed |
| Frama-C WP | **2,459** goals across core, codecs, butterfly, NTT, basemul, chain; 0 failed |
| Frama-C EVA | 90% statement coverage; 48 alarm instances triaged; zero alarms from BLAKE3/ChaCha20 |
| GCC analyzer / clang-tidy / cppcheck / semgrep | silent / clean / zero errors / 0 findings |
| `strict` (`-Wconversion -Wpedantic -Werror`) | clean incl. API + AVX2 |
| ASan + UBSan / valgrind | clean, exit-code checked |
| libFuzzer / atheris / hypothesis | 262k libFuzzer runs, 177M atheris executions, zero crashes |
| Timing smoke + Welch | 0 sign-jumps; KEM API probe `|t| ≤ 7.2` at N=20,000/class; v5 late-fail probe gated at `|t| ≤ 50`; CI KEM probe N=100,000 |
| CI | five gating jobs: full gate, clang, sanitize+valgrind, papers, portable 32-bit |

### Red-team record

The project publishes its own breaks. The K20 pass (2026-12-07) found and
fixed four issues:

| Finding | Impact | Fix |
|---|---|---|
| v5 hint-padding malleability | Alternate accepted wire encodings; breaks sUF/uniqueness, not EUF-CMA | Reject nonzero unused sign-byte bits; C/Python/CBMC regressions |
| HYB1 version bytes ignored | `pk[0]`/`sk[0]` were not enforced | Explicit version checks; 14-case tamper battery + signing check |
| KEM API stack overflow | `cbd=1, eta_e=13` (or negative) overflowed `rb[3N]`; `w=0` made a zero secret | Parameter guard in keygen/encaps/decaps |
| v3 truncated-signature over-read | Two-byte `nc` read past `siglen` | Bounds check |

Full write-up and reproducer transcripts:
[`docs/audit/K20-red-team.md`](docs/audit/K20-red-team.md). The older
P0/P0.2 findings are in
[`docs/audit/REPORT.md`](docs/audit/REPORT.md).

---

## Comparison with the standards

RMD-Q is a new design; the NIST standards are standardized and deployed.
Those are different axes. The scheme metrics below are measured or
published; the adoption stage is recorded separately, not used as a
quality score.

### KEM

| | ML-KEM-512 | RMD-Q-512 | ML-KEM-768 | RMD-Q-768 | ML-KEM-1024 | RMD-Q-1024 |
|---|---:|---:|---:|---:|---:|---:|
| pk | 800 | **800** | 1184 | **1184** | 1568 | **1568** |
| ct | 768 | **768** | 1088 | 1248 | 1568 | 1664 |
| sk | 1632 | **1632** | 2400 | **2400** | 3168 | **3168** |
| failure | < 2^-138 | **2^-184.9** | < 2^-138 | **2^-192.7** | < 2^-138 | **2^-205.3** |

### Signatures

| Class | ML-DSA | RMD-Q v5 | Falcon | SLH-DSA |
|---|---:|---:|---:|---:|
| 128-bit | ML-DSA-44: 2420 B | **1186 B** (0.49×) | Falcon-512: ≈666 B | SLH-DSA-128s: 7856 B |
| 192-bit | ML-DSA-65: 3309 B | **1762 B** (0.53×) | — | SLH-DSA-192s: 16224 B |
| 256-bit | ML-DSA-87: 4627 B | **2338 B** (0.51×) | Falcon-1024: ≈1280 B | SLH-DSA-256s: 29792 B |

v5 is ≈half ML-DSA and 6.6×/9.2×/12.7× smaller than the SLH-DSA sets.
Falcon remains smaller; v5 does not claim to beat it. The full landscape
(OpenSSL, BoringSSL, AWS-LC, wolfSSL, Botan, liboqs, PQClean, OpenSSH;
adoption stage, licenses, integration) is in
[`docs/20-project-comparison.md`](docs/20-project-comparison.md).

**Adoption stage:** new design, one C + one Python implementation, no
TLS/SSH/PKI integration, no FIPS/CAVP validation, GPLv3. Those are
integration/standardization work items, not measurements of the
construction.

---

## Public API

The KEM API is strict C90 and coins-explicit: the caller supplies seeds
and (for encapsulation) a fresh 32-byte message. Deterministic inputs
make the KATs meaningful; production deployments must use fresh
randomness.

```c
#include "rmdq_api.h"

/* KEM: k = 2/3/4, cbd = 0/1, comp = 0 raw / 1 frozen compressed wire.
 * Guard: cbd in {0,1}, 1 <= w <= 256, 1 <= eta_e <= 12. */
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

```c
#include "sig5.h"

/* v5 signature: k = 2/3/4. rnd_or_null = NULL -> deterministic from mu;
 * a 32-byte rnd gives the hedged variant. */
int rmdq_sig5_keygen(int k, int w, int eta_e,
                     const unsigned char *seedA,
                     const unsigned char *seedS,
                     unsigned char *pk, unsigned char *sk);

int rmdq_sig5_sign(int k, const unsigned char *sk,
                   const unsigned char *msg, int msglen,
                   const unsigned char *rnd_or_null,
                   unsigned char *sig, int *siglen_out);

int rmdq_sig5_verify(int k, const unsigned char *pk,
                     const unsigned char *msg, int msglen,
                     const unsigned char *sig, int siglen);
```

Key formats:

- KEM `pk = seed_A(16) || seed_P(16) || pack12(b)`;
  `sk = pack12(s) || pk_hash(32) || sigma(32) || pk`.
- v5 `pk = seed_A(16) || pack23(b)`;
  `sk = pack23(s) || pack23(e) || pk`.
- HYB1 envelope and lengths: [`spec/08-hybrid-signature.md`](spec/08-hybrid-signature.md);
  C API: `c/rmdq_api.h`, `c/sig5.h`, `c/hybrid.h`.

The legacy v3 signature entry points remain in `rmdq_api.h` as a
documented-broken regression track; the shipped signature path is v5 and
HYB1. Full layouts and byte-level algorithms:
[yellow paper](paper/yellowpaper.pdf) and [`spec/`](spec/).

---

## Repository layout

| Path | Contents |
|---|---|
| `c/` | C90 implementation: KEM core, NTT (scalar + AVX2), BLAKE3 + ChaCha20, signature v5, HYB1, API, KAT harnesses, measurement/attack tools, Makefile gates |
| `ref/` | Independent Python reference, deterministic KAT generators, estimators, attack scripts |
| `tests/` | Frozen KAT vectors (`kat_*.json`) and Python/C test suites |
| `spec/` | Frozen specification: notation, parameters, KEM, signature, security, evidence, hybrid |
| `docs/` | Design notes `00`–`20`, per-topic results, audit report, K20 write-up |
| `paper/` | White paper, yellow paper, conference record; LaTeX sources + PDFs |
| `challenges/` | Public break-me instances L1–L4 with hashes and verifier |
| `attack/` | P0/P0.2 evidence scripts and retargeted forgery attempts |
| `.github/` | Five gating CI jobs and issue templates |
| `run_all.sh` | One-command full verification |
| `Dockerfile` | Containerized verification |
| `CONTRIBUTING.md` · `SECURITY.md` · `CHANGELOG.md` · `CITATION.cff` | Contribution rules, disclosure, release history, citation |

---

## Documentation map

| Reader | Start here |
|---|---|
| **This README** | Project overview, quick start, API, measured summary |
| **Academic white paper** | [paper/whitepaper.pdf](paper/whitepaper.pdf) — design, constructions, security posture, implementation, evaluation |
| **Formal yellow paper** | [paper/yellowpaper.pdf](paper/yellowpaper.pdf) — byte-level formats, algorithms, domains, parameter tables, API |
| **Specification** | [`spec/`](spec/) — 8 frozen documents, including `spec/08` for HYB1 |
| **Evidence by topic** | [`docs/results/`](docs/results/) — KEM, signatures, failures, cryptanalysis, security estimates, NTT, embedded, constant-time, formal core |
| **Audit and red-team** | [`docs/audit/REPORT.md`](docs/audit/REPORT.md) · [`docs/audit/K20-red-team.md`](docs/audit/K20-red-team.md) |
| **Submission guide** | [`docs/13-submission.md`](docs/13-submission.md) — build → API → KAT bundle |
| **Open problems** | [`docs/06-open-items.md`](docs/06-open-items.md) |
| **Security roadmap** | [`docs/security-roadmap.md`](docs/security-roadmap.md) — live proof obligations, model work, MAYO options, side-channel scope |
| **Comparison / landscape** | [`docs/20-project-comparison.md`](docs/20-project-comparison.md) |
| **Release history** | [`CHANGELOG.md`](CHANGELOG.md) |

---

## Reproducing the evidence

The full gate:

```bash
bash run_all.sh
```

It performs, in order:

1. deterministic KAT regeneration;
2. C build and test matrix at k=2/3/4, signature v5, HYB1, API;
3. constant-time, no-legacy, strict, analyzer, timing, M4, sanitizer
   targets;
4. CBMC signature harnesses and MAYO upstream KATs;
5. Python fast and slow suites, estimator pins, attack calibration.

Individual evidence:

```bash
make -C c test-sig5
make -C c test-hyb1
make -C c test-api
make -C c cbmc-sig5
make -C c sanitize
make -C c strict
make -C c ct-test
make -C c api-ct-smoke
make -C c m4-check
python3 ref/estimate_security.py
python3 ref/failure_exact.py
python3 tests/test_forge_rejected5.py
```

Logs from the reference runs live in
[`docs/audit/evidence/`](docs/audit/evidence/), and the measured tables are
in [`docs/results/`](docs/results/).

---

## Limitations and open problems

RMD-Q is a research artifact. The following are stated so the evidence is
read with the right scope:

- **No NIST category, standardization, or certification.** The sets are
  parameterized by classical security class; no category is claimed.
- **No formal IND-CCA2/EUF-CMA proof.** The KEM proof sketch has open
  gaps (G-A1 spreadness, G-A2 sparse-secret decisional MLWE); the v5
  proof sketch has the standard reduction ingredients and an explicit
  `256/q` extraction term; QROM tightness is out of scope.
- **Model estimates have stated tolerances.** The dual-BKZ model is
  validated on ML-KEM-512 within 3 bits and is optimistic at 768/1024;
  corrected absolutes are reported. A model is not a proof.
- **MAYO is round-3.** HYB1’s second leg is a competition candidate, and
  the composite has no formal proof.
- **Side channels.** KEM internals are constant-time by construction and
  audited with `ct-test`, `declass-test`, timing smoke, and API probes.
  v5 signing is variable-time by design (rejection loop); verification is
  shaped constant-time. Hardware power/EM/fault analysis is not measured.
- **Embedded evidence is static.** Cortex-M4 sizes and stack frames are
  measured with the cross-compiler; bare-metal execution and cycle counts
  are projections, not hardware measurements.
- **API transition.** `c/rmdq_api.h` still exposes the historical v3
  signature entry points as a regression track; the shipped signature
  path is v5/HYB1. The KEM `seed_P` slot is a public domain-separation
  vestige, not a quadratic system.
- **License.** GPLv3; commercial or permissive integration requires a
  separate discussion.

The live proof obligations, model work, and side-channel backlog are in
[`docs/security-roadmap.md`](docs/security-roadmap.md). The repository
publishes its own P0/P0.2/P0.2-era history and the K20 red-team findings.
Attack attempts, counterexamples, and reproduction reports are welcome;
see [`SECURITY.md`](SECURITY.md).

---

## Citation, license, and disclosure

Citation metadata is in [`CITATION.cff`](CITATION.cff) (the v0.4.0
release record; v0.5.0 metadata follows the tag). The project is released
under the GNU General Public License v3.0; see [`LICENSE`](LICENSE).
Security reports should use GitHub Security Advisories as described in
[`SECURITY.md`](SECURITY.md). Contributions and evidence rules are in
[`CONTRIBUTING.md`](CONTRIBUTING.md).

---

<p align="center">
  <strong>RMD-Q</strong> · fixed-weight module-LWE · KEM · v5 lattice signature · HYB1 (v5 + MAYO)<br/>
  <em>Small enough to measure. Explicit enough to attack. Reproducible enough to check.</em>
</p>
