# Project landscape: RMD-Q vs popular PQC libraries and schemes

Status: analysis, 2026-12-07. This document positions the project against
the wider post-quantum landscape. It is **not** a security claim, does
not change the frozen HYB1 wire, and does not alter the K18 product
profiles. All RMD-Q numbers are measured in this repository; standard
sizes are the published FIPS values; library facts are from the projects'
own documentation as of the date above.

## 0. The category question

RMD-Q is a research design built on fixed-weight-secret module-LWE, with
a KEM, a lattice signature, and a C implementation. OpenSSL, BoringSSL,
AWS-LC, wolfSSL, and Botan are
general-purpose crypto/TLS libraries; liboqs is an algorithm zoo;
PQClean was a reference-implementation collection (now archived);
OpenSSH is a protocol implementation. Comparing RMD-Q directly with
OpenSSL is a category error. The useful comparison is two-axis:

1. **Scheme metrics** — sizes, speed, failure margins, assumptions.
2. **Project stage** — standardization, adoption, integration,
   maintenance, licensing.

RMD-Q is strong on the first axis in specific cells; on the second it is
new. The rest of this document separates the two so an adoption gap is
not mistaken for a quality verdict.

### Standards are adoption, not correctness

A standard is a snapshot of what enough people have agreed to deploy and
interoperate with. It is not the definition of a good idea. ML-KEM,
ML-DSA, SLH-DSA, and Falcon were all non-standard proposals first; MAYO
is non-standard today. RMD-Q is deliberately a non-standard,
fixed-weight-secret lattice design, so judging it primarily by “is it
standardized?” misses the point. The right questions for a new design
are: does it work, is it fast and small, and does the evidence hold up?
Standards and deployment are what happen *after* those questions are
answered.

The adoption table below therefore records stage, not quality: RMD-Q is
early, which is the expected position for a new design. The comparison
keeps that separate from the measured scheme results.

## At a glance

- **KEM:** RMD-Q-512 matches ML-KEM-512 sizes exactly and is ~2× faster
  on the same box, with a deeper failure margin; 768/1024 pay 160/96 B
  of ciphertext. The assumption is new by design.
- **v5 signatures:** ~half the ML-DSA signature (1186 vs 2420 B at the
  128-bit class), faster sign/verify on this host at 512/768, but larger
  pk/sk. Standardization is a future adoption step, not a correctness
  gate.
- **HYB1:** 1653 B at level 512, smaller than ML-DSA-44 and faster to
  sign here, with two independent families; keys are 2.3×/1.8× larger,
  MAYO is round 3, and there is no formal composite proof.
- **Project:** new design with strong in-repo evidence. FIPS/CAVP,
  TLS/PKI integration, and permissive licensing are adoption work, not
  algorithm work. OpenSSL/BoringSSL/AWS-LC/wolfSSL/Botan own deployment;
  liboqs owns algorithm breadth. Being early is a stage, not a defect.

## 1. Library / project landscape

| Project | Role | PQ support (2026-12) | Adoption stage | License | Relevance to RMD-Q |
|---|---|---|---|---|---|
| **OpenSSL 3.5 LTS** | general-purpose TLS/crypto | ML-KEM, ML-DSA, SLH-DSA; hybrid `X25519MLKEM768` default; FIPS provider | LTS to 2030; default crypto on most Linux distros; nginx/Apache/Python | Apache-2.0 | The deployment baseline and the integration target RMD-Q lacks |
| **BoringSSL** | Google TLS/crypto fork | ML-KEM, ML-DSA, SLH-DSA; Chrome/Android | No numbered releases; Chrome 131+ defaults to hybrid ML-KEM | ISC-style | Shows browser-scale PQ deployment; no stable API to plug into |
| **AWS-LC** | AWS crypto fork | ML-KEM, ML-DSA; hybrid groups | FIPS 140-3 module path; AWS services, `aws-lc-rs`/rustls | Apache-2.0 | Production-grade PQ with validation; same ecosystem gap for RMD-Q |
| **wolfSSL / wolfCrypt** | embedded TLS/crypto | ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS; CAVP-validated PQC; wolfProvider | Commercial support; embedded focus; FIPS build integration still maturing | GPLv2 / commercial | Closest embedded peer; standardized algorithms and support contracts |
| **Botan** | C++ crypto library | ML-KEM, ML-DSA, SLH-DSA, FrodoKEM, McEliece | BSI-funded; production C++; TLS default hybrid since 3.7 | BSD-2-Clause | Algorithm agility and long-term maintenance |
| **liboqs 0.17** | PQ algorithm zoo | ML-KEM, ML-DSA, Falcon, SLH-DSA, MAYO, CROSS, SNOVA, ... | Explicitly **not** production; OQS tiers; broad CI/benchmarking | MIT | The natural home for a new scheme; RMD-Q is not integrated |
| **PQ Code Package** | maintained standard implementations | `mlkem-native`, `mldsa-native`, `slhdsa-c` | Fast C90, CI, used by liboqs/AWS-LC | permissive | The performance peer for ML-KEM/ML-DSA, not OpenSSL's generic build |
| **PQClean** | clean reference implementations | Kyber, Dilithium, Falcon, SPHINCS+, HQC, McEliece (pre-standard names) | **Retired and archived July 2026**; wrappers are migrating | CC0 | Cautionary maintenance story; RMD-Q vendors MAYO directly instead |
| **OpenSSH 10.0** | SSH | `mlkem768x25519-sha256` default since 10.0; PQ KEX only, no PQ signatures | Ubiquitous on Unix-like systems | BSD | Deployment proof for hybrid KEM; RMD-Q has no SSH/TLS integration |
| **RMD-Q** | fixed-weight MLWE + KEM + signatures | RMD-Q KEM; v5 signatures; HYB1 (v5 + MAYO) | New design; five CI jobs; KATs, CBMC, fuzzing, CT gates; FIPS/CAVP not pursued | GPLv3 | The project being positioned |

The adoption ladder is therefore:

1. **Standardized and deployed:** ML-KEM, ML-DSA, SLH-DSA through
   OpenSSL/BoringSSL/AWS-LC/wolfSSL/Botan.
2. **Selected, pending:** Falcon (FIPS 206), HQC (KEM backup).
3. **Competition candidates:** MAYO (NIST signature on-ramp, round 3),
   CROSS, SNOVA, UOV, ...
4. **New designs:** RMD-Q and other non-standard constructions.
5. **Archived:** PQClean.

RMD-Q is on rung 4. That is not a criticism of the measurements; it is
the expected starting point for a new design. The measured results
are independent of the rung.

## 2. KEM: RMD-Q vs ML-KEM

Sizes are bytes; failure is per-KEM; speed is same-box, pinned medians,
3000 reps, RMD-Q default AVX2 vs OpenSSL 3.5.9 as-shipped (K15c re-pin,
[`docs/audit/evidence/k15-e2e-repin.log`](audit/evidence/k15-e2e-repin.log)).
Ratios are RMD-Q / OpenSSL for keygen/encaps/decaps (lower is faster).

| Set | pk | ct | sk | Failure | keygen | encaps | decaps | Speed ratio |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 800 | 768 | 1632 | < 2^-138 | 21.86 µs | 14.99 µs | 23.15 µs | 1.00 |
| **RMD-Q-512** | **800** | **768** | **1632** | **2^-184.9** | **10.20 µs** | **7.95 µs** | **10.50 µs** | **0.47 / 0.53 / 0.45** |
| ML-KEM-768 | 1184 | 1088 | 2400 | < 2^-138 | 33.66 µs | 20.94 µs | 32.84 µs | 1.00 |
| **RMD-Q-768** | **1184** | 1248 | **2400** | **2^-192.7** | **17.11 µs** | **13.14 µs** | **16.40 µs** | **0.51 / 0.63 / 0.50** |
| ML-KEM-1024 | 1568 | 1568 | 3168 | < 2^-138 | 51.76 µs | 28.54 µs | 43.75 µs | 1.00 |
| **RMD-Q-1024** | **1568** | 1664 | **3168** | **2^-205.3** | **25.00 µs** | **18.89 µs** | **22.75 µs** | **0.48 / 0.66 / 0.52** |

What this says:

- At 512, RMD-Q ties ML-KEM on all three sizes and is ~2× faster on the
  same box, with a deeper failure margin.
- At 768/1024, the ciphertext is 160/96 B larger (the measured wire rule
  for the failure bar), while the speed lead and failure margin remain.
- **Scope:** RMD-Q uses BLAKE3 + ChaCha20; OpenSSL ML-KEM uses Keccak.
  This is a cross-primitive, as-shipped comparison, not a like-for-like
  implementation contest. OpenSSL's internals were not audited here.
- **Security:** the sizes and speed are measured; the assumption is new.
  ML-KEM has a FIPS standard and a longer deployment history. A speed win
  does not settle the security question.

## 3. Signatures: v5 / HYB1 vs ML-DSA, Falcon, SLH-DSA, MAYO

Sizes are bytes. Speed is same-box, CPU time; RMD-Q v5/HYB1 and MAYO use
the AVX2 build, OpenSSL ML-DSA/SLH-DSA use the distro OpenSSL 3.5.9
as-shipped (`-O2`, generic x86-64). The RMD-Q portable column is
`-O3` without AVX2. Evidence:
[`docs/audit/evidence/k18-hyb1-timing.log`](audit/evidence/k18-hyb1-timing.log),
[`docs/audit/evidence/k19-signature-parity.log`](audit/evidence/k19-signature-parity.log).

| Scheme (set) | pk | sk | sig | keygen | sign | verify | Family / status |
|---|---:|---:|---:|---:|---:|---:|---|
| **RMD-Q v5-512** | 1552 | 4624 | **1186** | 0.029 ms | 0.044 ms | 0.032 ms | lattice-only; non-standard parameter set |
| **RMD-Q v5-768** | 2320 | 6928 | **1762** | 0.059 ms | 0.162 ms | 0.062 ms | non-standard parameter set |
| **RMD-Q v5-1024** | 3088 | 9232 | **2338** | 0.104 ms | 0.280 ms | 0.114 ms | non-standard parameter set |
| **HYB1-512** | 3009 | 4649 | **1653** | 0.062 ms | 0.127 ms | 0.064 ms | v5 + MAYO_1 composite |
| **HYB1-768** | 5307 | 6961 | **2446** | 0.146 ms | 0.341 ms | 0.132 ms | v5 + MAYO_3 composite |
| ML-DSA-44 | 1312 | 2560 | 2420 | 0.065 ms | 0.350 ms | 0.069 ms | FIPS 204 |
| ML-DSA-65 | 1952 | 4032 | 3309 | 0.118 ms | 0.559 ms | 0.107 ms | FIPS 204 |
| ML-DSA-87 | 2592 | 4896 | 4627 | 0.162 ms | 0.662 ms | 0.169 ms | FIPS 204 |
| Falcon-512 | 897 | 1281 | 666 | — | — | — | FIPS 206 pending; complex FP implementation |
| Falcon-1024 | 1793 | 2305 | 1280 | — | — | — | FIPS 206 pending |
| SLH-DSA-SHA2-128s | 32 | 64 | 7856 | 26.3 ms | 202 ms | 0.194 ms | FIPS 205; hash-based |
| MAYO-1 | 1456 | 24 | **464** | 0.034 ms | 0.082 ms | 0.037 ms | MQ; NIST on-ramp round 3 |
| MAYO-3 | 2986 | 32 | **681** | 0.076 ms | 0.169 ms | 0.081 ms | round 3 |
| MAYO-5 | 5554 | 40 | **964** | 6.0 ms* | 9.3 ms* | 4.1 ms* | round 3; *portable ref, AVX2 not timed |

Portable vs AVX2 for the RMD-Q 512 sets:

| Build | v5-512 kg / sign / verify | HYB1-512 kg / sign / verify |
|---|---|---|
| portable C (`AVX2=0`) | 0.049 / 0.063 / 0.037 ms | 1.08 / 1.77 / 0.93 ms |
| AVX2 | 0.029 / 0.044 / 0.032 ms | 0.062 / 0.127 / 0.064 ms |

ML-DSA-44 is FIPS 204 category 2 (ML-DSA-65 is category 3, ML-DSA-87 is
category 5); the table groups by parameter-set class, not by a RMD-Q
category claim.

What this says:

- **v5-512 is small and fast.** It is 0.49× the ML-DSA-44 signature,
  ~5.6× faster to sign in the portable build (7.9× with AVX2), and
  ~1.9× (portable) / ~2.2× (AVX2) faster to verify, at the cost of a
  1.2× larger public key and 1.8× larger secret key. At 1024 the
  portable build is ~20–25% slower on keygen/verify and 1.3× faster to
  sign; the AVX2 build restores a 1.5–2.4× lead. This is not a uniform
  "faster at every level" story.
- **HYB1-512 is the product compromise.** Its signature is 0.68×
  ML-DSA-44 and its sign is 2.8× faster in this same-box test, but its
  public key is 2.3× larger and its secret key 1.8× larger. Against
  v5-only it costs +467 B of signature and ~2.9× sign time. That is the
  price of the second family, not a free win.
- **MAYO-1 is the size leader among the measured sets** (464 B sig,
  24 B sk), but it is not faster than v5 in this build: 0.082 ms vs
  0.044 ms sign. It is a single MQ family and a round-3 candidate.
- **Falcon-512 is smaller than v5 and ML-DSA on all three objects**
  (666 B signature, 897 B pk, 1281 B sk), but it is not measured here and
  its floating-point, sampling-heavy implementation is a different
  engineering trade-off. MAYO-1 has the smallest signature (464 B) and
  secret key (24 B), at the cost of a larger public key (1456 B) and a
  round-3 status. v5 does not beat Falcon-512 on size.
- **SLH-DSA is the conservative choice**, with tiny keys and a hash-based
  assumption, but its 7.9 KB signature and 202 ms sign (OpenSSL
  as-shipped) are in a different class. v5 is ~6.6× smaller and ~4600×
  faster to sign here; it is also lattice-based, which is the trade.
- **The OpenSSL comparison is a deployment baseline, not a lower bound
  on ML-DSA speed.** OpenSSL's ML-DSA is generic C. Optimized
  `mldsa-native`/AVX2 implementations will be faster than the numbers
  above and would narrow the v5 lead, especially at 512/768.

## 4. Adoption / engineering scorecard

This table records stage, not score. A “proposal” or “none yet” entry
means the work is new or has not happened yet; it is not by itself a
statement that the design is worse.

| Dimension | RMD-Q (v5 / HYB1) | NIST standards (ML-KEM / ML-DSA / SLH-DSA) | Falcon (FIPS 206 draft) | MAYO (round 3) | OpenSSL / BoringSSL / AWS-LC | liboqs |
|---|---|---|---|---|---|---|
| Standardization stage | Proposal | Standard | Pending | Candidate | Implements standards | Mixed |
| Independent implementations | One C + one Python ref | Many | Few | Few | Many | Many |
| TLS / SSH / PKI integration | None yet | Yes | Limited | No | Yes | Via OQS provider |
| FIPS / CAVP | No | Yes (scope varies by module) | No | No | Yes (some modules) | No |
| API stability | Research | Stable | Varies | Research | Stable | Experimental |
| License | GPLv3 | Public standards | Varies | Apache-2.0 | Apache-2.0 / ISC | MIT |
| Maintenance model | single project | standards + vendors | small community | competition team | LTS / corporate | OQS community |

## 5. Overall assessment

### Where RMD-Q is genuinely competitive

1. **KEM at 512.** Exact ML-KEM-512 sizes, ~2× same-box speed, deeper
   failure margin. At 768/1024 the ciphertext premium is 160/96 B.
2. **v5 signature size and speed.** 1186/1762/2338 B is ~half ML-DSA;
   the same-box sign/verify lead is real on this host, though build- and
   implementation-dependent.
3. **HYB1 as the two-family default.** 1653 B at level 512 is smaller
   than ML-DSA-44 and faster to sign in the measured build, while adding
   an independent family. It is the default when diversification is worth
   +467 B of signature and ~2.9× sign time; v5-only remains the fast,
   small baseline.
4. **One lattice family, one codebase.** Among the schemes here, only
   RMD-Q derives both a KEM and a lattice signature from the same
   fixed-weight module-LWE family. That is an architectural
   differentiator, not an adoption advantage.
5. **Embedded discipline.** 7.5 KiB linked core, C90, 32-bit CI,
   Cortex-M4 static evidence; comparable in spirit to wolfSSL's embedded
   focus, without the commercial support or certified algorithms.

### Where adoption is still early

1. **No ecosystem yet.** No TLS provider, PKI integration, SSH support,
   or FIPS/CAVP path. liboqs has algorithm agility and an OQS provider;
   OpenSSL has an LTS and a provider architecture. RMD-Q has a standalone
   C API. This is the normal starting point for a new design and the
   obvious next integration work, not a flaw in the algorithm.
2. **Key sizes are a real trade-off.** v5's pk/sk are 1.2×/1.8×
   ML-DSA-44; HYB1's are 2.3×/1.8×. Falcon and MAYO are smaller. The v5
   win is the signature, not the whole key set. This one is independent
   of adoption stage.
3. **License is an adoption choice.** GPLv3 is a real barrier for
   upstreaming into Apache-2.0 OpenSSL/BoringSSL/AWS-LC or linking into
   permissively licensed products. liboqs (MIT), PQClean (CC0), and MAYO
   (Apache-2.0) do not have that friction. It is a deliberate project
   decision, not a technical defect.
4. **Maintenance risk is a stage risk.** PQClean's retirement is the
   cautionary tale: research code that is not maintained becomes a
   dependency hazard. RMD-Q is one project; liboqs has tiers and CI;
   OpenSSL has an LTS. Long-term maintenance is part of growing up, not
   part of the hardness assumption.
5. **Performance caveats.** The KEM comparison is cross-primitive
   (BLAKE3/ChaCha vs Keccak); the ML-DSA comparison is as-shipped
   OpenSSL vs an AVX2 RMD-Q build; optimized ML-DSA implementations will
   narrow the gap. These numbers are from this host; other builds and
   machines may differ.

### What "secure" means here

"Fast and small" is measured. "Secure" is not a benchmark. RMD-Q's
security rests on a non-standard fixed-weight MLWE variant with in-repo proof sketches and
explicit gap tables; HYB1 is more **diverse** (two families) but not more
**proven** (MAYO is round 3, and there is no formal composite proof).
For a deployment that must interoperate with today's standards,
ML-KEM/ML-DSA (or Falcon/SLH-DSA for their niches) are the compatible
choices. RMD-Q is a new-design option with an unusually complete evidence
chain; its case rests on the assumption itself and the published evidence.

### What would strengthen the case

**Evidence:**

- A published composite proof for HYB1, or at least a reduction with
  explicit assumptions.
- Reproductions on more machines and against optimized ML-KEM/ML-DSA
  implementations (`mlkem-native`, `mldsa-native`).
- More KAT and constant-time coverage for the v5 signature path.

**If broad deployment is the goal:**

- Standardization, or adoption by a major integration project
  (liboqs, an OpenSSL provider, wolfSSL).
- FIPS/CAVP validation where a regulated deployment requires it.
- TLS/SSH/PKI integration.
- License relicensing to a permissive license for ecosystem compatibility.

## 6. Sources

1. OpenSSL 3.5 release notes / CHANGES — <https://openssl.org/news/openssl-3.5-notes/> (3.5.0, 2025-04-08; LTS to 2030).
2. liboqs algorithms and 0.17.0-rc1 release notes — <https://openquantumsafe.org/liboqs/algorithms/>, <https://github.com/open-quantum-safe/liboqs/releases> (0.17.0-rc1, 2026-12-01).
3. BoringSSL PQC support — <https://pqc.directory/boringssl/>; Chromium/BoringSSL ML-DSA and ML-KEM commits (2024–2026).
4. AWS-LC post-quantum README — <https://github.com/aws/aws-lc/blob/main/crypto/fipsmodule/PQREADME.md>.
5. wolfSSL wolfProvider manual, ch. 11 — <https://www.wolfssl.com/documentation/manuals/wolfprovider/chapter11.html>; wolfCrypt PQ page.
6. Quarkslab, "State of Post-Quantum Cryptography implementations" (2026-10-22) — <https://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html>; Botan/AWS-LC/wolfSSL details.
7. OpenSSH post-quantum page — <https://www.openssh.org/pq.html> (10.0, 2025-04-09; `mlkem768x25519-sha256` default).
8. PQClean retirement — <https://github.com/PQClean/PQClean/issues/604>; README archived July 2026.
9. NIST FIPS 203/204/205 and the Falcon specification for the published sizes; MAYO round-3 status via the vendored pin (`third_party/mayo/UPSTREAM`) and liboqs 0.17.
10. Repository evidence: `docs/audit/evidence/k15-e2e-repin.log`, `k18-hyb1-timing.log`, `k19-signature-parity.log`; `docs/results/kem.md`, `docs/results/signatures.md`; `README.md`, `docs/19-hybrid-mayo-signature.md`.
