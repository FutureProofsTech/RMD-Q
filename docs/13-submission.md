# RMD-Q submission package (milestone M5): a stranger's guide

> This document is written for someone who has never seen this repository.
> It tells you what to build, what to run, and what the outputs prove.
> No repository internals are required beyond this file.

## What is submitted

A post-quantum key-encapsulation mechanism (RMD-Q-KEM) at three parameter
sets targeting NIST Categories I/III/V, with a public C API, deterministic
known-answer tests, and a one-command verifier. Plus a production signature
track: v3 was found forgeable (P0) and v4's dual opening then shown to
leak the key from one signature (P0.2) by this project's own review, so
the shipped **v5** deletes the MQ leg outright — lattice-only
ML-DSA-shaped, `q = 8380417`, verifier range-checks first, KAT-pinned
C+Python, CBMC-canonical, forgery rejected in CI —
`docs/audit/P0-signature-forgery.md`,
`docs/audit/P0.2-signature-key-recovery.md`, `docs/17-sig-v4-design.md`
§13 — and the joint claim is retracted (P1 dissolved, K15e).

## Build (POSIX + gcc + clang + Python 3)

```
bash run_all.sh
```

That single command regenerates every test vector deterministically,
rebuilds all C (default, constant-time, no-legacy, hardened, strict,
analyzer, sanitizer, M4 cross-compile, timing smoke), and runs every
suite, ending in `ALL_OK` or a named failure. Toolchain needs:
gcc, clang (tidy/sanitizers), python3 (pure stdlib; the BLAKE3/ChaCha20
reference is pure Python), arm-none-eabi-gcc (M4 check only). No network, no downloads.

## The public API (the only files an integrator needs)

- `c/rmdq_api.h`, `c/rmdq_api.c` + core (`rmdq.c`, `ntt.c`, `ntt_avx2.c`,
  `blake3.c`, `chacha20.c`, headers). Strict C90 throughout;
  AVX2 file is x86-64-only and compiles to an empty TU elsewhere.
- `rmdq_kem_keygen(k, cbd, w, eta_e, seedA, seedP, seedS, pk, sk)`
- `rmdq_kem_encaps(k, cbd, w, eta_e, comp, pk, m, ct, K)`
- `rmdq_kem_decaps(k, cbd, w, eta_e, comp, sk, ct, K)` → 1 valid / 0 reject
- `rmdq_sig_keygen(k, t, m, w, eta_e, seedA, seedP, seedS, pk, sk)`
  (PRF-stream planted MQ, byte-exact vs Python stream KATs)
- `rmdq_sig_sign(k, t, m, sk, msg, msglen, rnd_or_NULL, sig, &siglen)`
- `rmdq_sig_verify(k, t, m, pk, msg, msglen, sig, siglen)` → 1 / 0 / -1
- KEM parameter bounds (enforced, out-of-range returns -1): `k` 2/3/4,
  `cbd` 0/1, `1 <= w <= 256`, `1 <= eta_e <= 12`. v3 sig keygen bounds:
  `1 <= w <= 256`, `1 <= eta_e <= 12`.
- Key formats: `pk = seed_A || seed_P || pack12(b)`;
  `sk = pack12(s) || pk_hash || sigma || pk`;
  `ct` = frozen per-set wire (`(10,4)` 768B at k=2, `(12,3)` 1248B at
  k=3, `(12,4)` 1664B at k=4; `comp=0` keeps the raw 12-bit wire).
- Randomness: caller supplies all coins (16-byte seeds; fresh 32-byte
  message per encapsulation). Deterministic = testable.

## The blind KAT bundle (proof, not promises)

`c/kat_verify.c` uses ONLY the public API above and checks, per vector:
keygen pk byte-exactness, encaps K match, decaps roundtrip, blind-tamper
rejection, and exact reject-key replication of the bundle's tamper.
`make -C c test-api` runs all 12 production KEM vectors:

| vector | set | flavor | wire |
|--------|-----|--------|------|
| kat_kem256(.json) | 512 | sparse / CBD | 12-bit raw |
| kat_kem768(.json) | 768 | sparse / CBD | 12-bit raw |
| kat_kem1024(.json) | 1024 | sparse / CBD | 12-bit raw |
| kat_kem256_comp(.json) | 512 | sparse / CBD | (10,4), 768 B |
| kat_kem768_comp(.json) | 768 | sparse / CBD | (12,3), 1248 B |
| kat_kem1024_comp(.json) | 1024 | sparse / CBD | (12,4), 1664 B |

Signature KATs: the shipped v5 vectors (`kat_sig5_*.json`, main +
hint vectors) verify through `make -C c test-sig5` (C keygen/sign/wire
byte-exact vs Python, tamper battery rejects). The v3 API-driven KATs
(`kat_sigprod_*.json`) remain as the legacy toy-q record
(`make -C c test-sigprod`); `kat_sig4_*.json` remains the v4 record.

## Parameters, claims, and non-claims (one page)

- Sets: RMD-Q-512/768/1024, `(n,q) = (256,3329)`, `k = 2/3/4`; see
  `spec/03-parameters.md` for the frozen table and per-column rationale.
- Sizes: pk 800/1184/1568 B; ct 768/1248/1664 B (raw 12-bit
  1152/1536/1920 B); v5 sig 1186/1762/2338 B measured from the shipped
  C serializer (nh=0; +3 B at nh=1; ≈0.5× ML-DSA-44/65/87, see
  docs/17 §13); sig pk/sk 1552/2320/3088 and 4624/6928/9232 B.
- Lattice-leg estimates in-model: 2^115 / 2^207 / 2^304 classical
  (explicitly models, not claims; tolerances published).
- Failure rates (exact): 2^-184.9 / 2^-192.7 / 2^-205.3 per KEM.
- NOT claimed: any NIST category, deployment readiness, formal proofs,
  or side channels beyond timing shape. The full non-claim list is
  yellowpaper Section 13; the audit record is `docs/audit/REPORT.md`.

## What remains (labeled work, not hidden gaps)

Formal proof sketches exist with gap tables (`docs/14-proof-sketches.md`:
the KEM G-A1/G-A2 gaps remain; the signature-side G-B gaps are closed
where the project can close them, with the explicit `256/q` extraction
term and QROM tightness out of scope).
Independent cryptanalysis and implementation review are welcome; the
attack surface, KATs, and open gaps are published in this repository.

## Public challenges (L1-L4)

`challenges/` ships two tracks per level (lattice secret recovery; MQ
vanishing point) at N = 32/48/64/96, with per-instance solution hashes
and `verify.py`. Solutions are not in the repo; regeneration needs a
maintainer salt. Bounty terms are the maintainers' call (PENDING).

## Explicit questions for reviewers

1. **Signature P0.** Confirm or refute `attack/forge_sig.py` (forgery
   accepted by both implementations). Is any part of the v3 construction
   salvageable, or is the track dead?
2. **Planted-MQ side information.** With `P` public and planted (P0 made
   it non-load-bearing), can any attack exploit `P` beyond
   fixed-weight-secret MLWE attacks? (G-A3; we found none at n=16-24 and
   no non-genericity signal, but n<=16 has little power.)
3. **Sparse-secret MLWE.** At `(n,q,eta,w) = (256,3329,2,128)`: any
   reduction or attack gap vs MLWE with CBD secrets? Our hybrid guessing
   has optimum g=0 and the dual-characteristic check shows no lift at
   N=64 (`ref/dual_full_check.py`); is that defensible at production
   scale?
4. **Corrected absolutes.** Are 2^187/2^262 classical (model minus the
   measured +20/+42-bit optimism vs published Core-SVP) the right way to
   restate absolute security for RMD-Q-768/1024?
5. **Direction.** KEM-only retraction vs large-q (ML-DSA-like)
   signature redesign: which would you advise, and why?

## ePrint posting checklist (maintainer, Track 4)

The paper (`paper/paper.pdf`) is the artifact for IACR ePrint. Steps,
in order:

1. Freeze the exact PDF: check out the release tag, rebuild via
   `pdflatex -interaction=nonstopmode -halt-on-error paper.tex` twice,
   compare the output to the release asset (byte-identical or rebuild
   the asset from this exact commit).
2. Confirm the papers CI job is green on that same commit (the
   `papers` job builds paper, whitepaper, and yellowpaper).
3. Create/log in to an ePrint account (eprint.iacr.org). Non-anonymous
   submission; author = nul0 (Future Proofs Tech), contact
   futureproofs@proton.me.
4. Submit with: title "RMD-Q: Restricted Module Decoding with
   Quadratic Constraint"; category "Public-key cryptography";
   comments field "Code, KATs, audit record: https://github.com/
   FutureProofsTech/RMD-Q (tag v0.4.0); DOI: <zenodo DOI once minted>";
   license: ePrint's default (or CC-BY to match the repo papers).
5. After the report number is assigned, add it to: this file, the
   README citation note, and `CITATION.cff` (preferred-citation or
   note), then cross-link the ePrint number in the GitHub release
   notes and `.zenodo.json`.
6. Keep the archived PDF identical to the tagged asset; any revision
   gets a new ePrint update rather than a silent replace.

Status: PENDING (waiting on the Zenodo DOI minted from the v0.4.0 tag,
then this checklist runs end to end).
