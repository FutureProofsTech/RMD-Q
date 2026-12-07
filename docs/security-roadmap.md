# Security roadmap: proof obligations, model work, and side channels

Status: technical backlog, 2026-12-07 (K20.2). This document turns the
limitations in the README into explicit obligations. It is not a claim
that the obligations are discharged. Nothing here is an adoption gate;
it is the work needed to make each statement stronger.

The shipped components are:

- **KEM:** fixed-weight-secret module-LWE, FO with implicit rejection.
- **v5 signature:** lattice-only ML-DSA-shaped signature.
- **HYB1:** v5 + MAYO round-3 composite.

The original lattice-plus-quadratic “joint hardness” multiplier is
retracted for the shipped system and is not part of this backlog. See
`docs/15-joint-hardness.md`.

## 1. Live proof obligations

| ID | Obligation | Current status | What would close it |
|----|------------|----------------|---------------------|
| G-A1 | Ciphertext spreadness for the FO transform: for every `(pk,m)`, `max_ct Pr[Enc(pk,m)=ct] <= 2^-gamma` with a concrete `gamma` | **OPEN.** `ref/spreadness.py` is an analysis draft; its counting argument bounds the coin domain, not the full encryption-map collision probability. The draft and `docs/10` previously described this as closed; `docs/14` correctly kept it open. | Prove injectivity/collision bound for the map `coins -> (r,e1,e2) -> (u,v)` (or a bound on the maximum fiber), with the fixed-weight/CBD distributions and the exact key-generation law. Machine-check the arithmetic and length lemmas; state the bad-key event. |
| G-A2 | Decisional MLWE with the exact fixed-weight secret law and the shipped error law | **OPEN, and the hard one.** The estimator models the distribution; there is no reduction from standard MLWE for fixed-weight secrets. Hybrid guessing is optimal at `g=0`; the dual-attack cross-check is evidence, not a reduction. | Either (a) prove a reduction from a standard MLWE variant to the fixed-weight law (possibly with noise flooding and a new parameter analysis), or (b) add a **standard-secret profile** using CBD secrets like ML-KEM and close the proof for that profile. Option (b) changes the design point and the wire/security numbers. |
| G-A3 | Planted-MQ indistinguishability | **NOT APPLICABLE to the shipped KEM.** The KEM has `t=0`; no `P` is generated. The historical v0.1 planted-MQ record remains in `docs/15` but is not a live KEM obligation. | No action for the KEM. Do not describe G-A3 as a KEM gap. |
| G-A4 | ROM programming composability for the exact domain separations | Routine, reviewable | Instantiate the HHK/FO game hops with the exact BLAKE3/ChaCha20 domains and write the reduction. |
| FO/QROM | FO with implicit rejection in the (Q)ROM, concrete loss | **OPEN.** The proof sketch names the steps; the QROM loss is not computed. | Instantiate the HHK modular analysis; compute the QROM loss and absorb it into the parameter margins; state the ROM/QROM assumptions. |
| G-B1' | v5 hint-assisted commitment determinism | **CLOSED in the implementation layer** (CBMC serializer/canonicality; K20 padding harness) | Keep the harnesses gating; extend to any future wire change. |
| G-B2' | v5 rejection-sampling Rényi constants | **CLOSED** (exact integers in `ref/renyi_v5.py`) | Recompute if `gamma1/beta/tau` change. |
| G-B5 | Invertibility of `c-c'` for the v5 challenge difference | **CLOSED with an explicit additive term** (~`256/q`) | Keep the term in the proof; a FIPS 204-style SelfTargetMSIS presentation could absorb it. |
| G-B4 | QROM tightness for v5 | **OUT OF SCOPE** | A separate research proof; do not claim tight QROM security. |
| v5 EUF-CMA | Full ROM EUF-CMA proof for the shipped v5 construction | **SKETCH.** The standard ingredients are identified; a full game-by-game proof is not written. | Write the full proof (forking, extraction, zero knowledge, collision resistance, `256/q` term), then formalize the algebraic lemmas if desired. |
| HYB1 | Composite EUF-CMA | **STANDARD ARGUMENT, NOT A FORMAL PROOF.** If either leg is EUF-CMA, the two-signature composite is EUF-CMA under independent keys and domain separation. MAYO is round-3. | Write the explicit composite game hop; optionally replace MAYO with a standardized second leg (ML-DSA or SLH-DSA) for a production profile. |

## 2. Model work

The dual-BKZ numbers are model estimates, not reductions. The current
model is validated on ML-KEM-512 within 3 bits and is optimistic at
768/1024; corrected absolutes are in
`docs/results/security-estimates.md`.

Concrete work:

1. Run independent estimators (primal and dual, `lattice-estimator` where
   available, fpylll/G6K where practical) at all three sets.
2. Report model disagreement and confidence intervals, not only a single
   exponent.
3. Add an explicit model-risk table: which attack families are modeled,
   which are not, and which parameter changes would invalidate the
   estimate.
4. Keep the exact fixed-weight value law in every estimator; do not
   substitute an idealized uniform law.

Acceptance: a reproducible script and log showing the estimator spread at
512/768/1024, with the corrected numbers and caveats in the results file.

## 3. Side channels

**Software, in scope here:**

- KEM: `ct-test`, `declass-test`, timing smoke, and the paired API probe
  `c/api_ct.c`.
- v5 verify: new `c/api_ct_sig5.c` compares a valid signature with a
  late-failing challenge-binding wire over the full verify path; the
  early `z`-range reject is printed but intentionally not gated
  (range-check-first is a design property).
- CBMC: parser/canonicality harnesses for v5 and the HYB1 envelope.
- Future: dudect/TVLA-style statistical runs on more platforms,
  cache/timing probes, and constant-time checks for the HYB1 envelope.

**Hardware, out of scope here:**

- power/EM/fault analysis requires a lab, target boards, and equipment;
- M4 evidence is static (size, stack, disassembly), not hardware
  execution;
- v5 signing is variable-time by design (rejection loop); a fixed-attempt
  constant-time signing mode would be a separate design/performance
  trade-off.

## 4. MAYO / second-leg options

HYB1-MAYO is the compact two-family profile. MAYO is a round-3
candidate, and the composite has no formal proof. Options:

- **Keep HYB1-MAYO experimental:** smallest signature among the measured
  two-family options; state the round-3 status plainly.
- **HYB1-MLDSA:** use ML-DSA-44/65/87 as the second leg. Standardized
  second family; larger keys/signatures and an external dependency or a
  vendored implementation.
- **HYB1-SLHDSA:** hash-based diversity; tiny keys but much larger
  signatures and slower signing.

The envelope, labels, and both-legs rule can be reused; the wire and KATs
change. This is a product decision, not a proof shortcut.

## 5. What can be done now

Low-risk, in-repo work that does not change the wire:

1. Fix the `ref/spreadness.py` syntax/description and align `docs/10`
   with the open G-A1 status.
2. Add the `api_ct_sig5` software timing probe to the gate.
3. Add the CBMC HYB1 envelope harness and the v5 exact-length harness to
   the gate.
4. Add the independent-estimator script/log.
5. Write the full FO/v5 proof notes and the composite game hop.

Evidence for the K20.2 tooling:
`docs/audit/evidence/k20b-api-ct.log` (KEM + v5 timing probes) and
`docs/audit/evidence/k20b-cbmc-hyb1.log` (HYB1 envelope CBMC). The v5
CBMC count is in `docs/audit/evidence/k16-cbmc-sig5.log` plus the current
`make -C c cbmc-sig5` output.

Higher-risk research/product work:

1. Prove or replace the fixed-weight secret distribution (G-A2).
2. Compute the QROM loss and update the parameter margins.
3. Add a standardized second-leg HYB1 profile.
4. Hardware side-channel evaluation.

## 6. Status hygiene

The repository previously had inconsistent G-A1 language: `docs/10`
called the spreadness gap closed, while `docs/14` kept it open. The
correct live status is **open**. The analysis script is useful as a
draft, but it does not prove the encryption-map spreadness bound. This
roadmap is the single status source for that obligation; if a document
says otherwise, this file wins until the proof is actually written.
