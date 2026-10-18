# Proof sketches (M4): what the security arguments will be

> Status: SKETCHES, not proofs. Each sketch names its game hops, its
> assumptions, and its explicit gaps. A sketch becomes a proof when every
> gap row below is closed and machine-checked or peer-reviewed.

## A. FO-KEM IND-CCA (RMD-Q CPA-PKE + Fujisaki-Okamoto + implicit rejection)

Construction: CPA-PKE is textbook module-LWE encryption (keygen/encrypt as
in `ref/rmdq_toy.py`); the KEM applies the FO transform with implicit
rejection exactly as in `ref/rmdq_kem.py` (coins from `(m, pk_hash)`,
shared key from `(m, wire)`, reject key from `(sigma, wire)`).

Hop outline (standard HHK/FO modularization, adapted to sparse secrets):
1. `G0` = IND-CCA game with implicit rejection.
2. `G1`: replace the KDF (BLAKE3-XOF) outputs with random (ROM programming;
   standard; spreadness of ciphertexts required -- see gap G-A1).
3. `G2`: replace `coins` derivation with random (plaintext awareness /
   injectivity of encryption; requires CPA ciphertexts to be
   gamma-spread -- gap G-A1, and decryption failures negligible --
   proven: 2^-184.9 and below, `docs/results/failures.md`).
4. `G3`: CPA challenge replaces the encrypted message (IND-CPA of the
   PKE, which reduces to decisional module-LWE with sparse secrets +
   CBD/sparse errors -- gap G-A2: sparse-secret LWE with our exact
   distributions has no published reduction; the estimator models it,
   the proof must bound it).
5. Correctness error from decapsulation mismatch is bounded by the
   failure analysis (done, exact distributions).
6. The MQ layer does not appear in the KEM games at v0.1 (ciphertexts
   carry no opening; jointness lives in keygen) -- the KEM theorem is a
   lattice-leg theorem. The joint assumption enters only via keygen
   planted-P indistinguishability (gap G-A3: planted vs uniform P).

| Gap | Statement needed | Status |
|-----|------------------|--------|
| G-A1 | Ciphertext spreadness (gamma) bound for sparse/CBD sampling | Open (analysis only) |
| G-A2 | Sparse-secret decisional MLWE with (eta=2, W) distributions | Open (modeled, not reduced); attack-level evidence: hybrid g=0 everywhere, dual cross-check at production q shows sparse s indistinguishable from RMS-matched Gaussian at dim 128 (ref/dual_full_check.py) |
| G-A3 | Planted-MQ indistinguishability at (t, m, N) | Open (participation bias quantified, not bounded); reduction note: a sparse vanishing point is measure-zero for degree-bounded algebraic invariants, so the only efficient distinguisher is solving the challenge (public L1-L4) |
| G-A4 | ROM programming composability for the exact domain separations | Routine (domains fixed, reviewable) |

## B. Fiat-Shamir signatures (v3 hints, dual opening)

Protocol: Sigma protocol with commitments `(w, py)`, challenge
`(c_poly sparse weight-tau, c_scalar in {1,2})`, responses
`(z_lat, z_mq, h)`; FS-compiled with `c = H(mu, w1, py)` where `w1`
is the hint-recovered high part (v3 wire). Verification recomputes
`w'`, recovers `w1`, checks the exact MQ identity, re-derives `c`.

Hop outline:
1. Sigma-protocol special soundness: two accepting transcripts sharing
   `(w1, py)` with `c != c'` give `A(z-z') - (c-c')b = e*` with
   `||e*|| <= 2^D + 4*tau < q/2` (low parts plus ce terms) -- a noisy
   linear relation (lattice leg), plus both transcripts satisfy the MQ
   identity over the same `P` (dual binding, same transcript).
2. FS in the ROM lifts special soundness to unforgeability (forking
   lemma at the outer query `H(mu, com)`; equal commitments mean equal
   `(w, py)` up to hash collision -- gap G-B1: formalize the committed
   opening with hints, i.e. two transcripts sharing `w1` but differing
   low parts still extract with the stated noise bound).
   **P0 (2026-10-17): moot as specified.** The verifier bounds no
   response (z_lat/z_mq/h), so single-transcript forgeries exist with no
   extraction at all (accepted on code; `docs/audit/P0-signature-forgery.md`).
   Any redesign must add response bounds before this argument applies.
3. Zero-knowledge: uniform masking makes `z` a one-time pad (perfect,
   no aborts); hints are a deterministic function of the public
   transcript (simulatable -- gap G-B2: write the simulator and bound
   the hint leakage formally; measured hint rate ~1% sizes it).
4. The MQ leg raises per-transcript forgery cost (joint assumption);
   standalone MQ unforgeability is NOT claimed (1-bit scalar challenge
   is auxiliary binding only -- documented in `docs/12`).

| Gap | Statement needed | Status |
|-----|------------------|--------|
| G-B1 | Hinted special soundness with noise bound 2^D + 4tau | Open (argument sketched above); moot under P0 break (no response bound) |
| G-B2 | ZK simulator with hint leakage bound | Open (masking perfect; hints measured) |
| G-B3 | Planted-P key indistinguishability for signing keys | Same as G-A3 |
| G-B4 | Tightness / QROM lifting (if claimed against quantum FS) | Explicitly out of scope v1 |

## What would close these

G-A1/G-B2: analysis tasks (spreadness counting, simulator) -- no new
cryptanalysis needed. G-A2/G-A3/G-B1/G-B3: new reductions or published
analysis of sparse-secret MLWE and planted homogeneous-quad MQ at our
parameters -- genuine research, the M6 program. Until then these
documents are sketches with honest gap tables, not theorems.
