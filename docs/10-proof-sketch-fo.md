# FO-KEM Security Proof Sketch (v0.1 DRAFT — sketch, not a proof)

Status: proof SKETCH for review. Gaps are marked [GAP] inline. This does not
constitute a security reduction; it records the intended proof shape so
reviewers can attack each step. Target theorem: IND-CCA2 of UQ-KEM-v0
under Decision-RMD-Q, in the (quantum) random-oracle model, via the
modular Fujisaki-Okamoto analysis of Hofheinz-Hövelmanns-Kiltz (HHK).

## 0. Objects

- CPA-PKE = (KeyGen, Enc, Dec) from RMD-Q linear part (docs/02): pk=(A,b),
  sk=s; Enc(pk,m;coins): r,e1,e2 sampled (CBD, fixed-shape), u=A^T r+e1,
  v=b^T r+e2+encode(m). Correctness error delta (exact distributions in
  ref/failure_exact.py; 2^-910..2^-512 uncompressed).
- KEM = FO[CPA-PKE, H_coins, H_key] with implicit rejection, exactly as
  implemented (ref/rmdq_kem.py, c/kem_fo.c, c/kem256.c).
- Assumption: Decision-RMD-Q advantage negligible (conjectured; models in
  docs/08-09, NO reduction to MLWE/MQ — the jointness is the assumption).

## 1. Proof outline (HHK modular steps instantiated)

1. **CPA-PKE is IND-CPA under Decision-RMD-Q** [GAP-1: hand argument only].
   Standard: b pseudorandom hides s (decision instance directly); then
   (u,v) is a fresh decision instance under pk. Tightness: same advantage.
   Note: the MQ component P plays NO role in CPA (public, independent of
   m, coins) — it neither helps nor hurts this step; it binds the KEY
   (domain separation across primitives sharing s).
2. **CPA-PKE has injective coins / spreadness** [GAP-2: unmeasured].
   HHK needs ciphertext min-entropy over coins (so re-encryption check is
   meaningful) and correctness error delta small (measured: yes).
   Spreadness gamma must be quantified from (r,e1,e2) min-entropy.
3. **FO with implicit rejection gives IND-CCA2** [GAP-3: proof by citation
   of HHK, not yet checked line-by-line against OUR instantiations of H
   (SHAKE with our domain separation) and failure handling].
   Reduction loss: standard HHK terms O(qRO * (delta + 2^-gamma)) plus
   assumption advantage.
4. **Quantum ROM**: HHK has a QROM lift with quartic-ish loss; our
   parameters must absorb it [GAP-4: loss not computed; affects required
   margins, flagged for the params freeze].

## 2. What would close each gap

- GAP-1: written game hops (2 pages, mechanical given the assumption).
- GAP-2: min-entropy computation from CBD/sparse sampler + KAT vectors.
- GAP-3: line-by-line HHK instantiation check (1-2 days careful work).
- GAP-4: plug QROM loss bounds into docs/08 margins.

## 3. Explicitly out of scope here

Fiat-Shamir signature proof (no sketch yet — harder: dual opening ZK
property unformulated); multi-key/misuse analysis; side-channel leakage
in the model (leakage-resilient variant undefined).
