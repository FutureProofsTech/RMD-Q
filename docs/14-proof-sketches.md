# Proof sketches (M4): what the security arguments will be

> Status: SKETCHES, not proofs. Each sketch names its game hops, its
> assumptions, and its explicit gaps. A sketch becomes a proof when every
> gap row below is closed and machine-checked or peer-reviewed.
>
> Section B was **re-derived for v5** on 2026-10-19 (K16, P0.2
> redesign): the MQ leg is deleted, not repaired. Prior layers stay in
> git history and under `docs/audit/`: the v3 text + P0 break
> (`P0-signature-forgery.md`) and the v4 dual-opening re-derivation
> (G4.5, voided by `P0.2-signature-key-recovery.md` — the v4 wire leaks
> `s` from one signature through the shared mask and the transmitted
> polar opening `h`). The former open assumption **P1** was dissolved
> in K15e (the MQ leg carried no soundness) and is now made vacuous by
> v5's deletion of the leg. The joint KEM+sig claim stays retracted.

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

## B. Fiat-Shamir signatures (v5, lattice-only ML-DSA shape) — RE-DERIVED 2026-10-19 (K16)

Superseded layers: v3 (P0: accepted single-transcript forgeries because
verification bounded no response — `P0-signature-forgery.md`) and v4
(P0.2: the dual opening leaked `s` from one signature — the shared mask
gave `z_mq - z_lat = (c_scalar - c)*s` exactly, and the transmitted
polar opening `h = B(s, z_mq)` was linear in `s`; `attack/extract_sig4.py`
recovers `s` on signature #1 and the sampled `h` coordinates saturate a
157/512-rank system. Evidence:
`docs/audit/evidence/k16-p02-key-recovery.log`). K15e had already shown
the MQ leg carried no soundness, so the reviewer decision was to delete
the leg entirely (v5, `docs/17-sig-v4-design.md` §13) rather than add a
second repair. What follows re-derives the claim for the shipped v5
construction against `ref/rmdq_sig5.py` / `c/sig5.c`.

Protocol (docs/17 §13): `pk = seed_A || pack23(b)`, `b = A*s + e`;
commitment `w = A*y` (single mask
`y <- U([-gamma1+1, gamma1])^{kn}` per attempt), `w1 = HighBits(w)`
(gamma2 = (q-1)/88 = 95232, values {0..44}); challenge
`c~ = H(\x02sig5-c || mu || pack_w1(w1))`, `c` tau-sparse +-1 from
`\x02sig5-cpoly`; response `z = y + c*s` resampled unless
`||z||_inf <= gamma1 - beta`, `beta = tau*eta = 78/98/120`; hints carry
the `HighBits` rounding (ML-DSA rule, from `HighBits(w)` vs
`HighBits(w - c*e)`; signed steps, canonical increasing positions, sign
bits; measured ~0.1 entries/signature). Wire: `(c~, z, hints)` — no
`py`, no `h`, no `z_mq`, no `c_scalar`, no `seed_P`/`P`. The verifier
range-checks `z` **first**, regenerates `c` from `c~`, recovers `w1'`
from `A*z - c*b` via the hints, and compares
`H(mu || pack_w1(w1'))` to `c~`.

Hop outline:

1. Exactness: `A*z = w + c*b` holds identically, so verification's
   recovery of `w1'` is an equality with the committed value (up to the
   hint window, which the hints make exact for in-window rounding), and
   no noise term survives into the extracted relation.
2. Single-transcript forgeries (the P0/P0.2 classes): the wire carries
   one bounded response and nothing linear in `s`; the v3-shape and
   v4-shape forgeries have no second leg to abuse. `attack/forge_sig5.py`
   (CI-gating, reuses the v4 solver) is rejected on exactly the range
   check. The remaining target is finding `(z, c~)` with
   `||z||_inf <= gamma1 - beta` and `c~ = H(mu || pack_w1(HighBits(A*z - c*b)))`
   — a self-target-style bounded preimage problem over the lattice
   (hardness target of the lattice leg, not a bug).
3. Special soundness / extraction: forking at the outer ROM query
   yields two accepting transcripts with equal `c~`, hence (up to
   collision) equal `mu` and equal recomputed `w1'`; two challenges
   `c != c'` with `z - z' = (c - c')*s` invert `c - c'` in
   `R_q = Z_q[X]/(X^256+1)` and give **exact** `s` — the ML-DSA-style
   extractor, no noise discipline needed. Invertibility of tau-sparse
   +-1 differences (G-B5, CLOSED): a difference polynomial shares a
   root with `X^256+1` iff some coordinate of its forward NTT vanishes;
   per key this fails with probability ~=`256/q` =
   3.05474e-5 ~= 2^-15.0, measured 2.55–3.27e-5 over 2^22 trials at
   tau = 39/49/60 (`docs/audit/evidence/k16-gb5-invertibility.log`;
   slot-0 hits consistent with 1/q). **The reduction therefore carries
   an explicit additive extractability-failure term ~=256/q** (a
   FIPS 204-style SelfTargetMSIS presentation absorbs this term into the
   named problem; the classical sketch states it outright rather than
   hiding it).
4. The MQ leg is gone (P0.2, K16). Historically P1 was dissolved in
   K15e (deterministic re-derivation, onto response map — see
   `ref/p1_closure.py`, `k15-p1-closure.log`); in v5 the leg is deleted
   outright, so there is no MQ half to read, no `P`, no `seed_P`, and
   no `c_scalar` in any artifact. The joint-hardening language remains
   retracted (docs/15); v5's `pk`/`sk`/wire contain strictly fewer
   attacker-controlled hash inputs than v4's.
5. Zero-knowledge: single-leg rejection sampling. The accepted
   conditional law of each `z_i` is uniform on an interval of `2B+1`
   (generic) or `2B` (one-sided clip when `w_i = beta`) values,
   `B = gamma1 - beta`; versus the simulator's uniform-on-`[-B,B]`
   target, the per-coordinate order-2 Renyi divergence is
   `(2B+1)/(2B) = 1 + 1/(2B)`, i.e. totals of
   **0.0028/0.0042/0.0056 bits** (k = 2/3/4, exact in
   `ref/renyi_v5.py`, evidence `k16-gb2-renyi.log`), and total
   acceptance `((2B+1)/(2*gamma1))^{kn}` = **0.739/0.565/0.393**
   (1.35/1.77/2.54 expected attempts). No hint-window rejection term
   exists (`beta <= 120 << gamma2 = 95232`, so every hint step is
   in-window by construction); hints are a deterministic public
   function of the transcript, no divergence contribution.
6. ROM lifting: forking at `c~ = H(mu || pack_w1(w1))`; the verifier
   recomputes `w1'` deterministically from the public wire (canonicality
   enforced by `de5`), so equal `c~` pins the committed `w1` up to
   collision — G-B1' formalizes this hint-assisted determinism
   (all-public data, no secrets in the step).

| Gap | Statement needed | Status |
|-----|------------------|--------|
| P1 | Planted-MQ response unforgeability | **CLOSED (K15e) and vacuous in v5 (K16)** — dissolved: the MQ response map was onto and no proof step read the MQ halves; v5 deletes the leg, so the assumption does not exist in the shipped design |
| G-B1' | Hint-assisted commitment determinism for extraction (public-data step) | **CLOSED (K16.5; K20 padding harness added)** — `c/cbmc_sig5.c` (5 harnesses now; the K16.5 log covers 4, `make -C c cbmc-sig5`, CI + `run_all.sh` gated): 18-bit `pack_z18`/`unpack_z18` roundtrip on the centered domain, `de5` canonicality (any accepted wire reserializes byte-identically to its own parse; K20 rejects nonzero hint padding), `cent5`/`rq` inverse + envelopes, `norm_inf5` dominance. Evidence `docs/audit/evidence/k16-cbmc-sig5.log` + current `make -C c cbmc-sig5` |
| G-B2' | Renyi constants for v5 rejection sampling (single leg, exact gamma1/beta) | **CLOSED (K16.5)** — exact integers in `ref/renyi_v5.py`: per-coordinate `R2 = (2B+1)/(2B)` worst case, totals <= 0.0028/0.0042/0.0056 bits (k = 2/3/4); acceptance 0.739/0.565/0.393; no hint-window term (`beta <= 120 << gamma2 = 95232`). Evidence `docs/audit/evidence/k16-gb2-renyi.log` |
| G-B3' | Planted-P key indistinguishability for signing keys | **VACUOUS in v5** — there is no planted `P` (or `seed_P`) in any pk/sk/wire artifact. Historical v4-era reduction (K15e) to sparse-MQ/PoSSo + fixed-weight MLWE remains on record in `docs/15` and the k14 diagnostics |
| G-B4 | Tightness / QROM lifting | Explicitly out of scope (unchanged) |
| G-B5 | Invertibility of `c - c'` in `R_q` for tau-sparse +-1 challenges; extraction exhaustive | **CLOSED (K16.5)** — forward-NTT survey of `c - c'` vs `X^256+1`: 113/137/107 hits in 2^22 trials at tau = 39/49/60 (2.55–3.27e-5 ~= 256/q = 2^-15.0; slot-0 hits consistent with 1/q). Carried as the explicit additive extractability-failure term in hop 3; a FIPS 204-style SelfTargetMSIS presentation would absorb it. Evidence `docs/audit/evidence/k16-gb5-invertibility.log` |
| G-B6' | No cross-protocol seam: same `s` in KEM and sig tracks | Joint KEM+sig security NOT claimed (unchanged stance). In the shipped v5 track the signature has its own `s` (independent `seed_S`), so there is no shared secret seam; the legacy toy-q API track still keys both from one `seed_S` and the API-switch decision is open. Documented caveat stays in README/docs/17 |

## What would close these

**G-A1** (KEM ciphertext spreadness): analysis task, open on the KEM
side — unaffected by v5. **G-A2/G-A3**: modeled with measured support in
docs/15, no project-specific research remains; unchanged. On the
signature side, every former gap row is now closed (P1 dissolved and
made vacuous; G-B1'/G-B2'/G-B5 closed in K16.5 with CBMC, exact
constants, and a measured survey; G-B3' vacuous; G-B4 out of scope by
policy) — the remaining signature-side obligations are the standard
reduction ingredients (search fixed-weight module-LWE hardness for `s`,
ROM forking, collision-resistance of the challenge hash) plus the
explicit ~=256/q extractability term stated in hop 3. These documents
stay honest sketches with explicit gap tables, but no gap in the
signature claim is a named open research assumption anymore.
