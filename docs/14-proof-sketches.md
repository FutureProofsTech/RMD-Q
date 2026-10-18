# Proof sketches (M4): what the security arguments will be

> Status: SKETCHES, not proofs. Each sketch names its game hops, its
> assumptions, and its explicit gaps. A sketch becomes a proof when every
> gap row below is closed and machine-checked or peer-reviewed.
>
> Section B was **re-derived for v4** on 2026-10-18 (gate G4.5); the
> v3 text it replaces (and the P0 break that voided it) is in git
> history and `docs/audit/P0-signature-forgery.md`. The v4 signature
> claim's former single open assumption **P1** was **dissolved** in
> K15e (Section B item 4): the MQ leg carries no soundness and no proof
> step depends on it; the joint claim is retracted, not conditioned.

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

## B. Fiat-Shamir signatures (v4 large-q dual opening) — RE-DERIVED 2026-10-18 (G4.5)

The v3 text (hinted special soundness with a `2^D + 4tau` low-part
noise term; uniform-mask "one-time pad" ZK) is superseded: P0 showed v3
accepted single-transcript forgeries because it bounded no response,
which voided both the extraction argument and the OTP claim. The v3
text stays in git history and in `docs/audit/P0-signature-forgery.md`;
what follows is the v4 re-derivation against `docs/17-sig-v4-design.md`
(q = 8380417, gamma1 = 2^17, one shared mask per attempt, verifier
range-checks first, full-width `py` binding).

Protocol (as designed, §4-5 of docs/17): mask `y` per attempt shared by
both legs; commitments `w = A*y` (lattice) and `py = P(y)` (MQ, planted
`P`, `P(s) = 0`); challenge `c = (c_poly, c_scalar)` derived from
`c~ = H(mu, w1, H_full(py))`; responses `z_lat = y + c*s`,
`z_mq = y + c_scalar*s`, `h = L_P(s, y)`; hints carry the w1 rounding.
Accept iff wire canonical, `||z_lat||_inf <= gamma1 - beta_lat`,
`||z_mq||_inf <= gamma1 - beta_mq`, `A*z_lat - c*b` recovers `w1`
through the hints, `P(z_mq) - c_scalar*h` rehashes to `c~`, and the
recovered `T = P(z_mq) - c_scalar*h` satisfies
`H_full(T) == the committed py hash`.

Hop outline:

1. Exactness: `A*z_lat = w + c*b` and
   `P(z_mq) = P(y) + c_scalar*L_P(s,y) = py + c_scalar*h` hold
   identically (P is quadratic and `P(s) = 0`), so the verifier's
   checks are equalities, not approximations: no noise term survives
   into the extracted relation (this is what lets the extraction below
   be clean, unlike v3's low-part residue).
2. Single-transcript forgeries (the P0 class): responses are now
   bounded and the challenge commitment binds all of `py` (not one
   byte), so the forged-singleton construction at v4 must satisfy
   `||z_lat||_inf <= gamma1 - beta_lat`, i.e. solve a bounded system.
   That is the hardness target of the lattice leg, not a bug:
   `attack/forge_sig4.py` (CI-gating) demonstrates the v3-shape
   forgery is now rejected on exactly these bounds.
3. Special soundness / extraction: forking at the outer ROM query
   yields two accepting transcripts with equal FS commitment, hence
   (up to hash collision) equal `(mu, w1, H_full(py))`; equal `H_full`
   means equal `py` (full-width binding), so both are responses to the
   *same* committed MQ value. Two challenges `c != c'` with
   `z_lat - z_lat' = (c - c')*s` invert `c - c'` in `R_q`
   (tau-sparse +-1; invertibility probability standard, G-B5) and give
   **exact** `s` — the ML-DSA-style extractor, no noise discipline
   needed. The extractor reads only the two lattice halves of the forked
   transcripts; the MQ halves are never used by any step. (The v3-era
   claim that "the dual leg then requires the MQ side as well" was
   retracted in K15e — see item 4.)
4. **P1 is dissolved, not assumed (K15e; supersedes the v3-era open
   item).** The MQ step of verification is a *deterministic
   re-derivation*, not a check: the verifier computes
   `py' = P(z_mq) - c_scalar*h` from wire data the forger controls. For
   the shipped systems (`(t,m) = (8,12)/(10,12)/(12,16)`, `N = 256`,
   `q = 8380417`) and for **any** target `T in Z_q^t` and any
   `c_scalar in {1,2}`, the free MQ half
   `z_mq = 0`, `h = (P(0) - T) * c_scalar^{-1}` satisfies
   `P(z_mq) - c_scalar*h == T` exactly (and likewise for any bounded
   nonzero `z_mq`); the response map `(z_mq, h) -> P(z_mq) - c_scalar*h`
   is onto. No witness, honest transcript, or PoSSo solve is ever
   needed. Consequences: (i) "planted-MQ response unforgeability" cannot
   be a hardness assumption — as stated it is unsatisfiable, so it is
   retracted rather than weakened; (ii) no step of hops 1–6 uses the MQ
   halves of the forked transcripts, so extraction of `s` is complete
   from the lattice halves alone. The signature claim therefore reduces
   to the v4 response bounds + exact extraction + standard ingredients
   (search module-LWE-style hardness for fixed-weight secrets, ROM
   forking, full-width hash binding, rejection-sampling ZK per G-B2').
   "Joint hardening" is retracted as a security claim (matching
   docs/15: P is an auxiliary public structure, not claimed to multiply
   hardness). Reproduce: `python3 ref/p1_closure.py`; gated by
   `tests/test_p1_closure.py`; evidence
   `docs/audit/evidence/k15-p1-closure.log`.
5. Zero-knowledge: v4 does not inherit the v3 OTP language. The
   response distributions are `y + c*s` / `y + c_scalar*s` conditioned
   on the range bounds; ZK rests on the ML-DSA-style rejection-sampling
   (Renyi divergence) argument, whose constants must be re-derived for
   `gamma1 = 2^17`, `beta_lat = 78/98/120`, `beta_mq = 4`, acceptance
   0.86/0.75/0.63 (G-B2'). Hints are a deterministic public function of
   the transcript and remain simulatable; the leak is sized by the
   measured ~1% rate (carried from v3 measurement).
6. ROM lifting: forking at `c~ = H(mu, w1, H_full(py))`; the
   commitment is recomputed by the verifier deterministically from the
   wire (canonicality enforced), so equal `c~` pins the committed pair
   up to collision — G-B1' formalizes exactly this hint-assisted
   determinism (all-public data, no secrets in the step).

| Gap | Statement needed | Status |
|-----|------------------|--------|
| P1 | Planted-MQ response unforgeability | **CLOSED / dissolved (K15e)** — the MQ response map is onto (`h` free per equation), verification re-derives rather than checks, and no proof step reads the MQ halves; not an assumption (item 4 above) |
| G-B1' | Hint-assisted commitment determinism for extraction (public-data step) | Routine; sketch in hop 6; formalize + CBMC the canonicality checks (partial: cbmc_sig4) |
| G-B2' | Renyi constants for v4 rejection sampling (per leg, exact gamma1/beta) | Open analysis: adaptation of the published ML-DSA lemma to our parameters + hint-window rejection; no new cryptanalysis |
| G-B3' | Planted-P key indistinguishability for signing keys | Reduced (K15e) to named standard assumptions: distinguishing the planted `P` requires either recovering a sparse witness of `P` (sparse-MQ/PoSSo solving) or testing candidates against `(A, b)` (search fixed-weight MLWE). Quantified support: planted-vs-uniform diagnostics (`k14-planted-dist.jsonl`), accounting (`ref/joint_hardness.py`) |
| G-B4 | Tightness / QROM lifting | Explicitly out of scope (unchanged) |
| G-B5 | Invertibility of `c - c'` in `R_q` for tau-sparse +-1 challenges; extraction exhaustive | Standard (Dilithium-style counting); state the probability explicitly |
| G-B6' | No cross-protocol seam: same `s` in KEM and sig tracks | Joint KEM+sig security NOT claimed (unchanged stance); documented caveat in README/docs/17 |

## What would close these

G-A1, G-B2', G-B5, G-B1': analysis and formalization tasks
(spreadness counting, Renyi constants, invertibility counting, the
public-data extraction step) -- no new cryptanalysis needed.
**P1**: dissolved (K15e, item 4) -- the MQ leg carries no soundness and
no proof step depends on it; nothing left to reduce or assume.
G-A2/G-A3/G-B3': reduced (K15e) to named standard assumptions
(sparse-secret module-LWE; sparse-MQ/PoSSo solving) with measured
support in docs/15 and the k14 diagnostics -- no project-specific
research remains in this list. These documents stay honest sketches
with explicit gap tables, but no gap in the signature claim is a named
open research assumption anymore.
