# 15 — Joint hardness (P1): what the MQ leg actually contributes

Status: **analysis finding** (P1 of the discovery worklist; P1 itself
was dissolved in K15e — the MQ leg carries no soundness, see
`docs/14-proof-sketches.md` §B — and the leg was then deleted in the
shipped v5 after P0.2, K16; this document is the accounting behind
that). Reproduce:
`python3 ref/joint_hardness.py` (exact counting), `--toy` for the
enumeration calibration. No claims beyond the accounting below.

## The question

The RMD-Q pitch is that breaking an instance needs *both* a lattice
attack *and* an MQ solver ("joint hardness", inequality (2)). P1 asks:
quantify how many sparse-short solutions `A s' + e' = b` has in the
shipped classes, model `P(s')=0` as side information, and restate the
assumption honestly.

## Code facts that decide most of it

1. **The KEM has no MQ system at all.** `tests/test_kem256.py` and
   `ref/kat_kem256_gen.py` use `t=0, m=0`, and `c/rmdq_api.c`
   `rmdq_kem_keygen` carries the comment "t=0: no MQ loop, matches
   KATs". No `P` is generated, planted, or used anywhere in the KEM
   path; `seed_P` stays in the Python dict as a vestige. The KEM is
   plain **fixed-weight-secret MLWE** (`b = A s + e`).
2. **The signature's MQ leg constrains nothing for forgeries (v3).**
   P0 showed that in v3 the signing/verification path never checks any
   MQ relation (the verifier *derives* `py'` instead of comparing
   `P(z_mq')`), so the planted `P` was not load-bearing for
   unforgeability either. The v4 redesign made the MQ binding exact per
   transcript, but what the planted `P` bought unforgeability-wise was
   nothing (the MQ response map is onto — K15e: "P1" dissolved, not
   assumed), and P0.2 then showed the v4 leg leaked `s` from one
   signature outright. The shipped **v5 deletes the MQ leg and `P`
   entirely** (docs/17 §13), so the "joint" question is moot in shipped
   code, not merely unclaimed. This document is about the "joint
   hardness" claim as stated in the earlier papers and does not claim
   it.

## Exact accounting (`ref/joint_hardness.py`)

Classes are the shipped distributions: secret = per poly a uniform
`w`-subset of positions with values from the shipped law
`v = (b mod (2 eta + 1)) - eta` over i.i.d. bytes `b` (K15; for eta=2:
counts 52/51/51/51/51 on `{-2..2}`, `E v = -2/256` -- a public,
subtractable mean -- and `E v^2 = 514/256`; exact moments pinned in
`tests/test_estimator_pins.py`); distinct-vector count
`sum_{t<=w} C(n,t) (2 eta)^t` (support-based, unchanged by the value
bias); error = sparse weight-`n` per poly, values `{-2..2}`.

Modulo-bias note (closed, K15): a fixed-schedule sampler consuming
i.i.d. bytes cannot be exactly uniform over an odd alphabet
(`2^k mod (2 eta + 1) != 0` for `eta >= 1`), so the shipped value
distribution is the modulo one and the security model must use it. The
model was switched from the idealization "values uniform in
`{-eta..eta}`" to the exact law in `ref/hybrid_attack.py`,
`ref/joint_hybrid.py`, `ref/estimate_security.py` (centered second
moment; optimal nonzero value-guess factor 205/52 at eta=2 inside the
hybrid Trials). The pinned outputs do not move: hybrid optima stay
`g=0` with classical costs 2^115 / 2^207 / 2^304
(`tests/test_estimator_pins.py`, now gated by `run_all.sh`).

| Set | log2 S | log2 E | log2 q^(kn) | E[#solutions in class] | with P filter |
|-----|--------|--------|-------------|------------------------|---------------|
| RMD-Q-512  | 1016.2 | 1188.8 | 5990.8  | 2^-3786 | 2^-3880 (P: 8 eqs, 512 unknowns) |
| RMD-Q-768  | 1682.4 | 1783.2 | 8986.3  | 2^-5521 | 2^-5638 (10 eqs, 768 unknowns) |
| RMD-Q-1024 | 2446.3 | 2377.7 | 11981.7 | 2^-7361 | 2^-7501 (12 eqs, 1024 unknowns) |

For a random instance of each set, the expected number of *alternative*
in-class solutions is `2^-3786 / 2^-5521 / 2^-7361`: `(A, b)` pins the
secret to an information-theoretically unique solution with thousands of
bits to spare. The planted constraint `P(s')=0` is redundant as a
filter: it removes multiplicity the attacker could never have enumerated
in the first place.

Toy calibration (`--toy`, n=16 q=17 k=1 w=4 eta=1 t=2, full
enumeration with deduplication): exactly **1** distinct in-class
solution, the true `s`; with/without the `P` filter the count is
identical (1). This is the honest end-to-end sanity check at a scale
where enumeration is exhaustive.

## Why "joint hardness" as stated cannot hold

- `P` alone is `t` quadratic equations in `kn` unknowns — solution
  variety of dimension 504/758/1012 before any lattice condition; it is
  nowhere near an equality constraint on the secret.
- Posed jointly, the lattice condition already selects a single point;
  adding `P` can at most remove 0 candidates. The claimed inequality
  `Adv <= min(Adv_MLWE, Adv_MQ)` is not what the construction delivers;
  the delivered object is **fixed-weight-secret MLWE with an auxiliary
  planted constraint** that neither adds nor removes attack surface.
- The measured dual-BKZ numbers (docs/results/security-estimates.md) are
  therefore the security story, and the fixed-weight secret is the only
  non-standard ingredient (documented variant, density 0.5-0.625 — the
  "sparse" name is historical; there is no density penalty to exploit:
  hybrid guessing optimum is g=0, tests/test_hybrid.py).

## Honest restatement (for spec/papers)

> The RMD-Q KEM is Module-LWE over R_q with a fixed-weight secret
> distribution and small uniform error. `(A, b)` determines the secret
> uniquely with ~3.8-7.4 *thousand* bits of slack. The planted quadratic
> system exists only in the v4 record (exact binding per transcript,
> response map onto — K15e, `docs/14` §B); the shipped v5 signature has
> no `P` at all, so it is not claimed to multiply hardness anywhere in
> the shipped system and no hardness assumption about it is needed.
> Lattice estimates are the binding ones, corrected for the measured
> model deviations (see docs/results/security-estimates.md).

## Artifacts updated with this finding

- `ref/joint_hardness.py` — exact counting + toy calibration (this doc).
- `spec/06-security.md` — claim list C5/N7 corrected; N8 added.
- `docs/results/security-estimates.md` — joint section rewritten;
  N=1024 deviations added (P2).
- `paper/sec-analysis.tex` — one-sentence honesty note at the claimed
  inequality.
- `README.md` — verification-story wording (P2 batch).
