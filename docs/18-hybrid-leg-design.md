# 18 — Hybrid hiding leg (K17): design memo — NOT APPROVED, no implementation

> Mandate (reviewer, 2026-10-19): "make the hybrid leg randomized and put
> security on top — security should come from the unknown, not from
> blocking (rejection)." This memo maps what that means mechanistically,
> states two lemmas that constrain every such design, lists the concrete
> candidates, and defines the kill-tests a candidate must pass before any
> code is written. **No candidate in this memo is claimed secure.**

## 1. Hard constraints carried from our own findings

Every future leg must satisfy all four; each one killed a previous leg:

- **R1 (check, don't derive — P0).** The verifier must *check* committed
  relations, never re-derive an attacker-chosen value. v3 derived `py'`,
  so any wire data compiled into a forgery.
- **R2 (no cancelable shared randomness — P0.2a).** Two transmitted
  quantities that share a mask and are affine in the secret under known
  public data leak `s` in ONE signature:
  `z_mq − z_lat = (c_scalar − c)s` (`attack/extract_sig4.py`).
  Rule: one mask, one transmitted image; independent masks otherwise.
- **R3 (no public-data affine openings — P0.2b).** A transmitted opening
  that is affine in `s` *after substituting the wire data* is
  recoverable. v4's `h = B(s, z_mq)` with `z_mq = y + c_scalar·s` gives
  `h = B(s, z_mq) − 2c_scalar·Q(s)` — affine in `s` once the single
  scalar evaluation `Q(s)` is treated as one auxiliary unknown; the
  observed 157/512 rank saturation after ~40 signatures is this channel.
- **R4 (decorative legs are dead weight — K15e).** A leg the verifier
  derives instead of checks adds no soundness; one that only re-encodes
  `P(s)=0` (as v4's did) is provably redundant.

## 2. Lemma H: public polynomial openings linearize (generalizes P0.2b)

**Setting.** The wire transmits an opening `h ∈ Z_q^{t·n}` together with
public data `W` (responses/challenges/commitments), where
`h = F(s, W)` and `F` is, for each coordinate, a known polynomial in `s`
of degree ≤ d with coefficients known from `W` (this is what "checkable
with public data" means: the honest verifier recomputes the same F).

**Claim (sketch).** Collecting signatures from `O(n^{d−1}/t)`
independent transcripts and treating every degree-≤(d−1) monomial
*value* `m_α(s)` as an auxiliary unknown yields a linear system whose
degree-1 rows contain the coefficients of `s` with full randomness from
fresh `W`. Gaussian elimination recovers `s` (subject to the usual
rank/conditioning conditions, empirically saturating in P0.2b at rank
157/512 for d = 2, ~43 signatures at t·n = 12·256 rows).

**Why.** Substituting the wire data into `F` never removes the fresh
mask randomness, but it makes every coefficient of every monomial
public; the only unknowns are `s` and the finitely many *fixed* scalar
evaluations `m_α(s)` that appear across all signatures with different
public weights (for d = 2 there is essentially one family — the
quadratic-form values; this is exactly P0.2b).

**Corollaries.**

- *Absorption.* Adding any **publicly computable** randomization to `h`
  (`h + r` with `r` transmitted, derived from hashes of public wire
  data, or otherwise known to the verifier) leaves Lemma H intact: the
  attacker subtracts/reroll the known part.
- *Blinding paradox.* Adding a **secret** randomization (`h' = h + r`,
  `r` hidden) makes the verifier unable to check the relation (it does
  not know `r`) — unless `r` is itself checked, which makes it public,
  which restores absorption. **Randomization therefore cannot fix a
  checked polynomial opening; it is absorbed by exactly the data the
  verifier needs.**

**Consequence for the mandate.** "Security from the unknown" for a
*checked* leg can only mean: the unknown part has cryptographic size.
For polynomial openings that forces degree `d` such that the
linearization unknown count `≈ n^{d−1}/(d−1)!` is cryptographically
large (d = 2: ~43 signatures; d = 3: ~2.7k signatures; d = 4: ~2.3×10^5;
d = 5: ~1.5×10^7 — before accounting for the attacker's ability to use
`P(s)=0` and sparsity/XL pruning, which only strengthens the attacker).

## 3. The other half: forgetting "blocking" does not remove bounds

v5's rejection sampling is not what hides `s` — the uniform mask does
that, exactly (v3's OTP argument was never the problem). Bounds exist
because:

1. **Extraction/special soundness** needs `z − z'` to invert
   `c − c'` cleanly (noiseless), which the bounded-response discipline
   makes exact;
2. **Unbounded** responses with a *recomputed* commitment (the v5
   fixed-point structure `c̃ = H(mu, pack(HighBits(Az − c·b)))`) lose
   their published soundness proof: the fork-extractor gets
   `z − z' ∈ (c−c')s + A^{-1}(c−c')e`-shaped slack, where `A^{-1}e` is
   not small. Removing bounds means replacing the textbook proof with a
   new hardness assumption — which must be named and measured, not
   asserted.

So "not blocking" is achievable only in two honest forms: (a) keep the
lattice bounds (they are one-time work per signature, not a security
mechanism to hide behind), or (b) move the security into a new, named
hard problem. There is no third option with a proof.

## 4. Candidate legs

| # | Construction | Verdict under R1–R4 + Lemma H |
|---|---|---|
| C1 | Independent masks for both legs, verifier **checks** `P(z_mq) − c_s·h == py` (py transmitted/hashed), bounded responses | R2 fixed, but R3 + Lemma H: the degree-2 opening linearizes (≈43 sigs). MQ leg decorative (R4). Equals v5 plus useless bytes. **Reject.** |
| C2 | v4 + randomized `h` (transmitted blind, hash-derived blind, or fresh-mask OTP) | Transmitted/hash-derived blind: absorbed (Lemma H corollary). Hidden blind: uncheckable (blinding paradox). **Reject.** |
| C3 | **Opening-degree wall**: planted homogeneous degree-`d` system (`d ≥ 4`, structured composition for cheap eval, `P_d(s)=0`), independent masks, opening = polar layers `h_1..h_{d−1}`, verifier checks `P_d(z_mq) − Σ c_s^j h_j == py` | Lemma H gives a linearization attack with `~n^{d−1}/t` signatures; for `d = 4` this is ~2×10^5 signatures *in the generic model* (attacker pruning via `P(s)=0`, sparsity, XL, and the planted structure must all be modeled). This is a **research line, not a design**: it becomes a candidate only after a concrete problem statement (what exactly the attacker must solve, and why it is hard) plus the KT battery. **Open — no claim.** |
| C4 | Keep v5 (lattice-only, ML-DSA shape) and reduce the hybrid question to an explicit research target | **Status quo; already shipped and gated.** |

## 5. Kill-test battery (any future candidate must pass all)

- **KT1 — linearization hunter.** Generalize `attack/extract_sig4.py`
  into a parametrized hunter: given a wire schema + spec, build the
  lemma-H auxiliary-unknown linear system from N simulated signatures,
  report rank/recovery. Must fail to recover `s` for N =
  2·(n^{d−1}/t) in the generic model (or the candidate must come with a
  model explaining why the rank stays deficient and an independent
  hardness target for the residual unknowns).
- **KT2 — fork extraction.** Explicitly run the special-soundness
  extractor on simulated forks; either it outputs `s` with the claimed
  slack, or the residual error must be named as a hard problem.
- **KT3 — programmable-FS game.** Attacker freely chooses all wire
  fields and computes `c̃` last; the scheme must reject (this is what
  killed v3 and what bounds/fixed-point structure handle in v5).
- **KT4 — the v5 gates unchanged.** No-leak schema asserts, byte-exact
  C↔Python KATs, CBMC canonicality, exact Rényi constants, forgery
  rejection in CI.
- **KT5 — no-rejection audit.** If rejection sampling is removed, the
  D2 slack issue (§3) must be addressed by a named hard problem with
  measured parameters; otherwise keep bounds.

## 6. Recommendation and open decision

Randomization alone cannot do what the mandate wants — §2's absorption
corollary and the blinding paradox are not implementation details, they
are why v3 and v4 leak: **the verifier's own data is the attacker's
linearization basis.** The only two scientifically honest exits:

- **Exit A (research, recommended for the mandate):** define C3's
  concrete hard problem (a SelfTarget-style evaluation problem for the
  degree-`d` planted system at a bounded hidden point), build the KT1
  hunter, and measure the linearization wall at `d = 4..6` in-model
  before writing any scheme code. If the model survives, C3 becomes a
  v6 design doc with gates; if not, we will have a second published
  negative result (the project's specialty).
- **Exit B (product):** keep v5, and spend the effort instead on the
  open product items (API switch, timing/footprint re-measurement,
  v0.5.0).

Reviewer decision requested before any implementation: **A or B** — and
if A, confirm the degree range and that a negative result is an
acceptable outcome (it is a publishable one).
