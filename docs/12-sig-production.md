# Production signature: v5 (shipped) — v4/v3 (broken, record) below

> **Status: v5 SHIPPED (K16, 2026-10-19).** v5 is the lattice-only
> ML-DSA-shaped scheme (the MQ leg is deleted): `q = 8380417`,
> `γ₁ = 2^17`, one mask per attempt, verifier range-checks `z` first,
> wire `(c̃, z, hints)`. Design + frozen contract:
> `docs/17-sig-v4-design.md` §13. Implemented byte-exact in C + Python,
> KAT-pinned at k = 2/3/4 (`ref/rmdq_sig5.py`, `c/sig5.c`,
> `tests/kat_sig5_*.json`), CBMC serializer-canonicality harnesses
> (`c/cbmc_sig5.c`), and the P0/P0.2-shape forgery is rejected in CI
> (`attack/forge_sig5.py`, `tests/test_forge_rejected5.py`). Sizes:
> wire **1186 / 1762 / 2338 B** (nh = 0; +3 B at nh = 1) ≈
> **0.49× / 0.53× / 0.51×** ML-DSA-44/65/87; `pk`
> 1552 / 2320 / 3088 B; `sk` 4624 / 6928 / 9232 B. Signature-side proof
> gaps all closed (K16.5): Rényi ≤ 0.0028/0.0042/0.0056 bits, implicit
> ~=256/q extraction term stated (`docs/14-proof-sketches.md` §B).
>
> **v4 (below the status block) is BROKEN AS SHIPPED (P0.2,
> 2026-10-19) and is kept as the redesign record.** Its shared-mask dual
> opening leaked `s` from ONE signature (`z_mq − z_lat =
> (c_scalar − c)·s` exactly; plus the transmitted polar opening
> `h = B(s, z_mq)`), recovered by `attack/extract_sig4.py`; finding
> `docs/audit/P0.2-signature-key-recovery.md`. v4 KATs/serializer stay
> as regression material.
>
> **v3 (below) is BROKEN AS SPECIFIED (P0, 2026-10-17) and is kept as
> the redesign record.** v3 verification has no response-norm bound on
> (z_lat, z_mq, h) and is existentially forgeable with public data only;
> accepted by both implementations (`attack/forge_sig.py`,
> `attack/forge_sig_c.c`; finding:
> `docs/audit/P0-signature-forgery.md`). KATs stay as regression
> material.
>
> Status before P0: MECHANISM DONE (Python + C byte-exact KATs at all
> three sets), proof sketch queued (plan M4). Implementation:
> `ref/rmdq_sig_prod.py`, C port `c/sig_prod.c`. v3 (hints) was the wire
> format; v2 lines below marked where superseded.

## Mechanism

Fiat-Shamir Sigma protocol with dual opening, one transcript:

1. `mu = H(pk_hash, msg)` (domain `sig-mu`); mask seed = `mu` (deterministic)
   or `H(mu, rnd)` (hedged). Masking `y` UNIFORM mod q per coefficient
   (2 bytes/coeff mod q; residual mod-bias ≤ 1.2% relative, documented in
   `_mask_vec` — ZK needs only that the shift hides `s`).
2. Commitments `w = A*y`, `py = P(y)`.
3. Challenge `c = H(mu, w, py)` (domain `sig-cpoly-hash`): sparse poly,
   τ distinct ±1 positions via `sample_poly_challenge`; plus scalar
   `c_scalar ∈ {1,2}` bound to the same seed (auxiliary MQ binding).
4. Responses `z_lat = y + c*s`, `z_mq = y + c_scalar*s`,
   `h = linear_opening(P, y, s)`.
5. Wire: `(w, py, c_poly, c_scalar, z_lat, z_mq, h)`.

Verification: recompute `w' = A*z_lat - c*b`, recover `w1` via hints,
re-derive `c` from `(mu, w1, py')` and compare; recompute `py'` exactly and
check the MQ identity through it. No rounding games, no aborts.

## v3: hints (current wire)

The lattice commitment `w` (k*n full coefficients) is replaced by high
bits `w1` (D=10, 2 bits/coeff) plus signed hints. The signer knows `e`
(`sk` carries it), computes `ce = c*e` exactly, and emits per-coefficient
steps in {-1,0,+1} from `high(w-ce)` back to `high(w)` mod 4. Positions
strictly increasing (canonical; verifier rejects otherwise). The verifier
recovers `w1` exactly and feeds it to challenge re-derivation.

Why signed: an unsigned step confuses 0→3 wraps with plain crossings;
signed mod-4 recovery is exact in both directions. Why exact: hints derive
from the true transcript (no Dilithium-style boundary retries, zero
aborts). Measured hint rates ~1% (ce is typically tiny: max 27-36 vs slack
312), so hints cost ~5-11 entries, not the hundreds a worst-case bound
suggests. The per-signature slack check is retired (nothing to compare `w`
against); the `ce` bound moves to parameter analysis where the extractor
argument carries it (two transcripts sharing `(w1, py)` give a noisy
relation with noise < 2^D + 2*tau < q/2).

## Parameters and measured analysis (v3 wire)

| set | τ | challenge space (bits) | hints (KAT) | wire |
|-----|---|------------------------|-------------|------|
| 512 | 39 | ~198 | 5 | 1727 B projected; 2158 B shipped C (ML-DSA-44: 2420) |
| 768 | 49 | ~228 | 6 | 2573 B projected; 3208 B shipped C (ML-DSA-65: 3309) |
| 1024 | 60 | ~260 | 12 | 3429 B projected; 4275 B shipped C (ML-DSA-87: 4627) |

Ahead of ML-DSA at every level: -262 / -101 / -352 B as shipped in C
(projected trims -693 / -736 / -1198 B under 2-bit w1 packing). Falcon-class
sizes (~666 B) remain structurally out of reach (uniform responses are
incompressible; the single-opening merger is blocked by the linear-term
defect) -- recorded, not hidden.

## Why uniform masking (not Dilithium-style abort sampling)

With q = 3329 no γ₁ ≫ β fits: any "small" masking range would be the whole
ring. Uniform masking is the correct regime: `z` is a one-time pad (perfect
ZK), signing never aborts, and determinism comes free. The cost: responses
are full-size (no shortness), so unforgeability rests on challenge space +
binding, formalized below. Rounded-commitment compression (send rounded w)
is future work, NOT silently assumed.

## Parameters and measured analysis

| set | τ | challenge space (bits) | slack 8τ | measured max ‖c·e‖ | margin |
|-----|---|------------------------|----------|--------------------|--------|
| 512 | 39 | ~198 | 312 | 36 (k=2 trial) | 8.7× |
| 768 | 49 | ~228 | 392 | analysis: ≤ 2τ = 98 | 4× |
| 1024 | 60 | ~260 | 480 | analysis: ≤ 2τ = 120 | 4× |

`‖c·e‖∞ ≤ 2τ` is deterministic (τ products of ±1·[−2,2]); the k=2 trial
measures 36. Slack 8τ keeps ≥4× margin everywhere. Challenge spaces use
Dilithium's tier values (39/49/60); post-quantum bits ≈ half the table
(99/114/130) — adequate for Categories I/III/V with the MQ leg on top
(dual-binding means forgery must satisfy BOTH legs per transcript).

Wire sizes (12-bit packing, measured by `sig_size_bytes`): 512 ≈ 2360 B
(`py` trimmed from the wire 2026-10-16: verifier recomputes `py'` exactly
and feeds it to challenge re-derivation; C proves the trim by deriving
from `py'` and checking `py' == py` against the KAT);
768/1024 scale ~1.5×/2× (signature size is the second open improvement
after KEM ct, recorded in the plan scoreboard).

## Soundness basis (proof sketch queued)

Sigma-protocol special soundness: two transcripts sharing `(w, py)` with
`c ≠ c'` give `A(z−z') − (c−c')b = c'e − ce` (small) → noisy linear
relation → lattice leg; the MQ leg binds the same transcript via the exact
identity. FS in the ROM lifts this to unforgeability; the MQ dual opening
raises the bar per transcript (joint assumption). Hedged mode adds no
assumptions (rnd only rerandomizes the mask).

## Open items (M4) — v3-era, superseded by v4

The v3 C port, KATs, and CBMC below were completed; the formal proof
sketch landed as `docs/14` §B (v4 re-derivation; P1 dissolved K15e). v4's
remaining analysis items (G-B2' Rényi constants) live in `docs/14` §B and
`docs/17` §9. Historical v3 list: C port with byte-exact KATs
(`kat_sigprod_*.json` ready), CBMC on the new code, formal proof sketch,
rounded-commitment compression study, rejection-rate... none (zero
aborts by design) — instead: masking-bias formalization, side-channel
review of `_mask_vec` mod-q reduction in C.
