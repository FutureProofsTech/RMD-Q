# 05 — Signature (Fiat-Shamir v1 toy baseline; v4 shipped)

> **STATUS (2026-10-18): v4 SHIPPED (v0.4.0); v3 BROKEN (P0), record.**
> The v3 track (t/m per set 8/12, 10/12, 12/16; signed-hint wire; shipped C
> serializer) was found existentially forgeable with public data only — v3
> verification has no response-norm bound
> (`docs/audit/P0-signature-forgery.md`, confirmed on Python and C). It is
> retained as the regression corpus. The v4 redesign (large-q dual
> opening, verifier range-checks first; `docs/17-sig-v4-design.md`) is
> implemented in `ref/rmdq_sig4.py` + `c/sig4.c` and documented in the
> yellowpaper §Signatures v4. This document records the v1 toy mechanism
> the v3 design builds on. Do not implement v1/v3.

The mechanism as built (n=16 KATs; n=256 Python roundtrip), with its
limitations, so the redesign has a reviewed baseline:

## Mechanism (v1 dual opening)

Same keypair shape as KEM (shared `s`, `P`). To sign `msg`:
1. `mu = BLAKE3-XOF(0x02||"sig-mu"||pk_hash||msg)`.
2. Loop: sample masking `y` (dense uniform `[-gamma,gamma]`, fixed-shape);
   `w = A*y`, `py = P(y)`;
   `c_poly` = sparse weight-tau challenge from `BLAKE3-XOF(mu||w||py)`,
   `c_scalar` bound to the same hash (toy: `{1,2}` scalar);
   `z_lat = y + c_poly*s`, `z_mq = y + c_scalar*s`;
   `h` = bilinear opening with `P(z_mq) = py + c_scalar*h`;
   rejection on bounds; output `(c_*, z_*, h, w, py)`.
3. Verify: recompute `mu`, challenge binding, `w' = A*z_lat - c_poly*b`
   within slack of `w`, and `P(z_mq) == py + c_scalar*h`.

## Load-bearing restriction (found by testing)

`P` MUST be homogeneous-quadratic. With linear parts the opening identity
gains a `c^2*P_quad(s)` defect term and verification fails in general; toy
sparsity masked this (both parts vanished independently by luck). Enforced:
`expand_mq`/planting emit quad-only; opening asserts `vj != -1`.
Homogenization for affine use-cases (dummy `x_0=1`) is future work.

## Explicitly unspecified in v0.1 (all later superseded by v3)

Prod challenge sets with size analysis, signature wire sizes,
hedged-vs-deterministic policy, rejection-rate analysis, C at n=256, and
zero-knowledge sketches all landed with the v3 track (t/m 8/12, 10/12,
12/16; wire then 2158/3208/4275 B; docs/14 and paper §proofs) — v3 is
broken per the P0 banner above and kept as the regression record; v4
(v0.4.0) bounded the responses but its dual opening leaked `s` from one
signature (P0.2,
`docs/audit/P0.2-signature-key-recovery.md`) and is kept as a record
too. The shipped **v5** deletes the MQ leg (lattice-only ML-DSA shape,
`docs/17` §13): wire **1186/1762/2338 B**, KAT-pinned byte-exact in
C+Python, CBMC-canonical, forgery rejected in CI. Its wire is
`c̃(32) || z(k·576) || u16le(nh) || nh·u16le(pos) || ceil(nh/8)`;
the unused high bits of the final hint-sign byte MUST be zero, and the
v5 verifier rejects nonzero padding (K20 canonicality fix).

## KAT references

- `tests/kat_sigv1_16.json` — full v1 vector incl. masking-`y` recompute
  (`c/sig_v1` byte-exact). `tests/test_sig256.py` — n=256 planted roundtrip
  (nightly, ~10 min).
