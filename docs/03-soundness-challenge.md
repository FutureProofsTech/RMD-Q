# SOUNDNESS + Challenge (v0 — read before use)

> **Status (2026-10-18):** every v0 gap below has since been addressed at
> production scale: BKZ/Gröbner calibration
> (`docs/results/cryptanalysis.md`), constant-time by default
> (`docs/results/constant-time.md`), formal core
> (`docs/results/formal-core.md`). The v0 text is retained where it still
> frames the assumptions; current trust state and open items:
> `docs/11-nist-grade-plan.md`, `docs/06-open-items.md`.

## What is proved vs assumed

* Proved (by execution): toy KeyGen outputs `P(s)=0`; toy encrypt/decrypt
  runs; TOY-16 breaks in 172 brute-force tries (`ref/break_toy.py`);
  estimator gives `17.2 bits` brute / `8.6` Grover for TOY-16 and a v0
  prod sketch of `708 bits` (current pinned estimates:
  `docs/results/security-estimates.md`).
* Assumed (NOT proved): Search-RMD-Q hardness for `n>=64`; Decision-RMD-Q
  pseudorandomness; FO/Fiat-Shamir sketches preserve IND-CCA2/SUF-CMA with
  the new `P` check; Grover-only quantum speedup; no structural trapdoor
  in sparse `P`.
* v0 gaps (addressed since): BKZ/Gröbner calibration → K6/K7 fpylll and
  msolve runs (`docs/results/cryptanalysis.md`); constant-time and
  side-channel → CT-by-default since K4.2
  (`docs/results/constant-time.md`); the `os.urandom` note stands for the
  Python prototype only (the C path is coins-explicit); no machine-checked
  reduction → proof sketches with explicit gap tables
  (`docs/14-proof-sketches.md`, paper §proofs) — these remain sketches,
  and that is stated as such.

## Challenge instances

* `TOY-16 (n=16,q=17,k=1)`: broken — 172 brute-force tries
  (`ref/break_toy.py`).
* `TOY-32 (n=32,q=97)`: broken — noiseless MITM 117 probes; full noisy
  MITM 23.35M checks in C (`docs/results/cryptanalysis.md`).
* `MID-64 (n=64,q=3329,k=2)`: retained calibration target; runs to date
  cover the production ring at k=2..4
  (`docs/results/cryptanalysis.md`). The public break-me instances L1–L4
  live in `challenges/` (`python3 challenges/verify.py`).

## Rules for next steps

1. Do not deploy. Do not claim category levels; this document is an
   attack/soundness record, not a deployment recommendation.
2. MID-64 stays a tripwire: if it falls far below the estimator's
   prediction, revise the problem before any further use.
3. Any tweak to `q,k,eta,w,t,m` requires re-running
   `test_toy.py + break_toy.py + attack_estimate.py` and the K4 failure
   sweep (`ref/failure_exact.py`).
4. This record makes no production security claim; the evidence and
   open gaps are published for independent evaluation.
