# Results: Decrypt-failure analysis

Correctness needs per-coefficient noise `< q/4 = 832`. Three evidence
lines: exact convolution, the K4 full-grid sweep that froze the wires, and
empirical trials. Reproduce: `python3 ref/failure_exact.py` (default
table), `python3 ref/failure_exact.py comp <wt> <du> <dv>` (frozen wires),
`make -C c trials`.

## Exact distributions (convolution à la FIPS 203)

| Model (wt = W_total of that set) | Per-KEM failure |
|----------------------------------|-----------------|
| Uncompressed wire (comp=0), wt 64–256 | 2^-910 … 2^-512 |
| RMD-Q-512 wire (du,dv)=(10,4), wt=256 | **2^-184.9** (frozen) |
| RMD-Q-768 wire (du,dv)=(12,3), wt=480 | **2^-192.7** (frozen) |
| RMD-Q-1024 wire (du,dv)=(12,4), wt=640 | **2^-205.3** (frozen) |

The K4 sweep (`docs/audit/evidence/k4-failure-sweep.log`) selected the
frozen wires as the smallest that clear the 2^-160 plan bar at every set.
Next-smaller candidates fail with margin lost: 512 (10,3) 2^-137.3,
768 (12,2) 2^-88.3, 1024 (12,3) 2^-152.6. Mid-weight (wt=192) rows from
the earlier pre-sweep parameterization are superseded by the sweep and
are not quoted as current.

All frozen numbers sit far under the 2^-138 ML-KEM bar. Method notes:
exact roundoff pmfs by enumerating all `q` inputs (no modeling of
compression noise); union bound over n (valid upper bound despite
cross-coeff correlation); sparse secrets taken at worst-case full weight
(conservative). An earlier loose bound (Hoeffding 2^-53) and a
pruning-massed variant were superseded — the exact numbers above are
current.

## Empirical trials (C harness, `c/trial_kem.c`)

| Batch | Trials | Failures | 95% CP upper |
|-------|--------|----------|--------------|
| Sparse, n=256 | 100,000 | 0 | ≈2^-15 |
| CBD, n=256 | 100,000 | 0 | ≈2^-15 |
| CBD + compressed (10,5) | 100,000 | 0 | ≈2^-15 |
| CBD + frozen (10,4) wire | 50,000 | 0 | ≈2^-14 |

The harness is k=2-shaped (from `kem256`); the k=3/4 wires rest on the
same exact convolution model. Trials catch systematic bugs (which would
show up fast); the analytic distributions carry the rate argument. Both
recorded honestly.

## Status

Exact analysis + frozen-wire sweep DONE; empirical trials cover the
frozen k=2 wire. Any parameter change: re-run the sweep and regenerate
the tables above.
