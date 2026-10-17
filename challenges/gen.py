"""Generate the public RMD-Q challenge instances (P4).

MAINTAINER TOOL. The public A/P seeds and the equations are published in
the JSONs, but the solution-side seeds derive from a secret salt that is
NOT in this repository (env RMDQ_CHAL_SALT or untracked file
.challenge-salt; see .gitignore). Without the salt the answers cannot be
regenerated from this script; solvers work from the published JSONs.

Two tracks per level (L1..L4 = N in 32/48/64/96, q=3329, sparse eta=2,
w=N/2):

  lattice-<L>.json : recover s from (A, b = A s + e), e sparse bag
                     values in {-2..2}, A a single negacyclic ring element.
  mq-<L>.json      : find the sparse vanishing point x of the planted
                     homogeneous-quadratic system P (t=8 eqs, m=12 terms,
                     prod shape). x has the same sparse class.

Solutions are NOT written; only sha256(pack2(s)) is published. With the
salt present, regeneration is byte-identical (deterministic).

Run: RMDQ_CHAL_SALT=<hex> python3 challenges/gen.py
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ref"))
from rmdq_toy import Params, keygen, flatten  # noqa: E402
from rmdq_planted import plant_mq  # noqa: E402

Q = 3329
LEVELS = [("L1", 32), ("L2", 48), ("L3", 64), ("L4", 96)]


def load_salt():
    salt = os.environ.get("RMDQ_CHAL_SALT")
    if not salt and os.path.exists(os.path.join(HERE, "..", ".challenge-salt")):
        salt = open(os.path.join(HERE, "..", ".challenge-salt")).read().strip()
    if not salt or len(salt) < 16:
        sys.exit("set RMDQ_CHAL_SALT (or .challenge-salt) to the maintainer "
                 "salt first; published instances are already in "
                 "challenges/*.json")
    return salt


SALT = None


def pack2(vals):
    out = bytearray()
    for v in vals:
        v %= Q
        out += bytes((v & 0xFF, v >> 8))
    return bytes(out)


def sol_hash(s_flat):
    return hashlib.sha256(pack2(s_flat)).hexdigest()


def lattice_instance(tag, N):
    p = Params(n=N, q=Q, k=1, eta=2, w=N // 2, eta_e=2, t=0, m=0)
    seed_A = f"RMDQ-CHAL-{tag}-A".encode()
    seed_P = f"RMDQ-CHAL-{tag}-P".encode()
    seed_s = f"{SALT}-{tag}-S".encode()
    kg = keygen(p, seed_A, seed_P, seed_s)
    s = flatten(kg["s"])
    obj = {
        "track": "lattice", "level": tag, "n": N, "q": Q, "k": 1,
        "eta": 2, "w": N // 2, "eta_e": 2,
        "seeds": {"A": seed_A.decode(), "P": seed_P.decode()},
        "A": [x % Q for x in kg["A"][0][0]],  # single ring element (k=1)
        "b": [x % Q for x in flatten(kg["b"])],
        "solution_note": ("s: single ring element, coeffs in {-2..2}, "
                          "support <= w; b = A*s + e with negacyclic "
                          "convolution and e in {-2..2}"),
        "solution_sha256": sol_hash(s),
    }
    return obj, sol_hash(s)


def mq_instance(tag, N):
    p = Params(n=N, q=Q, k=1, eta=2, w=N // 2, eta_e=2, t=0, m=0)
    seed_s = f"{SALT}-{tag}-MQ-S".encode()
    kg = keygen(p, f"RMDQ-CHAL-{tag}-MQ-A".encode(),
                f"RMDQ-CHAL-{tag}-MQ-P".encode(), seed_s)
    s = flatten(kg["s"])
    eqs, meta = plant_mq(f"{SALT}-{tag}-MQ-EQS".encode(), s, 8, 12, Q)
    obj = {
        "track": "mq", "level": tag, "n": N, "q": Q, "t": 8, "m": 12,
        "eqs": [[[int(c), int(i), int(j)] for (c, i, j) in eq]
                for eq in eqs],
        "solution_note": "x: poly in {-2..2}, support <= n/2, P(x)=0",
        "solution_sha256": sol_hash(s),
    }
    return obj, sol_hash(s)


def main():
    global SALT
    SALT = load_salt()
    rows = []
    for tag, N in LEVELS:
        lat, h1 = lattice_instance(tag, N)
        mq, h2 = mq_instance(tag, N)
        with open(os.path.join(HERE, f"lattice-{tag}.json"), "w") as f:
            json.dump(lat, f, indent=1)
            f.write("\n")
        with open(os.path.join(HERE, f"mq-{tag}.json"), "w") as f:
            json.dump(mq, f, indent=1)
            f.write("\n")
        rows.append((tag, N, h1, h2))
        print(f"{tag}: lattice-{tag}.json + mq-{tag}.json written")
    readme = os.path.join(HERE, "README.md")
    with open(readme, "w") as f:
        f.write(README_TEMPLATE.format(
            rows="\n".join(
                f"| {t} | {N} | `lattice-{t}.json` | `{h1}` | "
                f"`mq-{t}.json` | `{h2}` |"
                for t, N, h1, h2 in rows)))
    print(f"challenges/README.md written ({len(rows)} levels)")


README_TEMPLATE = """# RMD-Q public challenges

Goal: break the shipped assumption at increasing sizes. Two tracks per
level, matching the repo's monster: lattice = recover the sparse secret
`s` from `(A, b = A*s + e)` (negacyclic convolution; `A` is one ring
element); mq = find the sparse vanishing point of the
planted homogeneous-quadratic system `P` (prod shape: 8 equations,
12 terms). The published parts fully specify each instance; solution-side
seeds derive from a maintainer salt that is **not** in this repository,
so answers cannot be regenerated from the public code.

Answers are not stored; each instance publishes only
`sha256(pack2(solution))`. Verify a claimed solution with:

    python3 challenges/verify.py challenges/lattice-L1.json solution.json
    python3 challenges/verify.py challenges/mq-L1.json solution.json

(solution.json: {{"s": [coeffs...]}} or {{"x": [coeffs...]}} with coeffs
mod q.) The script checks class membership (values in {{-2..2}}, support
bound), the defining property (A*s+e=b with e in class / P(x)=0), and the
published hash.

| Level | N | Lattice | sha256 | MQ | sha256 |
|-------|---|---------|--------|----|--------|
{rows}

Expected difficulty: L1/L2 are within reach of the repository's own
tooling (`ref/break_*.py`) and are warm-ups; L3/L4 are designed to
resist included budgets and scale toward the production parameter class.
Attack scripts are in `attack/` and `ref/`; if the assumption falls, we
want to know first. Bounty: maintainers' call (PENDING at v0.1 tag).

Maintainer regeneration: `RMDQ_CHAL_SALT=<salt> python3 challenges/gen.py`
(byte-identical rebuild of instances and hashes).
"""


if __name__ == "__main__":
    main()
