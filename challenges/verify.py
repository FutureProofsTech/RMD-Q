"""Verify a claimed solution against a challenge instance and its
published hash. Usage:

    python3 challenges/verify.py challenges/lattice-L1.json sol.json
    python3 challenges/verify.py challenges/mq-L1.json sol.json

sol.json: {"s": [coeffs]} (lattice) or {"x": [coeffs]} (mq), coeffs mod q.
Checks: class membership (values q-balanced in {-2..2}, support <= w/n/2),
defining property, published sha256. Prints ACCEPTED/REJECTED + reason.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def pack2(vals, q):
    out = bytearray()
    for v in vals:
        v %= q
        out += bytes((v & 0xFF, v >> 8))
    return bytes(out)


def balance(x, q):
    x %= q
    return x - q if x > q // 2 else x


def check_class(vec, q, support_bound, label):
    bal = [balance(x, q) for x in vec]
    if any(abs(v) > 2 for v in bal):
        return None, f"{label}: value outside {{-2..2}}"
    sup = sum(1 for v in bal if v != 0)
    if sup > support_bound:
        return None, f"{label}: support {sup} > {support_bound}"
    return bal, None


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    chal = json.load(open(sys.argv[1]))
    sol = json.load(open(sys.argv[2]))
    q = chal["q"]
    if chal["track"] == "lattice":
        vec = sol.get("s")
        key = "s"
        bound = chal["w"]
    else:
        vec = sol.get("x")
        key = "x"
        bound = chal["n"] // 2
    if vec is None or len(vec) != chal["n"]:
        print(f"REJECTED: expected '{key}' with {chal['n']} coeffs")
        return 1
    bal, err = check_class(vec, q, bound, key)
    if err:
        print(f"REJECTED: {err}")
        return 1
    h = hashlib.sha256(pack2(vec, q)).hexdigest()
    if h != chal["solution_sha256"]:
        print("REJECTED: hash mismatch (not the published solution)")
        return 1
    if chal["track"] == "lattice":
        A, b = chal["A"], chal["b"]
        n = chal["n"]
        c = [0] * n  # negacyclic product A * s
        for j in range(n):
            if not A[j]:
                continue
            for l in range(n):
                k = j + l
                sign = -1 if k >= n else 1
                c[k % n] += sign * A[j] * vec[l]
        e = [(b[i] - c[i]) % q for i in range(n)]
        be = [balance(x, q) for x in e]
        if any(abs(v) > 2 for v in be):
            print("REJECTED: residual e outside {-2..2} (false accept?)")
            return 1
    else:
        x = [(v % q) for v in vec]
        for eq in chal["eqs"]:
            val = sum(c * x[i] * x[j] for (c, i, j) in eq) % q
            if val != 0:
                print("REJECTED: P(x) != 0")
                return 1
    print(f"ACCEPTED: {chal['track']}-{chal['level']} solution verified "
          "(class + property + hash)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
