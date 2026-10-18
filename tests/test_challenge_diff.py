"""Differential test: C sigprod_sample_challenge vs Python, many seeds.
Builds c/chal_test (needs gcc + repo C sources) and compares full sparse
vectors. Covers tau=39 (prod) and small-tau edge shapes."""
import os
import subprocess
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))
from rmdq_sig_v1 import sample_poly_challenge

C = os.path.join(os.path.dirname(__file__), "..", "c")
BIN = "/tmp/chal_test"


def build():
    r = subprocess.run(
        ["gcc", "-std=c90", "-Wall", "-Wextra", "-O2", "-Werror",
         "-DSIGPROD_NO_MAIN", "-o", BIN, "chal_test.c", "rmdq_api.c",
         "rmdq.c", "ntt.c", "blake3.c", "chacha20.c", "-I."],
        cwd=C, capture_output=True, text=True)
    assert r.returncode == 0, f"chal_test build failed:\n{r.stderr}"


def c_challenge(seed: bytes, tau: int):
    r = subprocess.run([BIN, seed.hex(), str(tau)], capture_output=True, text=True)
    assert r.returncode == 0, f"chal_test failed: {r.stdout} {r.stderr}"
    c = [0] * 256
    for line in r.stdout.strip().split("\n"):
        if not line.strip():
            continue
        pos, sign = line.split(":")
        c[int(pos)] = int(sign)
    return c


def test_challenge_differential():
    build()
    n = 0
    for trial in range(300):
        seed = bytes([(trial * 37 + j * 101) & 0xFF for j in range(32)])
        for tau in (39, 2, 60):
            py = sample_poly_challenge(seed, 256, tau, 3329)
            cc = c_challenge(seed, tau)
            assert cc == py, f"mismatch trial={trial} tau={tau}"
            n += 1
    print(f"challenge differential ok ({n} vectors byte-exact)")


if __name__ == "__main__":
    test_challenge_differential()
    print("CHALLENGE DIFFERENTIAL PASSED")
