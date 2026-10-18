"""Gate for the K15e P1 closure (see ref/p1_closure.py)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "ref"))
from p1_closure import run

ok = run(verbose=False)
print("PASS p1-closure" if ok else "FAIL p1-closure")
sys.exit(0 if ok else 1)
