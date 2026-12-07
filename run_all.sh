#!/bin/bash
# run_all.sh -- full verification in one command (default + CT + no-legacy
# builds, strict, analyzer, timing smoke, API CT tripwire, M4 check,
# Python suites).
# Slow Python suites (kem256/sig256/planted/breaks) run last.
# NOT included (nightly, ~10+ min each): tests/test_sig256.py,
# ref/break_mitm_pruned.py full budget, ref/grobner_gf.py full sweep.
set -u
cd "$(dirname "$0")"
fail=0

echo "=== KAT regen (deterministic) ==="
python3 ref/kat_gen.py && python3 ref/kat_fo_gen.py && \
python3 ref/kat_fo_cbd_gen.py && python3 ref/kat_sigv1_gen.py && \
python3 ref/kat_pack_gen.py && python3 ref/kat_cbd_gen.py >/dev/null && \
python3 ref/kat_kem256_gen.py && python3 ref/kat_kem256_cbd_gen.py && \
python3 ref/kat_kem256_comp_gen.py && \
python3 ref/kat_kemN_gen.py 3 >/dev/null && python3 ref/kat_kemN_gen.py 4 >/dev/null && \
python3 ref/kat_kemN_comp_gen.py 3 >/dev/null && python3 ref/kat_kemN_comp_gen.py 4 >/dev/null && \
python3 ref/kat_sigprod_gen.py >/dev/null && \
python3 ref/kat_sig4_gen.py >/dev/null && \
python3 ref/kat_sig5_gen.py >/dev/null && \
python3 ref/kat_toy32_gen.py >/dev/null || fail=1

echo "=== C: build + test + ct + no-legacy ==="
make -C c clean >/dev/null && make -C c >/dev/null 2>&1 || fail=1
make -C c test >/tmp/rt-test.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-test.log && fail=1
make -C c test768 >/tmp/rt-test768.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-test768.log && fail=1
make -C c test1024 >/tmp/rt-test1024.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-test1024.log && fail=1
make -C c test-sigprod >/tmp/rt-test-sigprod.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-test-sigprod.log && fail=1
make -C c test-ntt32 >/tmp/rt-test-ntt32.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-test-ntt32.log && fail=1
make -C c test-sig4 >/tmp/rt-test-sig4.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-test-sig4.log && fail=1
make -C c test-sig5 >/tmp/rt-test-sig5.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-test-sig5.log && fail=1
make -C c cbmc-sig4 >/tmp/rt-cbmc-sig4.log 2>&1 || fail=1
  grep -E "VERIFICATION FAILED|[1-9][0-9]* of [0-9]+ failed" /tmp/rt-cbmc-sig4.log && fail=1
make -C c cbmc-sig5 >/tmp/rt-cbmc-sig5.log 2>&1 || fail=1
  grep -E "VERIFICATION FAILED|[1-9][0-9]* of [0-9]+ failed" /tmp/rt-cbmc-sig5.log && fail=1
make -C c cbmc-hyb1 >/tmp/rt-cbmc-hyb1.log 2>&1 || fail=1
  grep -E "VERIFICATION FAILED|[1-9][0-9]* of [0-9]+ failed" /tmp/rt-cbmc-hyb1.log && fail=1
make -C c mayo-kat >/tmp/rt-mayo-kat.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-mayo-kat.log && fail=1
make -C c test-hyb1 >/tmp/rt-hyb1.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-hyb1.log && fail=1
make -C c test-api >/tmp/rt-test-api.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-test-api.log && fail=1
make -C c ct-test >/tmp/rt-ct-test.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-ct-test.log && fail=1
make -C c declass-test >/tmp/rt-declass.log 2>&1 || fail=1
  grep -E "FAIL|Conditional jump|uninitialised" /tmp/rt-declass.log && fail=1
make -C c no-legacy-test >/tmp/rt-no-legacy-test.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-no-legacy-test.log && fail=1
make -C c timing-smoke >/dev/null 2>&1 || fail=1
make -C c api-ct-smoke >/tmp/rt-api-ct.log 2>&1 || fail=1
  grep -E "FAIL" /tmp/rt-api-ct.log && fail=1
make -C c m4-check >/dev/null 2>&1 || fail=1
make -C c strict >/dev/null 2>&1 || fail=1
make -C c analyze >/dev/null 2>&1 || fail=1
echo "(C stages done)"

echo "=== Python fast suites ==="
for t in test_toy test_kem_sig test_sig_v1 test_sig4 test_forge_rejected test_sig5 test_forge_rejected5 test_hyb1 test_kem_cbd test_hybrid test_estimator_pins test_kat_meta test_challenge_diff test_p1_closure; do
  python3 tests/$t.py >/dev/null 2>&1 || { echo "PYFAIL $t"; fail=1; }
done
python3 ref/break_toy.py >/dev/null 2>&1 || fail=1
python3 ref/ntt_gen.py >/dev/null 2>&1 || fail=1
echo "(fast suites done)"

echo "=== Python slow suites ==="
python3 tests/test_kem256.py 2>&1 | tail -n 1
python3 tests/test_kem768.py 2>&1 | tail -n 1
python3 tests/test_kem1024.py 2>&1 | tail -n 1
python3 tests/test_sig_prod.py 2>&1 | tail -n 1
python3 tests/test_planted.py 2>&1 | tail -n 1
python3 tests/test_planted_joint.py 2>&1 | tail -n 1
python3 ref/estimate_security.py | head -n 3
python3 ref/failure_exact.py | head -n 2

if [ "$fail" = "0" ]; then echo "ALL_OK"; else echo "FAILURES PRESENT"; fi
exit $fail
