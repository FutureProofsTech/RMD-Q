#!/bin/bash
# timing-smoke: objdump check that CT-NTT entry points contain no sign-test
# jumps. Covers the scalar _ct twins (always) and, when a second object is
# passed, the AVX2 backend entry points (x86_64 builds).
# Loop back-edges on fixed trip counts are expected (secret-independent).
# FAILs the build if js/jns/jl/jge/jle/jg appear in a CT function.
# Usage: ./timing_smoke.sh <ntt.o> [ntt_avx2.o]
set -u
OBJ=${1:?usage: timing_smoke.sh <ntt.o> [ntt_avx2.o]}
fail=0
scan() {
  local obj="$1"; shift
  local fn start n
  for fn in "$@"; do
    start=$(objdump -t "$obj" | awk -v f="$fn" '$NF==f{print $1}')
    if [ -z "$start" ]; then echo "MISS $fn"; fail=1; continue; fi
    # disassemble from fn start, take lines until next FUNC (next 0xaddr+name pattern at col0)
    n=$(objdump -d --start-address="0x$start" "$obj" | awk 'NR==1{next} /^[0-9a-f]+ </{exit} {print}' \
        | grep -cE '	j(s|ns|l|ge|le|g) ')
    echo "$fn: sign-jumps=$n"
    if [ "$n" != "0" ]; then fail=1; fi
  done
}
scan "$OBJ" rmdq_ntt_fwd_ct rmdq_ntt_inv_ct rmdq_poly_mul_ntt_ct rmdq_mat_vec_mul_ntt_ct
# reference: branching twin MUST still show its sign jump (proves check sensitivity)
ref=$(objdump -d "$OBJ" | awk '/<rmdq_ntt_fwd>:/{f=1} f' | grep -cE '	js ')
echo "rmdq_ntt_fwd reference js-count=$ref (expect >=1)"
if [ "$ref" = "0" ]; then echo "WARN: check may be blind (no js in reference)"; fail=1; fi
if [ $# -ge 2 ]; then
  scan "$2" rmdq_ntt_fwd_avx2 rmdq_ntt_inv_avx2 rmdq_poly_mul_ntt_avx2 rmdq_mat_vec_mul_ntt_avx2
fi
exit $fail
