CC=gcc
# -O3 (K4): -O2 left 2.2x on the table in the permutation hot loop
# (2344 -> ~1030 cycles/perm, measured; see docs/audit/evidence/
# k4-parity-bench.log). K5: Keccak retired; BLAKE3/ChaCha20 ride the same -O3.
CFLAGS=-std=c90 -Wall -Wextra -O3 -Werror
# AVX2 backend (x86_64 only): ntt_avx2.c joins NTT consumers (ntt.h
# selects the twins); blake3_avx2.c/chacha20_avx2.c join every consumer
# of the K5 primitives (blake3.c/chacha20.c dispatch on __AVX2__).
# Other platforms: empty (portable C90 path everywhere).
# AVX2=0 forces the portable path on x86_64 too (32-bit CI builds).
UNAME_M := $(shell uname -m)
AVX2 ?= 1
AVX2_OK := 0
ifeq ($(UNAME_M),x86_64)
ifneq ($(AVX2),0)
AVX2_OK := 1
AVX2SRC = ntt_avx2.c blake3_avx2.c chacha20_avx2.c
PRIMAVX = blake3_avx2.c chacha20_avx2.c
CFLAGS += -mavx2
STRICT_AVX = $(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -mavx2 -c ntt_avx2.c -o /tmp/strict_avx.o && $(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -mavx2 -c blake3_avx2.c -o /tmp/strict_blake3_avx.o && $(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -mavx2 -c chacha20_avx2.c -o /tmp/strict_chacha20_avx.o
else
AVX2SRC =
PRIMAVX =
STRICT_AVX = @echo "(strict-avx skipped: AVX2=0)"
endif
else
AVX2SRC =
PRIMAVX =
STRICT_AVX = @echo "(strict-avx skipped: no AVX2 on this host)"
endif
# generated 16-bit Montgomery zeta tables used by ntt_avx2.c wide layers
# (ref/ntt_mont_tables.py); listed as a prerequisite of every AVX2 NTT
# consumer below (a dependency-only `ntt_avx2.c: ntt_tables_mont.h` rule
# does NOT propagate through GNU make -- verified empirically)
all: selftest primitives_test kem_toy kem_fo sig_v1 mitm_toy32 pack_test bench cbd_test barrett_test kem256 compress_test enum_toy32 compress_test ntt32_test sig4_512 sig4_768 sig4_1024 sig5_512 sig5_768 sig5_1024
selftest: selftest.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h ntt_tables_mont.h
	$(CC) $(CFLAGS) -o selftest selftest.c rmdq.c ntt.c $(AVX2SRC)
primitives_test: primitives_test.c blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -o primitives_test primitives_test.c blake3.c chacha20.c $(PRIMAVX)
kem_toy: kem_toy.c rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -o kem_toy kem_toy.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
kem_fo: kem_fo.c rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -o kem_fo kem_fo.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
kem256: kem256.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h ntt_tables_mont.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -o kem256 kem256.c rmdq.c ntt.c $(AVX2SRC) blake3.c chacha20.c
kem768: kem256.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h ntt_tables_mont.h blake3.c blake3.h chacha20.c chacha20.h
	$(CC) $(CFLAGS) -DK=3 -o kem768 kem256.c rmdq.c ntt.c $(AVX2SRC) blake3.c chacha20.c
kem1024: kem256.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h ntt_tables_mont.h blake3.c blake3.h chacha20.c chacha20.h
	$(CC) $(CFLAGS) -DK=4 -o kem1024 kem256.c rmdq.c ntt.c $(AVX2SRC) blake3.c chacha20.c
test768: kem768
	./kem768 ../tests/kat_kem768.json
	./kem768 ../tests/kat_kem768_cbd.json
	./kem768 ../tests/kat_kem768_comp.json
	./kem768 ../tests/kat_kem768_comp_cbd.json
test1024: kem1024
	./kem1024 ../tests/kat_kem1024.json
	./kem1024 ../tests/kat_kem1024_cbd.json
	./kem1024 ../tests/kat_kem1024_comp.json
	./kem1024 ../tests/kat_kem1024_comp_cbd.json
sigprod512: sig_prod.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h ntt_tables_mont.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -DK=2 -o sigprod512 sig_prod.c rmdq_api.c rmdq.c ntt.c $(AVX2SRC) blake3.c chacha20.c
sigprod768: sig_prod.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h ntt_tables_mont.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -DK=3 -o sigprod768 sig_prod.c rmdq_api.c rmdq.c ntt.c $(AVX2SRC) blake3.c chacha20.c
sigprod1024: sig_prod.c rmdq_api.c rmdq_api.h rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h ntt_tables_mont.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -DK=4 -o sigprod1024 sig_prod.c rmdq_api.c rmdq.c ntt.c $(AVX2SRC) blake3.c chacha20.c
test-sigprod: sigprod512 sigprod768 sigprod1024
	./sigprod512 ../tests/kat_sigprod_512.json
	./sigprod768 ../tests/kat_sigprod_768.json
	./sigprod1024 ../tests/kat_sigprod_1024.json
ntt32_test: ntt32_test.c ntt32.c ntt32.h ntt32_tables.h
	$(CC) $(CFLAGS) -o ntt32_test ntt32_test.c ntt32.c
test-ntt32: ntt32_test
	./ntt32_test
# G-B5 survey (K16.5): forward-NTT non-invertibility of the challenge
# difference c-c' vs X^256+1 (zero slot iff shared root). Manual target;
# results recorded in docs/audit/evidence/k16-gb5-invertibility.log.
gb5-survey: gb5_survey.c ntt32.c ntt32.h ntt32_tables.h
	$(CC) $(CFLAGS) -w -o /tmp/gb5_survey gb5_survey.c ntt32.c
	@echo "run: /tmp/gb5_survey <tau> <ntrials>  (see evidence log)"
# K18: vendored MAYO round-3 (MQ leg of the hybrid signature; docs/19,
# spec/08). Built through its own CMake tree (ref build, dynamic params,
# no AES-NI, MAYO_MARCH empty for build determinism) into
# third_party/mayo/build/ (gitignored). Upstream pin: UPSTREAM file.
MAYODIR=../third_party/mayo
mayo-build:
	cmake -S $(MAYODIR) -B $(MAYODIR)/build -DMAYO_BUILD_TYPE=ref -DENABLE_AESNI=OFF -DENABLE_TESTS=ON -DENABLE_STRICT=ON -DMAYO_MARCH=
	cmake --build $(MAYODIR)/build -j
# Official NIST KAT gate: test_kat re-derives keys/signatures from the
# shipped seeds and compares against the frozen PQCsignKAT .rsp files
# (all four parameter sets, ~2 s total; upstream evidence, unmodified).
mayo-kat: mayo-build
	cd $(MAYODIR)/build/test && ./mayo_test_kat MAYO-1 && ./mayo_test_kat MAYO-2 && ./mayo_test_kat MAYO-3 && ./mayo_test_kat MAYO-5 && echo "mayo-kat: all four parameter sets PASSED"
# K18.2: HYB1 hybrid signature (v5 lattice leg + MAYO MQ leg; docs/19,
# spec/08) byte-exact KAT + tamper battery. Links the vendored MAYO test
# build (NIST AES-CTR DRBG) so signing is DRBG-seeded and reproducible;
# production consumers link the non-test libmayo.a instead.
# Documented deviations (as with ntt32.c's long long): the vendored
# Apache-2.0 MAYO headers use // comments, which -std=c90 cannot lex, so
# hyb1 TUs compile with -std=gnu90 and the vendored include dir is
# -isystem; our sources stay C90-clean and hybrid.c is additionally
# -Wconversion -Wpedantic checked under gnu90 in `strict`.
MAYOINC=-isystem $(MAYODIR)/include
MAYOCFLAGS=-std=gnu90 -DENABLE_PARAMS_DYNAMIC $(MAYOINC)
MAYOLIBS=$(MAYODIR)/build/src/libmayo_test.a $(MAYODIR)/build/src/libmayo_common_test.a
hyb1_512: hyb1_kat.c hybrid.c hybrid.h hybrid_frame.h sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX) mayo-build
	$(CC) $(CFLAGS) $(MAYOCFLAGS) -DLEVEL=512 -o hyb1_512 hyb1_kat.c hybrid.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX) $(MAYOLIBS)
hyb1_768: hyb1_kat.c hybrid.c hybrid.h hybrid_frame.h sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX) mayo-build
	$(CC) $(CFLAGS) $(MAYOCFLAGS) -DLEVEL=768 -o hyb1_768 hyb1_kat.c hybrid.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX) $(MAYOLIBS)
hyb1_1024: hyb1_kat.c hybrid.c hybrid.h hybrid_frame.h sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX) mayo-build
	$(CC) $(CFLAGS) $(MAYOCFLAGS) -DLEVEL=1024 -o hyb1_1024 hyb1_kat.c hybrid.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX) $(MAYOLIBS)
test-hyb1: hyb1_512 hyb1_768 hyb1_1024
	./hyb1_512 ../tests/kat_hyb1_512.json
	./hyb1_768 ../tests/kat_hyb1_768.json
	./hyb1_1024 ../tests/kat_hyb1_1024.json
hyb1-gen: hyb1_512 hyb1_768 hyb1_1024
	./hyb1_512 ../tests/kat_hyb1_512.json gen
	./hyb1_768 ../tests/kat_hyb1_768.json gen
	./hyb1_1024 ../tests/kat_hyb1_1024.json gen
# K18.3: host-optimized MAYO (AVX2 shuffle kernels) for the speed profile.
# Separate gitignored tree (build-avx2) so the ref evidence build above is
# untouched; the artifact is host-specific (no cross-target shipping).
# AVX2 kernels are fixed-variant only (no dynamic params): one binary per
# level links libmayo_<set>_test.a and compiles the envelope with
# -DRMDQ_HYB1_FIXED_MAYO. Envelope/API/wire are unchanged.
MAYOAVX2=$(MAYODIR)/build-avx2
MAYO_COMMON_AVX2=$(MAYOAVX2)/src/libmayo_common_test.a
MAYO_AVX2_512=$(MAYOAVX2)/src/libmayo_1_test.a
MAYO_AVX2_768=$(MAYOAVX2)/src/libmayo_3_test.a
MAYO_AVX2_1024=$(MAYOAVX2)/src/libmayo_5_test.a
MAYOFIXED=-std=gnu90 -isystem $(MAYODIR)/include -DRMDQ_HYB1_FIXED_MAYO -DMAYO_AVX -DMAYO_BUILD_TYPE_AVX2 -DENABLE_AESNI
mayo-avx2-build:
	cmake -S $(MAYODIR) -B $(MAYOAVX2) -DMAYO_BUILD_TYPE=avx2 -DENABLE_AESNI=ON -DENABLE_PARAMS_DYNAMIC=OFF -DENABLE_TESTS=ON -DENABLE_STRICT=ON -DMAYO_MARCH="-mavx2 -maes"
	cmake --build $(MAYOAVX2) -j
mayo-avx2-kat: mayo-avx2-build
	cd $(MAYOAVX2)/test && ./mayo_test_kat_MAYO_1 MAYO-1 && ./mayo_test_kat_MAYO_3 MAYO-3 && ./mayo_test_kat_MAYO_5 MAYO-5 && echo "mayo-avx2-kat: MAYO-1/3/5 PASSED"
hyb1_avx2_512: hyb1_kat.c hybrid.c hybrid.h hybrid_frame.h sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX) mayo-avx2-build $(MAYO_AVX2_512) $(MAYO_COMMON_AVX2)
	$(CC) $(CFLAGS) $(MAYOFIXED) -DMAYO_VARIANT=MAYO_1 -DRMDQ_HYB1_FIXED_LEVEL=RMDQ_HYB1_512 -DLEVEL=512 -o hyb1_avx2_512 hyb1_kat.c hybrid.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX) $(MAYO_AVX2_512) $(MAYO_COMMON_AVX2)
hyb1_avx2_768: hyb1_kat.c hybrid.c hybrid.h hybrid_frame.h sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX) mayo-avx2-build $(MAYO_AVX2_768) $(MAYO_COMMON_AVX2)
	$(CC) $(CFLAGS) $(MAYOFIXED) -DMAYO_VARIANT=MAYO_3 -DRMDQ_HYB1_FIXED_LEVEL=RMDQ_HYB1_768 -DLEVEL=768 -o hyb1_avx2_768 hyb1_kat.c hybrid.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX) $(MAYO_AVX2_768) $(MAYO_COMMON_AVX2)
hyb1_avx2_1024: hyb1_kat.c hybrid.c hybrid.h hybrid_frame.h sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX) mayo-avx2-build $(MAYO_AVX2_1024) $(MAYO_COMMON_AVX2)
	$(CC) $(CFLAGS) $(MAYOFIXED) -DMAYO_VARIANT=MAYO_5 -DRMDQ_HYB1_FIXED_LEVEL=RMDQ_HYB1_1024 -DLEVEL=1024 -o hyb1_avx2_1024 hyb1_kat.c hybrid.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX) $(MAYO_AVX2_1024) $(MAYO_COMMON_AVX2)
# Byte-equivalence gate: the AVX2 build must reproduce the frozen ref KATs
# exactly (same scheme, different kernels).
test-hyb1-avx2: hyb1_avx2_512 hyb1_avx2_768 hyb1_avx2_1024
	./hyb1_avx2_512 ../tests/kat_hyb1_512.json
	./hyb1_avx2_768 ../tests/kat_hyb1_768.json
	./hyb1_avx2_1024 ../tests/kat_hyb1_1024.json
hyb1_timing: hyb1_timing.c hybrid.c hybrid.h hybrid_frame.h sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX) mayo-build
	$(CC) $(CFLAGS) $(MAYOCFLAGS) -o hyb1_timing hyb1_timing.c hybrid.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX) $(MAYOLIBS)
hyb1-timing: hyb1_timing
	./hyb1_timing
hyb1_timing_avx2_512: hyb1_timing.c hybrid.c hybrid.h hybrid_frame.h sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX) mayo-avx2-build $(MAYO_AVX2_512) $(MAYO_COMMON_AVX2)
	$(CC) $(CFLAGS) $(MAYOFIXED) -DMAYO_VARIANT=MAYO_1 -DRMDQ_HYB1_FIXED_LEVEL=RMDQ_HYB1_512 -DHYB1_ONLY_LEVEL=0 -o hyb1_timing_avx2_512 hyb1_timing.c hybrid.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX) $(MAYO_AVX2_512) $(MAYO_COMMON_AVX2)
hyb1_timing_avx2_768: hyb1_timing.c hybrid.c hybrid.h hybrid_frame.h sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX) mayo-avx2-build $(MAYO_AVX2_768) $(MAYO_COMMON_AVX2)
	$(CC) $(CFLAGS) $(MAYOFIXED) -DMAYO_VARIANT=MAYO_3 -DRMDQ_HYB1_FIXED_LEVEL=RMDQ_HYB1_768 -DHYB1_ONLY_LEVEL=1 -o hyb1_timing_avx2_768 hyb1_timing.c hybrid.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX) $(MAYO_AVX2_768) $(MAYO_COMMON_AVX2)
hyb1-timing-avx2: hyb1_timing_avx2_512 hyb1_timing_avx2_768
	./hyb1_timing_avx2_512 "AVX2 MAYO level 512"
	./hyb1_timing_avx2_768 "AVX2 MAYO level 768"
sig4_512: sig4_kat.c sig4.c sig4.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -DK=2 -o sig4_512 sig4_kat.c sig4.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
sig4_768: sig4_kat.c sig4.c sig4.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -DK=3 -o sig4_768 sig4_kat.c sig4.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
sig4_1024: sig4_kat.c sig4.c sig4.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -DK=4 -o sig4_1024 sig4_kat.c sig4.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
# v4 KAT cross-check (G4.3): keygen/sign wires byte-exact vs
# tests/kat_sig4_*.json + verify accept + tamper battery + hint vectors
test-sig4: sig4_512 sig4_768 sig4_1024
	./sig4_512 ../tests/kat_sig4_512.json
	./sig4_768 ../tests/kat_sig4_768.json
	./sig4_1024 ../tests/kat_sig4_1024.json
sig5_512: sig5_kat.c sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -DK=2 -o sig5_512 sig5_kat.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
sig5_768: sig5_kat.c sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -DK=3 -o sig5_768 sig5_kat.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
sig5_1024: sig5_kat.c sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -DK=4 -o sig5_1024 sig5_kat.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
# v5 KAT cross-check (K16.3): keygen/sign wires byte-exact vs
# tests/kat_sig5_*.json + verify accept + tamper battery + hint vectors
test-sig5: sig5_512 sig5_768 sig5_1024
	./sig5_512 ../tests/kat_sig5_512.json
	./sig5_768 ../tests/kat_sig5_768.json
	./sig5_1024 ../tests/kat_sig5_1024.json
sig4_timing: sig4_timing.c sig4.c sig4.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -o sig4_timing sig4_timing.c sig4.c ntt32.c rmdq.c blake3.c chacha20.c $(AVX2SRC)
# Host-only (CI runner jitter makes the 10% band meaningless there):
# A vs B are both full verifies; public-wire early rejects may differ.
test-sig4-timing: sig4_timing
	./sig4_timing ../tests/kat_sig4_512.json
# CBMC proofs of the v4 serializer + range-check foundations (G4.4);
# skipped when cbmc is not installed.
cbmc-sig4: cbmc_sig4.c sig4.c sig4.h
	@command -v cbmc >/dev/null 2>&1 || { echo "cbmc not found -- cbmc-sig4 SKIPPED"; exit 0; }; \
	cbmc cbmc_sig4.c --function harness_pack_z18_roundtrip --unwind 300 && \
	cbmc cbmc_sig4.c --function harness_unpack_tri4 --unwind 8 && \
	cbmc cbmc_sig4.c --function harness_range_foundations --unwind 300 && \
	cbmc cbmc_sig4.c --function harness_z18_domain && \
	echo "cbmc-sig4: all four harnesses VERIFICATION SUCCESSFUL"
cbmc-sig5: cbmc_sig5.c sig5.c sig5.h
	@command -v cbmc >/dev/null 2>&1 || { echo "cbmc not found -- cbmc-sig5 SKIPPED"; exit 0; }; \
	cbmc cbmc_sig5.c --function harness_pack_z18_roundtrip --unwind 300 && \
	cbmc cbmc_sig5.c --function harness_ser_de_roundtrip --unwind 640 --no-unwinding-assertions && \
	cbmc cbmc_sig5.c --function harness_padding_reject --unwind 640 --no-unwinding-assertions && \
	cbmc cbmc_sig5.c --function harness_de5_exact_length --unwind 800 --no-unwinding-assertions && \
	cbmc cbmc_sig5.c --function harness_range_foundations --unwind 300 && \
	cbmc cbmc_sig5.c --function harness_z18_domain && \
	echo "cbmc-sig5: all six harnesses VERIFICATION SUCCESSFUL"
cbmc-hyb1: cbmc_hyb1.c hybrid.h hybrid_frame.h
	@command -v cbmc >/dev/null 2>&1 || { echo "cbmc not found -- cbmc-hyb1 SKIPPED"; exit 0; }; \
	cbmc cbmc_hyb1.c --function harness_hyb1_envelope --unwind 4 && \
	echo "cbmc-hyb1: envelope framing VERIFICATION SUCCESSFUL"
kat_verify: kat_verify.c rmdq_api.c rmdq_api.h rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h ntt_tables_mont.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -o kat_verify kat_verify.c rmdq_api.c rmdq.c ntt.c $(AVX2SRC) blake3.c chacha20.c
test-api: kat_verify
	./kat_verify ../tests/kat_kem256.json
	./kat_verify ../tests/kat_kem256_cbd.json
	./kat_verify ../tests/kat_kem768.json
	./kat_verify ../tests/kat_kem768_cbd.json
	./kat_verify ../tests/kat_kem1024.json
	./kat_verify ../tests/kat_kem1024_cbd.json
	./kat_verify ../tests/kat_kem256_comp.json
	./kat_verify ../tests/kat_kem256_comp_cbd.json
	./kat_verify ../tests/kat_kem768_comp.json
	./kat_verify ../tests/kat_kem768_comp_cbd.json
	./kat_verify ../tests/kat_kem1024_comp.json
	./kat_verify ../tests/kat_kem1024_comp_cbd.json
sig_v1: sig_v1.c rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -o sig_v1 sig_v1.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
mitm_toy32: mitm_toy32.c rmdq.c rmdq.h
	$(CC) $(CFLAGS) -DRMDQ_MUL=rmdq_poly_mul_stream -o mitm_toy32 mitm_toy32.c rmdq.c
bench: bench.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h ntt_tables_mont.h
	$(CC) $(CFLAGS) -o bench bench.c rmdq.c ntt.c $(AVX2SRC)
pack_test: pack_test.c rmdq.c rmdq.h
	$(CC) $(CFLAGS) -o pack_test pack_test.c rmdq.c
cbd_test: cbd_test.c rmdq.c rmdq.h
	$(CC) $(CFLAGS) -o cbd_test cbd_test.c rmdq.c
barrett_test: barrett_test.c ntt.c ntt.h rmdq.h rmdq.c ntt_tables.h
	$(CC) $(CFLAGS) -o barrett_test barrett_test.c rmdq.c
sample_probe: sample_probe.c rmdq.c rmdq.h
	$(CC) $(CFLAGS) -o sample_probe sample_probe.c rmdq.c -lm
ntt_probe: ntt_probe.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h ntt_tables_mont.h
	$(CC) $(CFLAGS) -o ntt_probe ntt_probe.c rmdq.c ntt.c $(AVX2SRC)

# K12: API-level CT tripwire (dudect-lite). Smoke N by default; the CI
# clang job runs the larger N. See c/api_ct.c for scope caveats.
api_ct: api_ct.c rmdq_api.c rmdq_api.h rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h ntt_tables_mont.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -o api_ct api_ct.c rmdq_api.c rmdq.c ntt.c $(AVX2SRC) blake3.c chacha20.c -lm
api_ct_sig5: api_ct_sig5.c sig5.c sig5.h ntt32.c ntt32.h ntt32_tables.h rmdq.c rmdq.h blake3.c blake3.h chacha20.c chacha20.h $(PRIMAVX)
	$(CC) $(CFLAGS) -o api_ct_sig5 api_ct_sig5.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c $(PRIMAVX) -lm
api-ct-smoke: api_ct api_ct_sig5
	./api_ct 20000
	./api_ct_sig5 20000
trial_kem: trial_kem.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h ntt_tables_mont.h blake3.c blake3.h chacha20.c chacha20.h
	$(CC) $(CFLAGS) -o trial_kem trial_kem.c rmdq.c ntt.c $(AVX2SRC) blake3.c chacha20.c -lm
compress_test: compress_test.c rmdq.c rmdq.h
	$(CC) $(CFLAGS) -o compress_test compress_test.c rmdq.c
test: selftest primitives_test kem_toy kem_fo sig_v1 pack_test cbd_test barrett_test
	./selftest
	./primitives_test 100 > /tmp/prim_dump.txt
	python3 ../tests/check_primitives.py /tmp/prim_dump.txt
	./kem_toy ../tests/kat_toy16.json
	./kem_fo ../tests/kat_fo16.json
	./kem_fo ../tests/kat_fo_cbd16.json
	./sig_v1 ../tests/kat_sigv1_16.json
	./pack_test ../tests/kat_pack.json
	./cbd_test ../tests/kat_cbd.json
	./barrett_test
	./kem256 ../tests/kat_kem256.json
	./kem256 ../tests/kat_kem256_cbd.json
	./kem256 ../tests/kat_kem256_comp.json
	./kem256 ../tests/kat_kem256_comp_cbd.json
	./compress_test ../tests/kat_compress.json
mitm-test: mitm_toy32
	./mitm_toy32 ../tests/kat_toy32_noisy.json 30000000
enum_toy32: enum_toy32.c rmdq.c rmdq.h
	$(CC) $(CFLAGS) -o enum_toy32 enum_toy32.c rmdq.c
hardened:
	$(CC) $(CFLAGS) -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,RelRO,-z,Now -o /tmp/hd_selftest selftest.c rmdq.c ntt.c
	/tmp/hd_selftest
	$(CC) $(CFLAGS) -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,RelRO,-z,Now -o /tmp/hd_kem256 kem256.c rmdq.c ntt.c blake3.c chacha20.c
	/tmp/hd_kem256 ../tests/kat_kem256.json
	/tmp/hd_kem256 ../tests/kat_kem256_cbd.json
trials: trial_kem
	./trial_kem 1000 sparse
	./trial_kem 2000 cbd
no-legacy-test: selftest.c rmdq.c rmdq.h ntt.c ntt.h ntt_tables.h ntt_tables_mont.h kem_fo.c sig_v1.c blake3.c blake3.h chacha20.c chacha20.h kem256.c cbd_test.c pack_test.c barrett_test.c
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_selftest selftest.c rmdq.c ntt.c $(AVX2SRC)
	/tmp/nl_selftest
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_kem_fo kem_fo.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
	/tmp/nl_kem_fo ../tests/kat_fo_cbd16.json
	/tmp/nl_kem_fo ../tests/kat_fo16.json
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_sig_v1 sig_v1.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
	/tmp/nl_sig_v1 ../tests/kat_sigv1_16.json
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_kem256 kem256.c rmdq.c ntt.c $(AVX2SRC) blake3.c chacha20.c
	/tmp/nl_kem256 ../tests/kat_kem256_cbd.json
	/tmp/nl_kem256 ../tests/kat_kem256.json
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_cbd cbd_test.c rmdq.c
	/tmp/nl_cbd ../tests/kat_cbd.json
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_pack pack_test.c rmdq.c
	/tmp/nl_pack ../tests/kat_pack.json
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_barrett barrett_test.c rmdq.c
	/tmp/nl_barrett
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_compress compress_test.c rmdq.c
	/tmp/nl_compress ../tests/kat_compress.json
ct-test: selftest.c rmdq.c rmdq.h ntt.c ntt.h ntt_tables.h ntt_tables_mont.h kem_fo.c sig_v1.c blake3.c blake3.h chacha20.c chacha20.h kem256.c
	$(CC) $(CFLAGS) -DRMDQ_MUL=rmdq_poly_mul_ct -DRMDQ_MATVEC=rmdq_mat_vec_mul_ct -o /tmp/ct_selftest selftest.c rmdq.c ntt.c $(AVX2SRC)
	/tmp/ct_selftest
	$(CC) $(CFLAGS) -DRMDQ_MUL=rmdq_poly_mul_ct -DRMDQ_MATVEC=rmdq_mat_vec_mul_ct -o /tmp/ct_kem_fo kem_fo.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
	/tmp/ct_kem_fo ../tests/kat_fo16.json
	$(CC) $(CFLAGS) -DRMDQ_MUL=rmdq_poly_mul_ct -DRMDQ_MATVEC=rmdq_mat_vec_mul_ct -o /tmp/ct_sig_v1 sig_v1.c rmdq.c blake3.c chacha20.c $(PRIMAVX)
	/tmp/ct_sig_v1 ../tests/kat_sigv1_16.json
	$(CC) $(CFLAGS) -DRMDQ_NTT=rmdq_poly_mul_ntt_ct -DRMDQ_MATVEC_NTT=rmdq_mat_vec_mul_ntt_ct -o /tmp/ct_kem256 kem256.c rmdq.c ntt.c $(AVX2SRC) blake3.c chacha20.c
	/tmp/ct_kem256 ../tests/kat_kem256.json
	/tmp/ct_kem256 ../tests/kat_kem256_cbd.json
clean:
	rm -f selftest primitives_test kem_toy kem_fo sig_v1 mitm_toy32 pack_test bench cbd_test barrett_test kem256 kem768 kem1024 sigprod512 sigprod768 sigprod1024 chal_test kat_verify trial_kem compress_test enum_toy32 ntt_probe api_ct api_ct_sig5 ntt32_test sig4_512 sig4_768 sig4_1024 sig4_timing sig5_512 sig5_768 sig5_1024 hyb1_512 hyb1_768 hyb1_1024 hyb1_avx2_512 hyb1_avx2_768 hyb1_avx2_1024 hyb1_timing hyb1_timing_avx2_512 hyb1_timing_avx2_768
sanitize:
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -o /tmp/san_selftest selftest.c rmdq.c ntt.c
	/tmp/san_selftest
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -o /tmp/san_kem kem_toy.c rmdq.c blake3.c chacha20.c
	/tmp/san_kem ../tests/kat_toy16.json
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -o /tmp/san_fo kem_fo.c rmdq.c blake3.c chacha20.c
	/tmp/san_fo ../tests/kat_fo16.json
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -o /tmp/san_sig sig_v1.c rmdq.c blake3.c chacha20.c
	/tmp/san_sig ../tests/kat_sigv1_16.json
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -o /tmp/san_cbd cbd_test.c rmdq.c
	/tmp/san_cbd ../tests/kat_cbd.json
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -DK=2 -o /tmp/san_sig4 sig4_kat.c sig4.c ntt32.c rmdq.c blake3.c chacha20.c
	/tmp/san_sig4 ../tests/kat_sig4_512.json
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -DK=2 -o /tmp/san_sig5 sig5_kat.c sig5.c ntt32.c rmdq.c blake3.c chacha20.c
	/tmp/san_sig5 ../tests/kat_sig5_512.json
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -o /tmp/san_ntt32 ntt32_test.c ntt32.c
	/tmp/san_ntt32
strict:
	$(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -c rmdq.c -o /tmp/strict_rmdq.o
	$(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -c ntt.c -o /tmp/strict_ntt.o
	$(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -c rmdq_api.c -o /tmp/strict_api.o
	$(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -c blake3.c -o /tmp/strict_blake3.o
	$(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -c chacha20.c -o /tmp/strict_chacha20.o
	$(STRICT_AVX)
	$(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -o /tmp/strict_st selftest.c rmdq.c ntt.c
	/tmp/strict_st
# sig v4 ring: 64-bit products (q = 8380417) need GCC's `long long` under
# -std=c90, so -Wpedantic is intentionally omitted here (documented
# deviation; conversion warnings stay gating).
	$(CC) -std=c90 -Wall -Wextra -Wconversion -O2 -Werror -c ntt32.c -o /tmp/strict_ntt32.o
	$(CC) -std=c90 -Wall -Wextra -Wconversion -O2 -Werror -c sig4.c -o /tmp/strict_sig4.o
	$(CC) -std=c90 -Wall -Wextra -Wconversion -O2 -Werror -c sig4_kat.c -o /tmp/strict_sig4kat.o
	$(CC) -std=c90 -Wall -Wextra -Wconversion -O2 -Werror -c sig5.c -o /tmp/strict_sig5.o
	$(CC) -std=c90 -Wall -Wextra -Wconversion -O2 -Werror -c sig5_kat.c -o /tmp/strict_sig5kat.o
# hybrid.c: gnu90 because the vendored Apache-2.0 MAYO headers use //
# comments (documented deviation, see the K18.2 Makefile note); all
# other warnings including -Wpedantic stay gating for our own code.
	$(CC) -std=gnu90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -DENABLE_PARAMS_DYNAMIC $(MAYOINC) -c hybrid.c -o /tmp/strict_hybrid.o
analyze:
	$(CC) -std=c90 -O2 -fanalyzer -c rmdq.c -o /tmp/an_rmdq.o
	$(CC) -std=c90 -O2 -fanalyzer -c kem_fo.c -o /tmp/an_fo.o
	$(CC) -std=c90 -O2 -fanalyzer -c sig_v1.c -o /tmp/an_sig.o
timing-smoke:
	$(CC) -std=c90 -O3 -c ntt.c -o /tmp/ts_ntt.o
ifeq ($(AVX2_OK),1)
	$(CC) -std=c90 -O3 -mavx2 -c ntt_avx2.c -o /tmp/ts_avx2.o
	@./timing_smoke.sh /tmp/ts_ntt.o /tmp/ts_avx2.o
else
	@./timing_smoke.sh /tmp/ts_ntt.o
endif
m4-check:
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -c rmdq.c -o /tmp/m4_rmdq.o
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -c blake3.c -o /tmp/m4_blake3.o
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -c chacha20.c -o /tmp/m4_chacha20.o
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -c ntt.c -o /tmp/m4_ntt.o
	arm-none-eabi-size /tmp/m4_rmdq.o /tmp/m4_blake3.o /tmp/m4_chacha20.o /tmp/m4_ntt.o
	@echo '--- sig v4 modules (G4.4 gate) ---'
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -c ntt32.c -o /tmp/m4_ntt32.o
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -fstack-usage -c sig4.c -o /tmp/m4_sig4.o
	arm-none-eabi-size /tmp/m4_ntt32.o /tmp/m4_sig4.o
	@echo '--- sig4 top stack users (bytes, static unless noted) ---'
	@sort -k2 -n /tmp/m4_sig4.su | tail -10

# K4: linked deployment footprints (Cortex-M4, --gc-sections). Run after
# m4-check (uses its raw objects for the raw-metric echo). Probes live in
# ../docs/audit/m4_probe_core.c (core entry set of rmdq_api.o via nm -u)
# and ../docs/audit/m4_probe_api.c (full KEM+signature API package).
m4-footprint:
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -ffunction-sections -fdata-sections -c rmdq.c -o /tmp/m4_rmdq_fs.o
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -ffunction-sections -fdata-sections -c blake3.c -o /tmp/m4_blake3_fs.o
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -ffunction-sections -fdata-sections -c chacha20.c -o /tmp/m4_chacha20_fs.o
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -ffunction-sections -fdata-sections -c ntt.c -o /tmp/m4_ntt_fs.o
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -ffunction-sections -fdata-sections -c rmdq_api.c -o /tmp/m4_api_fs.o
	arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Os -ffunction-sections -fdata-sections -nostartfiles -Wl,--gc-sections -Wl,-e,main -I . -I ../docs/audit ../docs/audit/m4_probe_core.c /tmp/m4_rmdq_fs.o /tmp/m4_ntt_fs.o /tmp/m4_blake3_fs.o /tmp/m4_chacha20_fs.o -o /tmp/m4_fw_core.elf
	arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Os -ffunction-sections -fdata-sections -nostartfiles -Wl,--gc-sections -Wl,-e,main -I . -I ../docs/audit ../docs/audit/m4_probe_api.c /tmp/m4_api_fs.o /tmp/m4_rmdq_fs.o /tmp/m4_ntt_fs.o /tmp/m4_blake3_fs.o /tmp/m4_chacha20_fs.o -o /tmp/m4_fw_api.elf
	@echo "== linked core footprint (production entry set, gc-sections) =="
	arm-none-eabi-size /tmp/m4_fw_core.elf
	@echo "== linked full API package (KEM + signature, gc-sections) =="
	arm-none-eabi-size /tmp/m4_fw_api.elf
	@echo "== raw core objects per file (v0.1 metric; run m4-check for the echo) =="

# K4: same-box parity benchmark vs OpenSSL ML-KEM (needs libcrypto dev).
# Evidence: docs/audit/evidence/k4-parity-bench.log; harness header has the
# build/run lines and caveats (as-shipped builds, single machine).
parity-bench:
	$(CC) -O3 -mavx2 -I . ../docs/audit/bench_parity.c rmdq_api.c rmdq.c ntt.c ntt_avx2.c blake3.c chacha20.c blake3_avx2.c chacha20_avx2.c -lcrypto -o /tmp/bench_parity
	/tmp/bench_parity 300

# K15: valgrind declassification suite for the KEM API (mlkem-native
# style; see docs/audit/declass_kem.c). Secret inputs are marked
# undefined and any secret-dependent branch/address inside the library
# fails the run with exit 99. Evidence: docs/audit/evidence/k15-declass.log
declass-test:
	$(CC) -std=gnu99 -O2 -g -mavx2 -DRMDQ_VALGRIND -I . ../docs/audit/declass_kem.c rmdq_api.c rmdq.c ntt.c ntt_avx2.c blake3.c chacha20.c blake3_avx2.c chacha20_avx2.c -o /tmp/declass_kem
	@echo '== declass: AVX2 build =='
	valgrind -q --error-exitcode=99 --track-origins=yes /tmp/declass_kem
	$(CC) -std=gnu99 -O2 -g -DRMDQ_VALGRIND -I . ../docs/audit/declass_kem.c rmdq_api.c rmdq.c ntt.c blake3.c chacha20.c -o /tmp/declass_kem_portable
	@echo '== declass: portable build =='
	valgrind -q --error-exitcode=99 --track-origins=yes /tmp/declass_kem_portable

# K3 formal core evidence (manual; not part of the gate). Requires frama-c
# (WP/EVA), cbmc, alt-ergo and z3; see docs/results/formal-core.md for the
# environment note (alt-ergo 2.4.3-free needs /usr/local/bin on PATH).
formal-core:
	mkdir -p ../docs/audit/evidence
	cbmc --unwind 80 --bounds-check --pointer-check ../docs/audit/cbmc_sampler.c rmdq.c > ../docs/audit/evidence/formal-core-cbmc-sampler-a.log 2>&1
	cbmc --unwind 80 --bounds-check --pointer-check ../docs/audit/cbmc_sampler_weight.c rmdq.c > ../docs/audit/evidence/formal-core-cbmc-sampler-b.log 2>&1
	cbmc --unwind 80 --bounds-check --pointer-check --signed-overflow-check --div-by-zero-check --undefined-shift-check ../docs/audit/cbmc_harness_bits.c rmdq.c > ../docs/audit/evidence/formal-core-cbmc-bits.log 2>&1
	cbmc --bounds-check --pointer-check --signed-overflow-check --div-by-zero-check --undefined-shift-check ../docs/audit/cbmc_barrett.c > ../docs/audit/evidence/formal-core-cbmc-barrett.log 2>&1
	PATH=/usr/local/bin:$$PATH frama-c -wp -wp-rte -wp-prover alt-ergo,z3 -wp-cache none -wp-timeout 30 -wp-fct barrett_u32,sub_q_masked,add_q_masked,rmdq_poly_add,rmdq_poly_sub,rmdq_norm_inf,rmdq_weight rmdq.c ntt.c > ../docs/audit/evidence/formal-core-wp.log 2>&1
	PATH=/usr/local/bin:$$PATH frama-c -wp -wp-rte -wp-prover alt-ergo,z3 -wp-cache none -wp-timeout 60 -wp-fct rmdq_pack,rmdq_unpack,rmdq_compress,rmdq_decompress rmdq.c ntt.c > ../docs/audit/evidence/formal-core-wp-codec.log 2>&1
	PATH=/usr/local/bin:$$PATH frama-c -wp -wp-rte -wp-prover alt-ergo,z3 -wp-cache none -wp-timeout 30 -wp-fct butterfly_hi,butterfly_lo,ibutterfly_sum,ibutterfly_dif ../docs/audit/wp_butterfly.c ntt.c > ../docs/audit/evidence/formal-core-wp-butterfly.log 2>&1
	PATH=/usr/local/bin:$$PATH frama-c -wp -wp-rte -wp-prover alt-ergo,z3 -wp-cache none -wp-timeout 60 -wp-fct barrett_u32,sub_q_masked,add_q_masked,ntt_fwd_ct4,ntt_inv_ct4,rmdq_ntt_fwd,rmdq_ntt_inv,rmdq_ntt_fwd_ct,rmdq_ntt_inv_ct,rmdq_poly_mul_ntt,rmdq_poly_mul_ntt_ct,rmdq_mat_vec_mul_ntt,rmdq_mat_vec_mul_ntt_ct,rmdq_mat_vec_mul_ahat,rmdq_ntt_batch_fwd ntt.c > ../docs/audit/evidence/formal-core-wp-ntt.log 2>&1
	PATH=/usr/local/bin:$$PATH frama-c -wp -wp-rte -wp-prover alt-ergo,z3 -wp-cache none -wp-timeout 30 -wp-fct basemul_pair_scalar,basemul_pair_ct,accumulate_step ../docs/audit/wp_basemul.c ntt.c > ../docs/audit/evidence/formal-core-wp-basemul.log 2>&1
	PATH=/usr/local/bin:$$PATH frama-c -wp -wp-rte -wp-prover alt-ergo,z3 -wp-cache none -wp-timeout 30 -wp-fct ct_c0,ct_c1 ../docs/audit/wp_basemul_chain.c > ../docs/audit/evidence/formal-core-wp-basemul-chain.log 2>&1
	frama-c -eva -eva-precision 2 -eva-use-spec barrett_u32,sub_q_masked,add_q_masked -cpp-extra-args="-I ." ../docs/audit/eva_driver.c rmdq.c ntt.c blake3.c chacha20.c > ../docs/audit/evidence/formal-core-eva.log 2>&1
	@grep -h "VERIFICATION" ../docs/audit/evidence/formal-core-cbmc-*.log
	@grep -h "Proved goals" ../docs/audit/evidence/formal-core-wp.log ../docs/audit/evidence/formal-core-wp-codec.log ../docs/audit/evidence/formal-core-wp-butterfly.log ../docs/audit/evidence/formal-core-wp-ntt.log ../docs/audit/evidence/formal-core-wp-basemul.log ../docs/audit/evidence/formal-core-wp-basemul-chain.log
	@echo "EVA alarms: $$(grep -o '[0-9]* alarms generated' ../docs/audit/evidence/formal-core-eva.log | head -1) (alarm lines: $$(grep -c 'eva:alarm' ../docs/audit/evidence/formal-core-eva.log))"

