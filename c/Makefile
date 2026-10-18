CC=gcc
# -O3 (K4): -O2 left 2.2x on the table in keccakf (2344 -> ~1030 cycles/perm,
# measured; see docs/audit/evidence/k4-parity-bench.log). KATs byte-identical.
CFLAGS=-std=c90 -Wall -Wextra -O3 -Werror
# AVX2 backend (x86_64 only): ntt_avx2.c joins NTT consumers; ntt.h selects
# the avx2 twins when __AVX2__ is defined. Other platforms: empty.
UNAME_M := $(shell uname -m)
ifeq ($(UNAME_M),x86_64)
AVX2SRC = ntt_avx2.c keccak4x_avx2.c
CFLAGS += -mavx2
STRICT_AVX = $(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -mavx2 -c ntt_avx2.c -o /tmp/strict_avx.o && \
             $(CC) -std=c99 -Wall -Wextra -Wconversion -O2 -Werror -mavx2 -c keccak4x_avx2.c -o /tmp/strict_k4x.o
else
AVX2SRC =
STRICT_AVX = @echo "(strict-avx skipped: no AVX2 on this host)"
endif
all: selftest fips202_test kem_toy kem_fo sig_v1 mitm_toy32 pack_test bench cbd_test barrett_test kem256 compress_test enum_toy32 compress_test
selftest: selftest.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h
	$(CC) $(CFLAGS) -o selftest selftest.c rmdq.c ntt.c $(AVX2SRC) fips202.c
fips202_test: fips202_test.c fips202.c fips202.h
	$(CC) $(CFLAGS) -o fips202_test fips202_test.c fips202.c keccak4x_avx2.c
kem_toy: kem_toy.c rmdq.c rmdq.h fips202.c fips202.h
	$(CC) $(CFLAGS) -o kem_toy kem_toy.c rmdq.c fips202.c
kem_fo: kem_fo.c rmdq.c rmdq.h fips202.c fips202.h
	$(CC) $(CFLAGS) -o kem_fo kem_fo.c rmdq.c fips202.c
kem256: kem256.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h fips202.c fips202.h
	$(CC) $(CFLAGS) -o kem256 kem256.c rmdq.c ntt.c $(AVX2SRC) fips202.c
kem768: kem256.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h fips202.c fips202.h
	$(CC) $(CFLAGS) -DK=3 -o kem768 kem256.c rmdq.c ntt.c $(AVX2SRC) fips202.c
kem1024: kem256.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h fips202.c fips202.h
	$(CC) $(CFLAGS) -DK=4 -o kem1024 kem256.c rmdq.c ntt.c $(AVX2SRC) fips202.c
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
sigprod512: sig_prod.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h fips202.c fips202.h
	$(CC) $(CFLAGS) -DK=2 -o sigprod512 sig_prod.c rmdq_api.c rmdq.c ntt.c $(AVX2SRC) fips202.c
sigprod768: sig_prod.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h fips202.c fips202.h
	$(CC) $(CFLAGS) -DK=3 -o sigprod768 sig_prod.c rmdq_api.c rmdq.c ntt.c $(AVX2SRC) fips202.c
sigprod1024: sig_prod.c rmdq_api.c rmdq_api.h rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h fips202.c fips202.h
	$(CC) $(CFLAGS) -DK=4 -o sigprod1024 sig_prod.c rmdq_api.c rmdq.c ntt.c $(AVX2SRC) fips202.c
test-sigprod: sigprod512 sigprod768 sigprod1024
	./sigprod512 ../tests/kat_sigprod_512.json
	./sigprod768 ../tests/kat_sigprod_768.json
	./sigprod1024 ../tests/kat_sigprod_1024.json
kat_verify: kat_verify.c rmdq_api.c rmdq_api.h rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h fips202.c fips202.h
	$(CC) $(CFLAGS) -o kat_verify kat_verify.c rmdq_api.c rmdq.c ntt.c $(AVX2SRC) fips202.c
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
sig_v1: sig_v1.c rmdq.c rmdq.h fips202.c fips202.h
	$(CC) $(CFLAGS) -o sig_v1 sig_v1.c rmdq.c fips202.c
mitm_toy32: mitm_toy32.c rmdq.c rmdq.h
	$(CC) $(CFLAGS) -DRMDQ_MUL=rmdq_poly_mul_stream -o mitm_toy32 mitm_toy32.c rmdq.c
bench: bench.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h
	$(CC) $(CFLAGS) -o bench bench.c rmdq.c ntt.c $(AVX2SRC)
pack_test: pack_test.c rmdq.c rmdq.h
	$(CC) $(CFLAGS) -o pack_test pack_test.c rmdq.c
cbd_test: cbd_test.c rmdq.c rmdq.h
	$(CC) $(CFLAGS) -o cbd_test cbd_test.c rmdq.c
barrett_test: barrett_test.c ntt_tables.h
	$(CC) $(CFLAGS) -o barrett_test barrett_test.c
sample_probe: sample_probe.c rmdq.c rmdq.h
	$(CC) $(CFLAGS) -o sample_probe sample_probe.c rmdq.c -lm
ntt_probe: ntt_probe.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h
	$(CC) $(CFLAGS) -o ntt_probe ntt_probe.c rmdq.c ntt.c $(AVX2SRC)
trial_kem: trial_kem.c rmdq.c rmdq.h ntt.c ntt_avx2.c ntt.h ntt_tables.h fips202.c fips202.h
	$(CC) $(CFLAGS) -o trial_kem trial_kem.c rmdq.c ntt.c $(AVX2SRC) fips202.c -lm
compress_test: compress_test.c rmdq.c rmdq.h
	$(CC) $(CFLAGS) -o compress_test compress_test.c rmdq.c
test: selftest fips202_test kem_toy kem_fo sig_v1 pack_test cbd_test barrett_test
	./selftest
	./fips202_test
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
	$(CC) $(CFLAGS) -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,RelRO,-z,Now -o /tmp/hd_kem256 kem256.c rmdq.c ntt.c fips202.c
	/tmp/hd_kem256 ../tests/kat_kem256.json
	/tmp/hd_kem256 ../tests/kat_kem256_cbd.json
trials: trial_kem
	./trial_kem 1000 sparse
	./trial_kem 2000 cbd
no-legacy-test: selftest.c rmdq.c rmdq.h ntt.c ntt.h ntt_tables.h kem_fo.c sig_v1.c fips202.c fips202.h kem256.c cbd_test.c pack_test.c barrett_test.c
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_selftest selftest.c rmdq.c ntt.c $(AVX2SRC) fips202.c
	/tmp/nl_selftest
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_kem_fo kem_fo.c rmdq.c fips202.c
	/tmp/nl_kem_fo ../tests/kat_fo_cbd16.json
	/tmp/nl_kem_fo ../tests/kat_fo16.json
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_sig_v1 sig_v1.c rmdq.c fips202.c
	/tmp/nl_sig_v1 ../tests/kat_sigv1_16.json
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_kem256 kem256.c rmdq.c ntt.c $(AVX2SRC) fips202.c
	/tmp/nl_kem256 ../tests/kat_kem256_cbd.json
	/tmp/nl_kem256 ../tests/kat_kem256.json
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_cbd cbd_test.c rmdq.c
	/tmp/nl_cbd ../tests/kat_cbd.json
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_pack pack_test.c rmdq.c
	/tmp/nl_pack ../tests/kat_pack.json
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_barrett barrett_test.c
	/tmp/nl_barrett
	$(CC) $(CFLAGS) -DRMDQ_NO_LEGACY -o /tmp/nl_compress compress_test.c rmdq.c
	/tmp/nl_compress ../tests/kat_compress.json
ct-test: selftest.c rmdq.c rmdq.h ntt.c ntt.h ntt_tables.h kem_fo.c sig_v1.c fips202.c fips202.h kem256.c
	$(CC) $(CFLAGS) -DRMDQ_MUL=rmdq_poly_mul_ct -DRMDQ_MATVEC=rmdq_mat_vec_mul_ct -o /tmp/ct_selftest selftest.c rmdq.c ntt.c $(AVX2SRC) fips202.c
	/tmp/ct_selftest
	$(CC) $(CFLAGS) -DRMDQ_MUL=rmdq_poly_mul_ct -DRMDQ_MATVEC=rmdq_mat_vec_mul_ct -o /tmp/ct_kem_fo kem_fo.c rmdq.c fips202.c
	/tmp/ct_kem_fo ../tests/kat_fo16.json
	$(CC) $(CFLAGS) -DRMDQ_MUL=rmdq_poly_mul_ct -DRMDQ_MATVEC=rmdq_mat_vec_mul_ct -o /tmp/ct_sig_v1 sig_v1.c rmdq.c fips202.c
	/tmp/ct_sig_v1 ../tests/kat_sigv1_16.json
	$(CC) $(CFLAGS) -DRMDQ_NTT=rmdq_poly_mul_ntt_ct -DRMDQ_MATVEC_NTT=rmdq_mat_vec_mul_ntt_ct -o /tmp/ct_kem256 kem256.c rmdq.c ntt.c $(AVX2SRC) fips202.c
	/tmp/ct_kem256 ../tests/kat_kem256.json
	/tmp/ct_kem256 ../tests/kat_kem256_cbd.json
clean:
	rm -f selftest fips202_test kem_toy kem_fo sig_v1 mitm_toy32 pack_test bench cbd_test barrett_test kem256 kem768 kem1024 sigprod512 sigprod768 sigprod1024 chal_test kat_verify trial_kem compress_test enum_toy32 ntt_probe
sanitize:
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -o /tmp/san_selftest selftest.c rmdq.c ntt.c
	/tmp/san_selftest
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -o /tmp/san_kem kem_toy.c rmdq.c fips202.c
	/tmp/san_kem ../tests/kat_toy16.json
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -o /tmp/san_fo kem_fo.c rmdq.c fips202.c
	/tmp/san_fo ../tests/kat_fo16.json
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -o /tmp/san_sig sig_v1.c rmdq.c fips202.c
	/tmp/san_sig ../tests/kat_sigv1_16.json
	$(CC) -std=c90 -Wall -Wextra -O1 -g -fsanitize=address,undefined -o /tmp/san_cbd cbd_test.c rmdq.c
	/tmp/san_cbd ../tests/kat_cbd.json
strict:
	$(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -c rmdq.c -o /tmp/strict_rmdq.o
	$(CC) -std=c99 -Wall -Wextra -O2 -Werror -c fips202.c -o /tmp/strict_fips.o
	$(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -c ntt.c -o /tmp/strict_ntt.o
	$(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -c rmdq_api.c -o /tmp/strict_api.o
	$(STRICT_AVX)
	$(CC) -std=c90 -Wall -Wextra -Wconversion -Wpedantic -O2 -Werror -o /tmp/strict_st selftest.c rmdq.c ntt.c
	/tmp/strict_st
analyze:
	$(CC) -std=c90 -O2 -fanalyzer -c rmdq.c -o /tmp/an_rmdq.o
	$(CC) -std=c90 -O2 -fanalyzer -c fips202.c -o /tmp/an_fips.o
	$(CC) -std=c90 -O2 -fanalyzer -c kem_fo.c -o /tmp/an_fo.o
	$(CC) -std=c90 -O2 -fanalyzer -c sig_v1.c -o /tmp/an_sig.o
timing-smoke:
	$(CC) -std=c90 -O3 -c ntt.c -o /tmp/ts_ntt.o
ifeq ($(UNAME_M),x86_64)
	$(CC) -std=c90 -O3 -mavx2 -c ntt_avx2.c -o /tmp/ts_avx2.o
	@./timing_smoke.sh /tmp/ts_ntt.o /tmp/ts_avx2.o
else
	@./timing_smoke.sh /tmp/ts_ntt.o
endif
m4-check:
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -c rmdq.c -o /tmp/m4_rmdq.o
	arm-none-eabi-gcc -std=c99 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -c fips202.c -o /tmp/m4_fips.o
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -c ntt.c -o /tmp/m4_ntt.o
	arm-none-eabi-size /tmp/m4_rmdq.o /tmp/m4_fips.o /tmp/m4_ntt.o

# K4: linked deployment footprints (Cortex-M4, --gc-sections). Run after
# m4-check (uses its raw objects for the raw-metric echo). Probes live in
# ../docs/audit/m4_probe_core.c (core entry set of rmdq_api.o via nm -u)
# and ../docs/audit/m4_probe_api.c (full KEM+signature API package).
m4-footprint:
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -ffunction-sections -fdata-sections -c rmdq.c -o /tmp/m4_rmdq_fs.o
	arm-none-eabi-gcc -std=c99 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -ffunction-sections -fdata-sections -c fips202.c -o /tmp/m4_fips_fs.o
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -ffunction-sections -fdata-sections -c ntt.c -o /tmp/m4_ntt_fs.o
	arm-none-eabi-gcc -std=c90 -mcpu=cortex-m4 -mthumb -Os -Wall -Wextra -Werror -ffunction-sections -fdata-sections -c rmdq_api.c -o /tmp/m4_api_fs.o
	arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Os -ffunction-sections -fdata-sections -nostartfiles -Wl,--gc-sections -Wl,-e,main -I . -I ../docs/audit ../docs/audit/m4_probe_core.c /tmp/m4_rmdq_fs.o /tmp/m4_ntt_fs.o /tmp/m4_fips_fs.o -o /tmp/m4_fw_core.elf
	arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Os -ffunction-sections -fdata-sections -nostartfiles -Wl,--gc-sections -Wl,-e,main -I . -I ../docs/audit ../docs/audit/m4_probe_api.c /tmp/m4_api_fs.o /tmp/m4_rmdq_fs.o /tmp/m4_ntt_fs.o /tmp/m4_fips_fs.o -o /tmp/m4_fw_api.elf
	@echo "== linked core footprint (production entry set, gc-sections) =="
	arm-none-eabi-size /tmp/m4_fw_core.elf
	@echo "== linked full API package (KEM + signature, gc-sections) =="
	arm-none-eabi-size /tmp/m4_fw_api.elf
	@echo "== raw core objects per file (v0.1 metric; run m4-check for the echo) =="

# K4: same-box parity benchmark vs OpenSSL ML-KEM (needs libcrypto dev).
# Evidence: docs/audit/evidence/k4-parity-bench.log; harness header has the
# build/run lines and caveats (as-shipped builds, single machine).
parity-bench:
	$(CC) -O3 -mavx2 -I . ../docs/audit/bench_parity.c rmdq_api.c rmdq.c ntt.c ntt_avx2.c keccak4x_avx2.c fips202.c -lcrypto -o /tmp/bench_parity
	/tmp/bench_parity 300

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
	frama-c -eva -eva-precision 2 -eva-use-spec barrett_u32,sub_q_masked,add_q_masked -cpp-extra-args="-I ." ../docs/audit/eva_driver.c rmdq.c ntt.c fips202.c > ../docs/audit/evidence/formal-core-eva.log 2>&1
	@grep -h "VERIFICATION" ../docs/audit/evidence/formal-core-cbmc-*.log
	@grep -h "Proved goals" ../docs/audit/evidence/formal-core-wp.log ../docs/audit/evidence/formal-core-wp-codec.log ../docs/audit/evidence/formal-core-wp-butterfly.log ../docs/audit/evidence/formal-core-wp-ntt.log ../docs/audit/evidence/formal-core-wp-basemul.log ../docs/audit/evidence/formal-core-wp-basemul-chain.log
	@echo "EVA alarms: $$(grep -o '[0-9]* alarms generated' ../docs/audit/evidence/formal-core-eva.log | head -1) (alarm lines: $$(grep -c 'eva:alarm' ../docs/audit/evidence/formal-core-eva.log))"
