/* CBMC harness B (K2.4): weight bound + determinism for the fixed-schedule
 * sparse sampler rmdq_sample_sparse_ct (c/rmdq.c). Proven at small n
 * (4,5 -- 5 exercises the non-power-of-two padding sentinel) because the
 * permutation-counting reasoning is SAT-hostile at larger n; range and the
 * w>=n identity are covered at n=16 by cbmc_sampler.c, and q/eta are plain
 * parameters (no q/eta-dependent branching; toy values are pinned by the
 * byte-identity KATs).
 *
 * Build/run:
 *   cbmc --unwind 80 --bounds-check --pointer-check \
 *        docs/audit/cbmc_sampler_weight.c c/rmdq.c
 */
#include <assert.h>

void rmdq_sample_sparse_ct(const unsigned char *rb, int n, int q, int eta,
                           int w, int *out);

int nondet_int(void);
unsigned char nondet_uchar(void);

static int weight(const int *v, int n) {
    int i, c = 0;
    for (i = 0; i < n; i++) if (v[i] != 0) c++;
    return c;
}

int main(void) {
    unsigned char rb[64];
    int out1[8], out2[8];
    int i, w = nondet_int(), n = nondet_int();

    for (i = 0; i < 64; i++) rb[i] = nondet_uchar();
    __CPROVER_assume(n == 4 || n == 5);
    __CPROVER_assume(w >= 0 && w <= 8);
    rmdq_sample_sparse_ct(rb, n, 3329, 2, w, out1);
    for (i = 0; i < n; i++) {
        __CPROVER_assert(out1[i] >= 0, "B: range lo");
        __CPROVER_assert(out1[i] < 3329, "B: range hi");
    }
    __CPROVER_assert(weight(out1, n) <= w, "B: weight <= w");
    rmdq_sample_sparse_ct(rb, n, 3329, 2, w, out2);
    for (i = 0; i < n; i++) __CPROVER_assert(out1[i] == out2[i], "B: determinism");
    return 0;
}
