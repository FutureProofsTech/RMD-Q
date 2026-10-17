/* CBMC harness A (K2.4): memory safety + range + w>=n identity for the
 * fixed-schedule sparse sampler rmdq_sample_sparse_ct (c/rmdq.c).
 * (Split from the weight/determinism harness: combining the two makes the
 * propositional reduction explode; see cbmc_sampler_weight.c.)
 *
 * Build/run:
 *   cbmc --unwind 80 --bounds-check --pointer-check \
 *        docs/audit/cbmc_sampler.c c/rmdq.c
 */
#include <assert.h>

void rmdq_sample_sparse_ct(const unsigned char *rb, int n, int q, int eta,
                           int w, int *out);

int nondet_int(void);
unsigned char nondet_uchar(void);

int main(void) {
    unsigned char rb[64];
    int out1[16], outd[16];
    int i, w = nondet_int();

    for (i = 0; i < 64; i++) rb[i] = nondet_uchar();

    /* n = 16: range + identity when w >= n (mask never fires) */
    __CPROVER_assume(w >= 0 && w <= 16);
    rmdq_sample_sparse_ct(rb, 16, 3329, 2, w, out1);
    for (i = 0; i < 16; i++) {
        __CPROVER_assert(out1[i] >= 0, "A: range lo");
        __CPROVER_assert(out1[i] < 3329, "A: range hi");
    }
    rmdq_sample_sparse_ct(rb, 16, 3329, 2, 16, outd);
    for (i = 0; i < 16; i++) {
        int v = rb[i] % (2 * 2 + 1) - 2;
        v %= 3329;
        if (v < 0) v += 3329;
        __CPROVER_assert(outd[i] == v, "A: w>=n identity");
    }
    return 0;
}
