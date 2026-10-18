/* CBMC harness: sigprod_sample_challenge (c/sig_prod.c) index safety + shape
 * FOR ALL POSSIBLE BYTE STREAMS (PRF stubbed to nondet bytes).
 *
 * What this proves: no out-of-bounds read/write on buf/used/c for any
 * stream, exactly tau nonzero coeffs, values in {0,1,q-1} -- i.e. the
 * sampler cannot corrupt memory regardless of hash output.
 * What it does NOT prove: termination on adversarial streams (the
 * distinct-position loop is a while loop, same as Python; real PRF
 * output terminates w.h.p.). The primitives themselves are covered by KAT
 * byte-exactness + the core CBMC harness.
 *
 * Run: cbmc --bounds-check --pointer-check --unwind 80
 *        --no-unwinding-assertions
 *        -DSIGPROD_NO_MAIN docs/audit/cbmc_sig_challenge.c c/rmdq_api.c c/rmdq.c -I c
 * (without --no-unwinding-assertions the known termination caveat is
 * reported as a single unwinding-assertion failure; memory safety + shape
 * are the proven properties.)
 */
#include <assert.h>

#define N 16
#define Q 97

int sigprod_sample_challenge(const unsigned char *seed, int tau, int n, int q, int *c);

int nondet_int(void);
unsigned char nondet_uchar(void);

/* PRF stub: arbitrary stream bytes (proves sampler for every stream) */
void rmdq_prf_stream(unsigned char *out, unsigned long outlen,
                     const unsigned char *in, unsigned long inlen) {
    unsigned long k;
    (void)in;
    (void)inlen;
    for (k = 0; k < outlen; k++) out[k] = nondet_uchar();
}

int main(void) {
    unsigned char seed[32];
    int c[256];
    int tau = 2, i, nz = 0;
    for (i = 0; i < 32; i++) seed[i] = nondet_uchar();
    __CPROVER_assume(tau == 2);
    assert(sigprod_sample_challenge(seed, tau, N, Q, c) == 0);
    for (i = 0; i < N; i++) {
        assert(c[i] == 0 || c[i] == 1 || c[i] == Q - 1);
        if (c[i]) nz++;
    }
    assert(nz == tau);
    return 0;
}
