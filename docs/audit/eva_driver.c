/* Frama-C EVA campaign (K3): memory safety + absence of undefined
 * behavior over the production core functions, with bounded abstract
 * inputs (EVA is abstract interpretation: no SAT blowup, fixed loops).
 *
 * Run:
 *   frama-c -eva -eva-precision 2 -cpp-extra-args="-I c" \
 *     docs/audit/eva_driver.c c/rmdq.c c/ntt.c c/blake3.c c/chacha20.c
 *
 * Goal: 0 alarms. Sampling uses the production CT sampler only (legacy
 * is not reachable from this driver).
 */
#include <__fc_builtin.h>
#include "../../c/rmdq.h"
#include "../../c/ntt.h"

void rmdq_blake3_xof(unsigned char *out, unsigned long outlen,
                     const unsigned char *in, unsigned long inlen);
void rmdq_prf_stream(unsigned char *out, unsigned long outlen,
                     const unsigned char *in, unsigned long inlen);

static int rint12(void) { return Frama_C_interval(0, 3328); }
static int rcbd(void) { return Frama_C_interval(0, 2); }
static unsigned char rbyte(void) { return (unsigned char)Frama_C_interval(0, 255); }

static void fill(int *a, int n) { int i; for (i = 0; i < n; i++) a[i] = rint12(); }
static void fillc(int *a, int n) { int i; for (i = 0; i < n; i++) a[i] = rcbd(); }

int main(void) {
    int a[256], b[256], out[512], sh[512], A[1024], Ahat[1024]; /* k=2 matvec rides 512-wide out */
    unsigned char buf[128], packed[512], shin[32], shout[64];
    rmdq_params p;
    int i, r;

    p.n = 256; p.q = 3329; p.k = 2; p.eta = 2; p.w = 4; p.eta_e = 2; p.t = 0;

    for (i = 0; i < 32; i++) shin[i] = rbyte();
    rmdq_blake3_xof(shout, 64, shin, 32);
    rmdq_prf_stream(shout, 64, shin, 32);

    /* schoolbook / stream paths at n=16 */
    fill(a, 16); fill(b, 16);
    rmdq_poly_add(a, b, out, 16, 3329);
    rmdq_poly_sub(a, b, out, 16, 3329);
    rmdq_poly_mul(a, b, out, 16, 3329);
    rmdq_poly_mul_stream(a, b, out, 16, 3329);
    rmdq_poly_mul_ct(a, b, out, 16, 3329);
    rmdq_poly_scalar_mul(a, 7, out, 16, 3329);
    r = rmdq_norm_inf(a, 16, 3329);
    r = rmdq_weight(a, 16);

    /* NTT paths at n=256 */
    fill(a, 256);
    rmdq_ntt_fwd(a);
    rmdq_ntt_inv(a);
    fill(b, 256);
    rmdq_ntt_fwd_ct(b);
    rmdq_ntt_inv_ct(b);
    rmdq_poly_mul_ntt(a, b, out, 256, 3329);
    rmdq_poly_mul_ntt_ct(a, b, out, 256, 3329);

    /* matrix-vector (schoolbook + NTT twins); k=2: A is k*k polys = 1024 */
    fill(A, 1024); fill(sh, 512);
    rmdq_mat_vec_mul_stream(A, sh, out, &p);
    rmdq_mat_vec_mul_ct(A, sh, out, &p);
    fill(Ahat, 1024);
    rmdq_mat_vec_mul_ahat(Ahat, sh, out, &p);
    rmdq_mat_vec_mul_ntt_ct(Ahat, sh, out, &p);

    /* pack/unpack at production widths (pack domain: coeffs < 2^bits) */
    fill(a, 16);
    for (i = 0; i < 16; i++) a[i] &= (1 << 12) - 1;
    r = rmdq_pack(a, 16, 12, packed);
    r = rmdq_unpack(packed, 16, 12, out);
    for (i = 0; i < 16; i++) a[i] &= (1 << 10) - 1;
    r = rmdq_pack(a, 16, 10, packed);
    r = rmdq_unpack(packed, 16, 10, out);
    for (i = 0; i < 16; i++) a[i] &= (1 << 4) - 1;
    r = rmdq_pack(a, 16, 4, packed);
    r = rmdq_unpack(packed, 16, 4, out);

    /* compress/decompress at production widths */
    fill(a, 16);
    rmdq_compress(a, 16, 10, 3329, out);
    rmdq_decompress(out, 16, 10, 3329, out);
    rmdq_compress(a, 16, 4, 3329, out);
    rmdq_decompress(out, 16, 4, 3329, out);

    /* CBD + sparse sampler (CT) */
    for (i = 0; i < 16; i++) buf[i] = rbyte();  /* eta=3, n=16 needs 2*3*16/8 = 12 */
    rmdq_cbd(buf, 16, 2, 3329, out);
    rmdq_cbd(buf, 16, 3, 3329, out);
    for (i = 0; i < 48; i++) buf[i] = rbyte();
    rmdq_sample_sparse_ct(buf, 16, 3329, 2, 4, out);

    /* mq_eval smoke (toy dimensions, as in the CBMC harness) */
    {
        int triples[24], off[2], len[2], t = 2, N = 16;
        int ss[16];
        for (i = 0; i < 24; i++) triples[i] = Frama_C_interval(0, 16);
        off[0] = 0; len[0] = 4; off[1] = 4; len[1] = 4;
        fillc(ss, 16);
        rmdq_mq_eval(triples, off, len, t, ss, N, 3329, out);
    }
    (void)r;
    return 0;
}
