/* CBMC harness: memory safety of pack/unpack/cbd/compress + mq_eval.
 * Build: cbmc --bounds-check --pointer-check docs/audit/cbmc_harness.c rmdq-core...
 * NOTE: compile rmdq.c ntt.c blake3.c chacha20.c WITHOUT -Werror issues; CBMC parses C90 mostly.
 */
#include <assert.h>

int rmdq_pack(const int *coeffs, int n, int bits, unsigned char *out);
int rmdq_unpack(const unsigned char *in, int n, int bits, int *coeffs);
void rmdq_cbd(const unsigned char *buf, int n, int eta, int q, int *out);
void rmdq_compress(const int *poly, int n, int d, int q, int *out);
void rmdq_decompress(const int *comp, int n, int d, int q, int *out);
void rmdq_mq_eval(const int *triples, const int *eq_off, const int *eq_len,
                  int t, const int *s_flat, int N, int q, int *out);

int nondet_int(void);
unsigned char nondet_uchar(void);

int main(void) {
    int n = 16, bits = 12, eta = 2, q = 3329, d = 10, t = 2, N = 16;
    int coeffs[16], back[16], poly[16], comp[16], rt[16];
    unsigned char buf[64], packed[64];
    int i;
    for (i = 0; i < 16; i++) {
        coeffs[i] = nondet_int() % 4096;
        if (coeffs[i] < 0) coeffs[i] = -coeffs[i];
        poly[i] = coeffs[i] % q;
        buf[i] = nondet_uchar();
    }
    __CPROVER_assume(n == 16 && bits == 12);
    {
        int nb = rmdq_pack(coeffs, n, bits, packed);
        __CPROVER_assert(nb == 24, "pack len");
        rmdq_unpack(packed, n, bits, back);
        for (i = 0; i < n; i++) __CPROVER_assert(back[i] == coeffs[i], "pack roundtrip");
    }
    {
        unsigned char b2[8];
        for (i = 0; i < 8; i++) b2[i] = nondet_uchar();
        rmdq_cbd(b2, 4, eta, q, back);
    }
    {
        rmdq_compress(poly, n, d, q, comp);
        rmdq_decompress(comp, n, d, q, rt);
    }
    {
        int triples[24], off[2], len[2], s[16], o[2], e;
        for (i = 0; i < 24; i++) triples[i] = nondet_int() % 17;
        off[0] = 0; len[0] = 4; off[1] = 4; len[1] = 4;
        for (i = 0; i < 16; i++) { s[i] = nondet_int() % 17; if (s[i] < 0) s[i] = -s[i]; }
        /* fix triple indices into range */
        for (e = 0; e < 8; e++) {
            int vi = triples[e * 3 + 1] % 16; if (vi < 0) vi += 16;
            int vj = triples[e * 3 + 2] % 16; if (vj < 0) vj += 16;
            triples[e * 3 + 1] = vi; triples[e * 3 + 2] = vj;
        }
        rmdq_mq_eval(triples, off, len, t, s, N, q, o);
    }
    return 0;
}

/* second entry: exercise via --function main2 when needed */
void rmdq_ntt_fwd(int *a);
void rmdq_ntt_inv(int *a);
void rmdq_blake3_xof(unsigned char *out, unsigned long outlen,
                     const unsigned char *in, unsigned long inlen);
void rmdq_prf_stream(unsigned char *out, unsigned long outlen,
                     const unsigned char *in, unsigned long inlen);

int main2(void) {
    int i, a[256];
    unsigned char out[64], in[32];
    for (i = 0; i < 256; i++) a[i] = nondet_int() % 3329;
    for (i = 0; i < 256; i++) if (a[i] < 0) a[i] = -a[i];
    for (i = 0; i < 32; i++) in[i] = nondet_uchar();
    rmdq_ntt_fwd(a);
    rmdq_ntt_inv(a);
    rmdq_blake3_xof(out, 64, in, 32);
    rmdq_prf_stream(out, 64, in, 32);
    return 0;
}
