/* CBMC harness (K3): encode/decode + failure-bound invariants.
 *
 * Covers what cbmc_harness.c does not:
 *   - pack/unpack roundtrip at ALL production bit widths (4/7/10/12),
 *     with exact packed-length assertions;
 *   - norm_inf range invariant 0 <= norm_inf <= q/2 for ARBITRARY int
 *     inputs (the centered representative used by the failure analysis);
 *   - weight range invariant 0 <= weight <= n;
 *   - compress/decompress range invariants and the exact centered
 *     round-trip error bounds used by the FO failure analysis (computed
 *     exhaustively over [0,q) in ref/; asserted here symbolically):
 *     d=1: <=832, d=4: <=104, d=10: <=2, d=11: <=1.
 *
 * Build/run:
 *   cbmc --unwind 80 --bounds-check --pointer-check \
 *        docs/audit/cbmc_harness_bits.c c/rmdq.c
 */
#include <assert.h>

int rmdq_pack(const int *coeffs, int n, int bits, unsigned char *out);
int rmdq_unpack(const unsigned char *in, int n, int bits, int *coeffs);
int rmdq_norm_inf(const int *a, int n, int q);
int rmdq_weight(const int *a, int n);
void rmdq_compress(const int *poly, int n, int d, int q, int *out);
void rmdq_decompress(const int *comp, int n, int d, int q, int *out);

int nondet_int(void);

static int cdist(int x, int y, int q) {
    int d = (x - y + q / 2) % q;
    if (d < 0) d += q;
    return d - q / 2 < 0 ? -(d - q / 2) : d - q / 2;
}

int main(void) {
    const int n = 16, q = 3329;
    int coeffs[16], back[16], raw[16];
    unsigned char packed[64];
    int i, b;

    /* pack/unpack roundtrip at all production widths */
    for (b = 0; b < 4; b++) {
        int bits = (b == 0) ? 4 : (b == 1) ? 7 : (b == 2) ? 10 : 12;
        int nb;
        for (i = 0; i < n; i++) {
            coeffs[i] = nondet_int();
            __CPROVER_assume(coeffs[i] >= 0 && coeffs[i] < (1 << bits));
        }
        nb = rmdq_pack(coeffs, n, bits, packed);
        __CPROVER_assert(nb == (n * bits + 7) / 8, "pack length");
        rmdq_unpack(packed, n, bits, back);
        for (i = 0; i < n; i++) __CPROVER_assert(back[i] == coeffs[i], "roundtrip");
    }

    /* pack/unpack at ALL widths 1..16, n=8 (symbolic bits) */
    {
        int bits = nondet_int(), nb;
        __CPROVER_assume(bits >= 1 && bits <= 16);
        for (i = 0; i < 8; i++) {
            coeffs[i] = nondet_int();
            __CPROVER_assume(coeffs[i] >= 0 && coeffs[i] < (1 << bits));
        }
        nb = rmdq_pack(coeffs, 8, bits, packed);
        __CPROVER_assert(nb == (8 * bits + 7) / 8, "pack length (symbolic bits)");
        rmdq_unpack(packed, 8, bits, back);
        for (i = 0; i < 8; i++) __CPROVER_assert(back[i] == coeffs[i], "roundtrip (symbolic bits)");
    }

    /* compress/decompress at toy q=97, symbolic d */
    {
        int d = nondet_int(), comp2[16], rt2[16];
        __CPROVER_assume(d >= 1 && d <= 6);
        for (i = 0; i < n; i++) {
            coeffs[i] = nondet_int();
            __CPROVER_assume(coeffs[i] >= 0 && coeffs[i] < 97);
        }
        rmdq_compress(coeffs, n, d, 97, comp2);
        for (i = 0; i < n; i++) {
            __CPROVER_assert(comp2[i] >= 0, "compress toy lower");
            __CPROVER_assert(comp2[i] < (1 << d), "compress toy < 2^d");
        }
        rmdq_decompress(comp2, n, d, 97, rt2);
        for (i = 0; i < n; i++) {
            __CPROVER_assert(rt2[i] >= 0, "decompress toy lower");
            __CPROVER_assert(rt2[i] < 97, "decompress toy < q");
            __CPROVER_assert(cdist(coeffs[i], rt2[i], 97) <= (97 >> (d + 1)) + 1, "toy error bound");
        }
    }

    /* norm_inf / weight invariants for arbitrary inputs */
    for (i = 0; i < n; i++) raw[i] = nondet_int();
    {
        int ni = rmdq_norm_inf(raw, n, q);
        __CPROVER_assert(ni >= 0, "norm_inf lower");
        __CPROVER_assert(ni <= q / 2, "norm_inf <= q/2");
        __CPROVER_assert(ni <= 1664, "norm_inf <= 1664");
        __CPROVER_assert(rmdq_weight(raw, n) >= 0, "weight lower");
        __CPROVER_assert(rmdq_weight(raw, n) <= n, "weight <= n");
    }

    /* compress/decompress: range + exact centered round-trip error */
    for (i = 0; i < n; i++) {
        coeffs[i] = nondet_int() % q;
        if (coeffs[i] < 0) coeffs[i] += q;
    }
    for (b = 0; b < 4; b++) {
        int d = (b == 0) ? 1 : (b == 1) ? 4 : (b == 2) ? 10 : 11;
        int lim = (b == 0) ? 832 : (b == 1) ? 104 : (b == 2) ? 2 : 1;
        int comp[16], rt[16];
        rmdq_compress(coeffs, n, d, q, comp);
        for (i = 0; i < n; i++) {
            __CPROVER_assert(comp[i] >= 0, "compress lower");
            __CPROVER_assert(comp[i] < (1 << d), "compress < 2^d");
        }
        rmdq_decompress(comp, n, d, q, rt);
        for (i = 0; i < n; i++) {
            __CPROVER_assert(rt[i] >= 0, "decompress lower");
            __CPROVER_assert(rt[i] < q, "decompress < q");
            __CPROVER_assert(cdist(coeffs[i], rt[i], q) <= lim, "roundtrip error bound");
        }
    }
    return 0;
}
