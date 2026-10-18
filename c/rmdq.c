/* Portable C90 implementation. No malloc, no float. */
#include "rmdq.h"
#include "rmdq_declass.h"
#ifdef __AVX2__
#include <immintrin.h>
#endif

void rmdq_mat_vec_mul_stream(const int *A, const int *s, int *out, const rmdq_params *p);

/*@ requires n >= 0 && 0 < q <= 1000000000;
    requires \valid_read(a + (0..n-1)) && \valid_read(b + (0..n-1));
    requires \valid(out + (0..n-1));
    requires \forall integer i; 0 <= i < n ==> 0 <= a[i] < q && 0 <= b[i] < q;
    requires \separated(a + (0..n-1), b + (0..n-1), out + (0..n-1));
    assigns out[0..n-1];
    ensures \forall integer i; 0 <= i < n ==> out[i] == (a[i] + b[i]) % q;
*/
void rmdq_poly_add(const int *a, const int *b, int *out, int n, int q) {
    int i;
    /*@ loop invariant 0 <= i <= n;
        loop invariant \forall integer j; 0 <= j < i ==>
          out[j] == (a[j] + b[j]) % q;
        loop assigns i, out[0..n-1];
        loop variant n - i;
    */
    for (i = 0; i < n; i++) {
        /* contract domain: 0 <= a,b < q, so v in [0, 2q): one branchless
         * conditional subtract, no integer division. */
        int v = a[i] + b[i];
        v -= q;
        v += (int)((unsigned)v >> 31) * q;
        out[i] = v;
    }
}

/*@ requires n >= 0 && 0 < q <= 1000000000;
    requires \valid_read(a + (0..n-1)) && \valid_read(b + (0..n-1));
    requires \valid(out + (0..n-1));
    requires \forall integer i; 0 <= i < n ==> 0 <= a[i] < q && 0 <= b[i] < q;
    requires \separated(a + (0..n-1), b + (0..n-1), out + (0..n-1));
    assigns out[0..n-1];
    ensures \forall integer i; 0 <= i < n ==>
              out[i] == ((a[i] - b[i]) % q < 0 ? (a[i] - b[i]) % q + q
                                                : (a[i] - b[i]) % q);
*/
void rmdq_poly_sub(const int *a, const int *b, int *out, int n, int q) {
    int i;
    /*@ loop invariant 0 <= i <= n;
        loop invariant \forall integer j; 0 <= j < i ==>
          out[j] == ((a[j] - b[j]) % q < 0 ? (a[j] - b[j]) % q + q
                                            : (a[j] - b[j]) % q);
        loop assigns i, out[0..n-1];
        loop variant n - i;
    */
    for (i = 0; i < n; i++) {
        int v = a[i] - b[i];
        v %= q;
        if (v < 0) v += q;
        out[i] = v;
    }
}

void rmdq_poly_mul(const int *a, const int *b, int *out, int n, int q) {
    int tmp[512]; /* 2*256 max */
    int i, j;
    for (i = 0; i < 2 * n; i++) tmp[i] = 0;
    for (i = 0; i < n; i++) {
        if (a[i] == 0) continue;
        for (j = 0; j < n; j++) {
            if (b[j] == 0) continue;
            tmp[i + j] = (tmp[i + j] + a[i] * b[j]) % q;
        }
    }
    for (i = 0; i < n; i++) out[i] = tmp[i];
    for (i = n; i < 2 * n; i++) {
        out[i - n] -= tmp[i];
        out[i - n] %= q;
        if (out[i - n] < 0) out[i - n] += q;
    }
}

/* Streaming: per-output-coeff accumulation, O(1) stack besides output.
 * For out[k]: sum over j of a[j]*b[k-j] (j<=k) minus sum over j of a[j]*b[k-j+n]
 * (wrap with negacyclic sign). Single mod per coeff. Output identical. */
void rmdq_poly_mul_stream(const int *a, const int *b, int *out, int n, int q) {
    int k, j;
    for (k = 0; k < n; k++) {
        long sum = 0;
        for (j = 0; j < n; j++) {
            if (a[j] == 0) continue;
            {
                int bj1 = k - j;
                if (bj1 >= 0 && b[bj1]) sum += (long)a[j] * b[bj1];
            }
            {
                int bj2 = k - j + n;
                if (bj2 >= 0 && bj2 < n && b[bj2]) sum -= (long)a[j] * b[bj2];
            }
        }
        {
            long v = sum % q;
            if (v < 0) v += q;
            out[k] = (int)v;
        }
    }
}

/*@ requires n >= 0 && q > 0;
    requires \valid_read(a + (0..n-1));
    assigns \nothing;
    ensures 0 <= \result <= q / 2;
*/
int rmdq_norm_inf(const int *a, int n, int q) {
    int m = 0, i;
    /*@ loop invariant 0 <= i <= n;
        loop invariant 0 <= m <= q / 2;
        loop assigns i, m;
        loop variant n - i;
    */
    for (i = 0; i < n; i++) {
        int c = a[i] % q;
        if (c < 0) c += q;
        if (c > q / 2) c = c - q;
        if (c < 0) c = -c;
        if (c > m) m = c;
    }
    return m;
}

/*@ requires n >= 0;
    requires \valid_read(a + (0..n-1));
    assigns \nothing;
    ensures 0 <= \result <= n;
*/
int rmdq_weight(const int *a, int n) {
    int w = 0, i;
    /*@ loop invariant 0 <= i <= n;
        loop invariant 0 <= w <= i;
        loop assigns i, w;
        loop variant n - i;
    */
    for (i = 0; i < n; i++) if (a[i] != 0) w++;
    return w;
}

void rmdq_mat_vec_mul(const int *A, const int *s, int *out, const rmdq_params *p) {
    /* Legacy buffered variant kept for compat; forwards to streaming core
     * so all callers get O(1) stack even if not yet switched. */
    rmdq_mat_vec_mul_stream(A, s, out, p);
}

/* out[i][t] = sum_j sum_u A[i][j][u] * s[j][(t-u) mod n, negacyclic].
 * Sparse-skipping (fast) variant; see _ct for branch-free. */
void rmdq_mat_vec_mul_stream(const int *A, const int *s, int *out, const rmdq_params *p) {
    int i, j, t, u;
    for (i = 0; i < p->k; i++) {
        for (t = 0; t < p->n; t++) {
            long sum = 0;
            for (j = 0; j < p->k; j++) {
                const int *aij = A + (i * p->k + j) * p->n;
                const int *sj = s + j * p->n;
                for (u = 0; u < p->n; u++) {
                    int a = aij[u];
                    if (!a) continue;
                    {
                        int v = t - u;
                        if (v >= 0) {
                            if (sj[v]) sum += (long)a * sj[v];
                        } else {
                            v += p->n;
                            if (sj[v]) sum -= (long)a * sj[v];
                        }
                    }
                }
            }
            {
                long v = sum % p->q;
                if (v < 0) v += p->q;
                out[i * p->n + t] = (int)v;
            }
        }
    }
}

/* Branch-free mat-vec: same math, no zero-skips. Fixed trip counts. */
void rmdq_mat_vec_mul_ct(const int *A, const int *s, int *out, const rmdq_params *p) {
    int i, j, t, u;
    for (i = 0; i < p->k; i++) {
        for (t = 0; t < p->n; t++) {
            long sum = 0;
            for (j = 0; j < p->k; j++) {
                const int *aij = A + (i * p->k + j) * p->n;
                const int *sj = s + j * p->n;
                for (u = 0; u < p->n; u++) {
                    int v = t - u;
                    int sv = (v >= 0) ? sj[v] : sj[v + p->n];
                    int sgn = (v >= 0) ? 1 : -1;
                    sum += (long)sgn * aij[u] * sv;
                }
            }
            {
                long v = sum % p->q;
                if (v < 0) v += p->q;
                out[i * p->n + t] = (int)v;
            }
        }
    }
}

/* Branch-free shape: identical arithmetic, no `if (x==0) continue`, no early
 * exits. Inner loop always executes n iterations with masked add via multiply
 * by (a[i]!=0)&(b[j]!=0) expressed branchlessly. Note: `?:` compiles to cmov
 * at O2 on x86_64/ARM; verify disassembly for prod. Accumulates in long. */
void rmdq_poly_mul_ct(const int *a, const int *b, int *out, int n, int q) {
    int k, j;
    for (k = 0; k < n; k++) {
        long sum = 0;
        for (j = 0; j < n; j++) {
            int aj = a[j];
            int b1 = k - j;
            int v1 = (b1 >= 0) ? b[b1] : 0;
            int b2 = k - j + n;
            int v2 = (b2 >= 0 && b2 < n) ? b[b2] : 0;
            /* branchless: mask selects, arithmetic always runs */
            sum += (long)aj * v1;
            sum -= (long)aj * v2;
        }
        {
            long v = sum % q;
            if (v < 0) v += q;
            out[k] = (int)v;
        }
    }
}

void rmdq_mq_eval(const int *triples, const int *eq_off, const int *eq_len,
                  int t, const int *s_flat, int N, int q, int *out) {
    int e, j;
    (void)N;
    for (e = 0; e < t; e++) {
        long acc = 0;
        for (j = 0; j < eq_len[e]; j++) {
            int c = triples[(eq_off[e] + j) * 3];
            int vi = triples[(eq_off[e] + j) * 3 + 1];
            int vj = triples[(eq_off[e] + j) * 3 + 2];
            if (vj == -1) acc += (long)c * s_flat[vi];
            else acc += (long)(((long)c * s_flat[vi]) % q) * s_flat[vj];
        }
        out[e] = (int)(acc % q);
    }
}

void rmdq_poly_scalar_mul(const int *a, int c, int *out, int n, int q) {
    int i;
    for (i = 0; i < n; i++) out[i] = (int)(((long)a[i] * c) % q);
}

#ifdef __AVX2__
/* K8 CBD_2 fast path: 8 coefficients per 32-bit word (4 stream bytes),
 * nibble k = coefficient k, d = bit0 + bit1 - bit2 - bit3 of the nibble
 * (the eta=2 left/right 2-bit sums), masked add exactly as scalar.
 * Fixed loop, shifts/masks only; no tables, no data branches. */
static void rmdq_cbd2_avx2(const unsigned char *buf, int n, int q, int *out) {
    const __m256i sh = _mm256_setr_epi32(0, 4, 8, 12, 16, 20, 24, 28);
    const __m256i one = _mm256_set1_epi32(1);
    const __m256i qv = _mm256_set1_epi32(q);
    int i;
    for (i = 0; i + 8 <= n; i += 8) {
        unsigned int w;
        __m256i x, d, t;
        w = (unsigned int)buf[i / 2]
          | ((unsigned int)buf[i / 2 + 1] << 8)
          | ((unsigned int)buf[i / 2 + 2] << 16)
          | ((unsigned int)buf[i / 2 + 3] << 24);
        x = _mm256_srlv_epi32(_mm256_set1_epi32((int)w), sh);
        t = _mm256_and_si256(x, one);
        d = _mm256_add_epi32(t, _mm256_and_si256(_mm256_srli_epi32(x, 1), one));
        d = _mm256_sub_epi32(d, _mm256_and_si256(_mm256_srli_epi32(x, 2), one));
        d = _mm256_sub_epi32(d, _mm256_and_si256(_mm256_srli_epi32(x, 3), one));
        _mm256_storeu_si256((__m256i *)(out + i),
                            _mm256_add_epi32(d, _mm256_and_si256(qv, _mm256_srai_epi32(d, 31))));
    }
    for (; i < n; i++) {
        int bitpos0 = 4 * i;
        int d = ((buf[bitpos0 >> 3] >> (bitpos0 & 7)) & 1)
              + ((buf[(bitpos0 + 1) >> 3] >> ((bitpos0 + 1) & 7)) & 1)
              - ((buf[(bitpos0 + 2) >> 3] >> ((bitpos0 + 2) & 7)) & 1)
              - ((buf[(bitpos0 + 3) >> 3] >> ((bitpos0 + 3) & 7)) & 1);
        out[i] = d + (q & (d >> 31));
    }
}
#endif

void rmdq_cbd(const unsigned char *buf, int n, int eta, int q, int *out) {    /* Kyber-style CBD_eta: d = sum_{j<eta} bit(2*i*eta+j) - bit((2*i+1)*eta+j).
     * Branch-free: fixed loops, bit ops only. buf layout: consecutive bits. */
    int i, j;
    /* K4.4: d in [-eta, eta]; for eta < q one masked add is exactly % q
       (no idiv; the old `d %= q` was a per-coefficient division), else the
       general modulo (parameters are public -- branch is not on data). */
    int fast = (eta < q);
#ifdef __AVX2__
    if (fast && eta == 2) { rmdq_cbd2_avx2(buf, n, q, out); return; }
#endif
    for (i = 0; i < n; i++) {
        int d = 0;
        for (j = 0; j < eta; j++) {
            int bitpos0 = (2 * i * eta + j);
            int bitpos1 = ((2 * i + 1) * eta + j);
            int b0 = (buf[bitpos0 >> 3] >> (bitpos0 & 7)) & 1;
            int b1 = (buf[bitpos1 >> 3] >> (bitpos1 & 7)) & 1;
            d += b0 - b1;
        }
        if (fast) {
            d += q & (d >> 31);
        } else {
            d %= q;
            if (d < 0) d += q;
        }
        out[i] = d;
    }
}

/* K8 scalar-specialized codec bodies for the frozen production bit widths
 * (12/10/4/3). Exact same LSB-first stream as the generic accumulator
 * (grouping whole coeffs into fixed words), byte-identical by construction
 * and by the differential test in codec_diff. Whole-group dispatch only
 * (n a multiple of the group size), generic path otherwise. */
/* K15: helper contracts make rmdq_pack/unpack WP-provable again after the
 * K8 fast paths (the inlined dispatch goal exceeded SMT patience). Each
 * helper proves its own length contract; the dispatcher then closes by
 * arithmetic only. */
/*@ requires n >= 0 && n % 2 == 0;
    requires \valid_read(c + (0..n-1));
    requires \valid(out + (0..(3*n)/2 - 1));
    requires \forall integer k; 0 <= k < n ==> 0 <= c[k] < 4096;
    assigns out[0..(3*n)/2 - 1];
    ensures \result == (3*n)/2;
*/
static int pack12_fast(const int *c, int n, unsigned char *out) {
    int i, oi = 0;
    /*@ loop invariant 0 <= i <= n;
        loop invariant i % 2 == 0;
        loop invariant oi == (3 * i) / 2;
        loop assigns i, oi, out[0..(3*n)/2 - 1];
        loop variant n - i;
    */
    for (i = 0; i < n; i += 2) {
        unsigned int t = ((unsigned int)c[i] & 0xFFFu) |
                         (((unsigned int)c[i + 1] & 0xFFFu) << 12);
        out[oi++] = (unsigned char)(t & 0xFFu);
        out[oi++] = (unsigned char)((t >> 8) & 0xFFu);
        out[oi++] = (unsigned char)(t >> 16);
    }
    return oi;
}
/*@ requires n >= 0 && n % 2 == 0;
    requires \valid_read(in + (0..(3*n)/2 - 1));
    requires \valid(coeffs + (0..n-1));
    assigns coeffs[0..n-1];
    ensures \result == (3*n)/2;
*/
static int unpack12_fast(const unsigned char *in, int n, int *coeffs) {
    int i, ii = 0;
    /*@ loop invariant 0 <= i <= n;
        loop invariant i % 2 == 0;
        loop invariant ii == (3 * i) / 2;
        loop assigns i, ii, coeffs[0..n-1];
        loop variant n - i;
    */
    for (i = 0; i < n; i += 2) {
        unsigned int t = (unsigned int)in[ii] |
                         ((unsigned int)in[ii + 1] << 8) |
                         ((unsigned int)in[ii + 2] << 16);
        coeffs[i] = (int)(t & 0xFFFu);
        coeffs[i + 1] = (int)((t >> 12) & 0xFFFu);
        ii += 3;
    }
    return ii;
}
/*@ requires n >= 0 && n % 4 == 0;
    requires \valid_read(c + (0..n-1));
    requires \valid(out + (0..(5*n)/4 - 1));
    requires \forall integer k; 0 <= k < n ==> 0 <= c[k] < 1024;
    assigns out[0..(5*n)/4 - 1];
    ensures \result == (5*n)/4;
*/
static int pack10_fast(const int *c, int n, unsigned char *out) {
    int i, oi = 0;
    /*@ loop invariant 0 <= i <= n;
        loop invariant i % 4 == 0;
        loop invariant oi == (5 * i) / 4;
        loop assigns i, oi, out[0..(5*n)/4 - 1];
        loop variant n - i;
    */
    for (i = 0; i < n; i += 4) {
        unsigned long w = ((unsigned long)c[i] & 0x3FFuL) |
                          (((unsigned long)c[i + 1] & 0x3FFuL) << 10) |
                          (((unsigned long)c[i + 2] & 0x3FFuL) << 20);
        unsigned long c3 = (unsigned long)c[i + 3] & 0x3FFuL;
        out[oi++] = (unsigned char)(w & 0xFFuL);
        out[oi++] = (unsigned char)((w >> 8) & 0xFFuL);
        out[oi++] = (unsigned char)((w >> 16) & 0xFFuL);
        out[oi++] = (unsigned char)(((w >> 24) & 0x3FuL) | ((c3 & 0x3uL) << 6));
        out[oi++] = (unsigned char)((c3 >> 2) & 0xFFuL);
    }
    return oi;
}
/*@ requires n >= 0 && n % 4 == 0;
    requires \valid_read(in + (0..(5*n)/4 - 1));
    requires \valid(coeffs + (0..n-1));
    assigns coeffs[0..n-1];
    ensures \result == (5*n)/4;
*/
static int unpack10_fast(const unsigned char *in, int n, int *coeffs) {
    int i, ii = 0;
    /*@ loop invariant 0 <= i <= n;
        loop invariant i % 4 == 0;
        loop invariant ii == (5 * i) / 4;
        loop assigns i, ii, coeffs[0..n-1];
        loop variant n - i;
    */
    for (i = 0; i < n; i += 4) {
        unsigned long w = (unsigned long)in[ii] |
                          ((unsigned long)in[ii + 1] << 8) |
                          ((unsigned long)in[ii + 2] << 16) |
                          ((unsigned long)in[ii + 3] << 24);
        unsigned long b4 = (unsigned long)in[ii + 4];
        coeffs[i] = (int)(w & 0x3FFuL);
        coeffs[i + 1] = (int)((w >> 10) & 0x3FFuL);
        coeffs[i + 2] = (int)((w >> 20) & 0x3FFuL);
        coeffs[i + 3] = (int)(((w >> 30) | (b4 << 2)) & 0x3FFuL);
        ii += 5;
    }
    return ii;
}
/*@ requires n >= 0 && n % 2 == 0;
    requires \valid_read(c + (0..n-1));
    requires \valid(out + (0..n/2 - 1));
    requires \forall integer k; 0 <= k < n ==> 0 <= c[k] < 16;
    assigns out[0..n/2 - 1];
    ensures \result == n/2;
*/
static int pack4_fast(const int *c, int n, unsigned char *out) {
    int i, oi = 0;
    /*@ loop invariant 0 <= i <= n;
        loop invariant i % 2 == 0;
        loop invariant oi == i / 2;
        loop assigns i, oi, out[0..n/2 - 1];
        loop variant n - i;
    */
    for (i = 0; i < n; i += 2) {
        out[oi++] = (unsigned char)(((unsigned int)c[i] & 0xFu) |
                                    (((unsigned int)c[i + 1] & 0xFu) << 4));
    }
    return oi;
}
/*@ requires n >= 0 && n % 2 == 0;
    requires \valid_read(in + (0..n/2 - 1));
    requires \valid(coeffs + (0..n-1));
    assigns coeffs[0..n-1];
    ensures \result == n/2;
*/
static int unpack4_fast(const unsigned char *in, int n, int *coeffs) {
    int i, ii = 0;
    /*@ loop invariant 0 <= i <= n;
        loop invariant i % 2 == 0;
        loop invariant ii == i / 2;
        loop assigns i, ii, coeffs[0..n-1];
        loop variant n - i;
    */
    for (i = 0; i < n; i += 2) {
        unsigned int t = in[ii++];
        coeffs[i] = (int)(t & 0xFu);
        coeffs[i + 1] = (int)((t >> 4) & 0xFu);
    }
    return ii;
}
/*@ requires n >= 0 && n % 8 == 0;
    requires \valid_read(c + (0..n-1));
    requires \valid(out + (0..(3*n)/8 - 1));
    requires \forall integer k; 0 <= k < n ==> 0 <= c[k] < 8;
    assigns out[0..(3*n)/8 - 1];
    ensures \result == (3*n)/8;
*/
static int pack3_fast(const int *c, int n, unsigned char *out) {
    int i, oi = 0;
    /*@ loop invariant 0 <= i <= n;
        loop invariant i % 8 == 0;
        loop invariant oi == (3 * i) / 8;
        loop assigns i, oi, out[0..(3*n)/8 - 1];
        loop variant n - i;
    */
    for (i = 0; i < n; i += 8) {
        unsigned long t =
            ((unsigned long)c[i] & 7u) |
            (((unsigned long)c[i + 1] & 7u) << 3) |
            (((unsigned long)c[i + 2] & 7u) << 6) |
            (((unsigned long)c[i + 3] & 7u) << 9) |
            (((unsigned long)c[i + 4] & 7u) << 12) |
            (((unsigned long)c[i + 5] & 7u) << 15) |
            (((unsigned long)c[i + 6] & 7u) << 18) |
            (((unsigned long)c[i + 7] & 7u) << 21);
        out[oi++] = (unsigned char)(t & 0xFFu);
        out[oi++] = (unsigned char)((t >> 8) & 0xFFu);
        out[oi++] = (unsigned char)((t >> 16) & 0xFFu);
    }
    return oi;
}
/*@ requires n >= 0 && n % 8 == 0;
    requires \valid_read(in + (0..(3*n)/8 - 1));
    requires \valid(coeffs + (0..n-1));
    assigns coeffs[0..n-1];
    ensures \result == (3*n)/8;
*/
static int unpack3_fast(const unsigned char *in, int n, int *coeffs) {
    int i, ii = 0;
    /*@ loop invariant 0 <= i <= n;
        loop invariant i % 8 == 0;
        loop invariant ii == (3 * i) / 8;
        loop assigns i, ii, coeffs[0..n-1];
        loop variant n - i;
    */
    for (i = 0; i < n; i += 8) {
        unsigned long t = (unsigned long)in[ii] |
                          ((unsigned long)in[ii + 1] << 8) |
                          ((unsigned long)in[ii + 2] << 16);
        coeffs[i] = (int)(t & 7u);
        coeffs[i + 1] = (int)((t >> 3) & 7u);
        coeffs[i + 2] = (int)((t >> 6) & 7u);
        coeffs[i + 3] = (int)((t >> 9) & 7u);
        coeffs[i + 4] = (int)((t >> 12) & 7u);
        coeffs[i + 5] = (int)((t >> 15) & 7u);
        coeffs[i + 6] = (int)((t >> 18) & 7u);
        coeffs[i + 7] = (int)((t >> 21) & 7u);
        ii += 3;
    }
    return ii;
}

/*@ requires n >= 0 && 1 <= bits <= 16;
    requires \valid_read(coeffs + (0..n-1));
    requires \valid(out + (0..(n * bits + 7) / 8 - 1));
    requires \forall integer i; 0 <= i < n ==> 0 <= coeffs[i] < (1 << bits);
    assigns out[0..(n * bits + 7) / 8 - 1];
    ensures \result == (n * bits + 7) / 8;
*/
int rmdq_pack(const int *coeffs, int n, int bits, unsigned char *out) {
    long acc = 0;
    int accbits = 0, oi = 0, i;
    if (bits == 12 && (n % 2) == 0) return pack12_fast(coeffs, n, out);
    if (bits == 10 && (n % 4) == 0) return pack10_fast(coeffs, n, out);
    if (bits == 4 && (n % 2) == 0) return pack4_fast(coeffs, n, out);
    if (bits == 3 && (n % 8) == 0) return pack3_fast(coeffs, n, out);
    /*@ loop invariant 0 <= i <= n;
        loop invariant 0 <= accbits < 8;
        loop invariant 8 * oi + accbits == i * bits;
        loop assigns i, oi, acc, accbits, out[0..(n * bits + 7) / 8 - 1];
        loop variant n - i;
    */
    for (i = 0; i < n; i++) {
        acc |= (long)(coeffs[i] & ((1 << bits) - 1)) << accbits;
        accbits += bits;
        /*@ loop invariant accbits >= 0;
            loop invariant 8 * oi + accbits ==
              \at(8 * oi + accbits, LoopEntry);
            loop assigns oi, acc, accbits, out[0..(n * bits + 7) / 8 - 1];
            loop variant accbits;
        */
        while (accbits >= 8) {
            out[oi++] = (unsigned char)(acc & 0xFF);
            acc >>= 8;
            accbits -= 8;
        }
    }
    if (accbits) out[oi++] = (unsigned char)(acc & 0xFF);
    return oi;
}

/*@ requires n >= 0 && 1 <= bits <= 16;
    requires \valid_read(in + (0..(n * bits + 7) / 8 - 1));
    requires \valid(coeffs + (0..n-1));
    assigns coeffs[0..n-1];
    ensures \result == (n * bits + 7) / 8;
*/
int rmdq_unpack(const unsigned char *in, int n, int bits, int *coeffs) {    long acc = 0;
    int accbits = 0, ii = 0, i;
    int mask = (1 << bits) - 1;
    if (bits == 12 && (n % 2) == 0) return unpack12_fast(in, n, coeffs);
    if (bits == 10 && (n % 4) == 0) return unpack10_fast(in, n, coeffs);
    if (bits == 4 && (n % 2) == 0) return unpack4_fast(in, n, coeffs);
    if (bits == 3 && (n % 8) == 0) return unpack3_fast(in, n, coeffs);
    /*@ loop invariant 0 <= i <= n;
        loop invariant 0 <= accbits < 8;
        loop invariant 8 * ii == i * bits + accbits;
        loop assigns i, ii, acc, accbits, coeffs[0..n-1];
        loop variant n - i;
    */
    for (i = 0; i < n; i++) {
        /*@ loop invariant 0 <= accbits < bits + 8;
            loop invariant 8 * ii == i * bits + accbits;
            loop assigns ii, acc, accbits;
            loop variant bits - accbits;
        */
        while (accbits < bits) {
            acc |= (long)in[ii++] << accbits;
            accbits += 8;
        }
        coeffs[i] = (int)(acc & mask);
        acc >>= bits;
        accbits -= bits;
    }
    return ii;
}

void rmdq_sample_sparse_rb(const unsigned char *rb, int rblen,
                           int n, int q, int eta, int w, int *out) {
/* Mirrors Python sample_sparse_poly exactly: values from leading bytes,
 * then a partial Fisher-Yates subset over the trailing stream (1-byte
 * words, exact rejection, cycling mod rblen). Deterministic and C/Python
 * byte-identical. VARIABLE-TIME (branches on stream; unbounded on
 * adversarial streams): retained for historical KATs and offense probes.
 * Production callers use rmdq_sample_sparse_ct. Compiled out under
 * RMDQ_NO_LEGACY. */
#ifndef RMDQ_NO_LEGACY
    int sel[256], keep[256], cnt = 0;
    int i, used;
    for (i = 0; i < n; i++) {
        int b = rb[i] % (2 * eta + 1);
        int v = b - eta;
        out[i] = v;
        if (v != 0) cnt++;
        sel[i] = i;
    }
    if (cnt > w) {
        used = n;
        for (i = 0; i < w; i++) {
            int m = n - i, bound = 256 - (256 % m), b, j, t;
            do {
                b = rb[used % rblen];
                used++;
            } while (b >= bound);
            j = i + (b % m);
            t = sel[i];
            sel[i] = sel[j];
            sel[j] = t;
        }
        for (i = 0; i < n; i++) keep[i] = 0;
        for (i = 0; i < w; i++) keep[sel[i]] = 1;
        for (i = 0; i < n; i++) if (!keep[i]) out[i] = 0;
    }
    for (i = 0; i < n; i++) {
        out[i] %= q;
        if (out[i] < 0) out[i] += q;
    }
#else
    (void)rb; (void)rblen; (void)n; (void)q; (void)eta; (void)w; (void)out;
#endif
}

/* value byte b -> v = (b mod (2*eta+1)) - eta, without integer division
 * on secret bytes: for the shipped eta in {1,2,3} the modulo is done with
 * a public-divisor multiply-shift (exact for all b < 256: magic m, shift
 * s with b*e < 2^s, e = m*D - 2^s; D=3: 171/9 e=1; D=5: 205/10 e=1;
 * D=7: 293/11 e=3). The switch is on the public parameter D only; the
 * fallback keeps exact semantics for any other eta. KAT byte-identical:
 * the old expression was `(int)(rb[...] % (2*eta+1))`. */
static int rmdq_val_mod(unsigned int b, int eta) {
    unsigned int d = (unsigned int)(2 * eta + 1), r;
    switch (d) {
    case 1:  r = 0; break;
    case 3:  r = b - 3u * ((b * 171u) >> 9); break;
    case 5:  r = b - 5u * ((b * 205u) >> 10); break;
    case 7:  r = b - 7u * ((b * 293u) >> 11); break;
    default: r = b % d; break;
    }
    return (int)r - eta;
}

void rmdq_sample_sparse_ct(const unsigned char *rb, int n, int q, int eta,
                           int w, int *out) {
/* Fixed-schedule sparse sampler (production path, K2.3 replacement for the
 * variable-time Fisher-Yates twin above). Stream: 3n bytes = n value bytes
 * (v = b%(2*eta+1)-eta) + 2n key bytes (16-bit little-endian keys).
 * Selection: rank_p = #{q : (key_q,q) < (key_p,p)} under the total order
 * (key, position); keep rank < w. Count via unsigned borrow, fixed access
 * pattern, no branches on the stream, no secret-indexed stores, and no
 * rejection loop (fixed 3n-byte consumption, always terminates).
 * Distribution: i.i.d. keys -> uniform random order (exchangeability) ->
 * uniform w-subset; values v = (b mod (2*eta+1)) - eta with b i.i.d.
 * bytes (b < 256; for eta=2 the law is exactly 52/256 on -2 and 51/256
 * elsewhere -- E v = -2/256 is public and subtractable, E v^2 = 514/256;
 * mean-shift/second-moment accounting is pinned in tests/test_estimator_pins).
 * Bit-identical to Python sample_sparse_poly_ct.
 * K15: ck[] is kept XOR-biased (^2^31) so the rank test is one signed
 * cmpgt + sub per 8 lanes, and the AVX2 path sweeps ck[] once per FOUR
 * positions with four accumulators (shared loads; the bias cancels in
 * the scalar subtraction borrow count, so the schedule and the result
 * are unchanged -- still sequential reads, no secret-indexed memory).
 * K15b: no integer division on secret bytes anywhere in the function --
 * the value modulo uses `rmdq_val_mod` (public-divisor multiply-shift)
 * and the reduction `v %= q` is skipped whenever q > eta (all deployed
 * sets: q in {3329, 8380417}, |v| <= eta), where it is a proven no-op;
 * it is kept only for the q <= eta corner.  Byte-identical output. */
    unsigned int ck[256];
    int n2 = 1, p, i;
    while (n2 < n) n2 *= 2;
    for (p = 0; p < n; p++) {
        unsigned int k16 = (unsigned int)rb[n + 2 * p] |
                           ((unsigned int)rb[n + 2 * p + 1] << 8);
        ck[p] = ((k16 << 8) | (unsigned int)p) ^ 0x80000000u;
    }
    for (p = n; p < n2; p++)
        ck[p] = (0x1000000u | (unsigned int)p) ^ 0x80000000u;
#ifdef __AVX2__
    if (n2 >= 8) {
        int pp = 0;
        for (; pp + 4 <= n; pp += 4) {
            __m256i cp0 = _mm256_set1_epi32((int)ck[pp]);
            __m256i cp1 = _mm256_set1_epi32((int)ck[pp + 1]);
            __m256i cp2 = _mm256_set1_epi32((int)ck[pp + 2]);
            __m256i cp3 = _mm256_set1_epi32((int)ck[pp + 3]);
            __m256i a0 = _mm256_setzero_si256();
            __m256i a1 = a0, a2 = a0, a3 = a0;
            int t[8], k;
            for (i = 0; i < n2; i += 8) {
                __m256i c = _mm256_loadu_si256((const __m256i *)(const void *)(ck + i));
                a0 = _mm256_sub_epi32(a0, _mm256_cmpgt_epi32(cp0, c));
                a1 = _mm256_sub_epi32(a1, _mm256_cmpgt_epi32(cp1, c));
                a2 = _mm256_sub_epi32(a2, _mm256_cmpgt_epi32(cp2, c));
                a3 = _mm256_sub_epi32(a3, _mm256_cmpgt_epi32(cp3, c));
            }
            for (k = 0; k < 4; k++) {
                int cnt = 0, v;
                if (k == 0) _mm256_storeu_si256((__m256i *)(void *)t, a0);
                else if (k == 1) _mm256_storeu_si256((__m256i *)(void *)t, a1);
                else if (k == 2) _mm256_storeu_si256((__m256i *)(void *)t, a2);
                else _mm256_storeu_si256((__m256i *)(void *)t, a3);
                for (i = 0; i < 8; i++) cnt += t[i];
                v = rmdq_val_mod(rb[pp + k], eta);
                v &= -(int)((unsigned)(cnt - w) >> 31);
                if (q <= eta) v %= q;
                if (v < 0) v += q;
                out[pp + k] = v;
            }
        }
        for (; pp < n; pp++) {
            unsigned int cp = ck[pp];
            int cnt = 0, v;
            for (i = 0; i < n2; i++) {
                unsigned int d = ck[i] - cp;
                cnt += (int)(d >> 31);
            }
            v = rmdq_val_mod(rb[pp], eta);
            v &= -(int)((unsigned)(cnt - w) >> 31);
            if (q <= eta) v %= q;
            if (v < 0) v += q;
            out[pp] = v;
        }
    } else
#endif
    {
        for (p = 0; p < n; p++) {
            unsigned int cp = ck[p];
            int cnt = 0, v;
            for (i = 0; i < n2; i++) {
                unsigned int d = ck[i] - cp;
                cnt += (int)(d >> 31);
            }
            v = rmdq_val_mod(rb[p], eta);
            v &= -(int)((unsigned)(cnt - w) >> 31);
            if (q <= eta) v %= q;
            if (v < 0) v += q;
            out[p] = v;
        }
    }
}

#ifdef __AVX2__
/* K8 AVX2 codec fast paths (q=3329 only, d in [1,12], canonical inputs;
 * guarded by an exactness-preserving pre-scan, scalar path otherwise).
 * Fast division: floor(v*M/2^40) with M = ceil(2^40/3329) = 330282857 is
 * exact for ALL v < 2^40/3177 (~346M), strictly above the largest possible
 * v = 3328*2^12 + 3329/2 (13.6M): exhaustive differential check over every
 * (x, d) pair lives in compress_test. 32x32->64 via vpmuludq (even/odd
 * lane split). Pure integer SIMD, no tables, no secret-dependent branches. */
#define RMDQ_Q3329 3329
#define RMDQ_CMUL 330282857

static __m256i rmdq_compress8(__m256i x, int d) {
    __m256i v = _mm256_add_epi32(_mm256_sllv_epi32(x, _mm256_set1_epi32(d)),
                                 _mm256_set1_epi32(RMDQ_Q3329 / 2));
    __m256i m = _mm256_set1_epi32(RMDQ_CMUL);
    __m256i ev = _mm256_mul_epu32(v, m);
    __m256i od = _mm256_mul_epu32(_mm256_srli_epi64(v, 32), m);
    __m256i re = _mm256_srli_epi64(ev, 40);
    __m256i ro = _mm256_slli_epi64(_mm256_srli_epi64(od, 40), 32);
    __m256i c = _mm256_blend_epi32(re, ro, 0xAA);
    return _mm256_and_si256(c, _mm256_set1_epi32((1 << d) - 1));
}

static __m256i rmdq_decompress8(__m256i c, int d) {
    __m256i y = _mm256_add_epi32(_mm256_mullo_epi32(c, _mm256_set1_epi32(RMDQ_Q3329)),
                                 _mm256_set1_epi32(1 << (d - 1)));
    return _mm256_srlv_epi32(y, _mm256_set1_epi32(d));
}
#endif

/* Kyber-style compression, exact integer arithmetic (round-half-up via
 * +q//2 / +2^{d-1}); bit-identical to Python compress/decompress_poly. */
/*@ requires n >= 0 && 1 <= d <= 12 && 0 < q <= 1000000000;
    requires \valid_read(poly + (0..n-1));
    requires \valid(out + (0..n-1));
    assigns out[0..n-1];
    ensures \forall integer i; 0 <= i < n ==> 0 <= out[i] < (1 << d);
*/
void rmdq_compress(const int *poly, int n, int d, int q, int *out) {
    int i;
#ifdef __AVX2__
    if (q == RMDQ_Q3329 && d >= 1 && d <= 12 && n >= 8) {
        int ok = 1;
        for (i = 0; i < n; i++)
            ok &= (poly[i] >= 0) & (poly[i] < q);
        /* K15 declass (docs/04 item 4): branchless full scan; `ok` is the
         * canonical-range guard. Every in-tree caller passes canonical
         * coefficients by construction (decoded wire / freshly reduced),
         * so the branch outcome is a public invariant of the call graph,
         * not secret-dependent control flow. Validated under valgrind
         * (make declass-test); compile-out in normal builds. */
        RMDQ_VG_DEFINED(&ok, sizeof ok);
        if (ok) {
            for (i = 0; i + 8 <= n; i += 8)
                _mm256_storeu_si256((__m256i *)(out + i), rmdq_compress8(
                    _mm256_loadu_si256((const __m256i *)(poly + i)), d));
            for (; i < n; i++) {
                long c = (((long)poly[i] << d) + (long)(q / 2)) / q;
                out[i] = (int)(c % (1L << d));
            }
            return;
        }
    }
#endif
    /*@ loop invariant 0 <= i <= n;
        loop invariant \forall integer j; 0 <= j < i ==> 0 <= out[j] < (1 << d);
        loop assigns i, out[0..n-1];
        loop variant n - i;
    */
    for (i = 0; i < n; i++) {
        int x = poly[i] % q;
        long c;
        if (x < 0) x += q;
        c = ((long)x << d) + q / 2;
        c /= q;
        out[i] = (int)(c % (1L << d));
    }
}

/*@ requires n >= 0 && 1 <= d <= 12 && 0 < q <= 1000000000;
    requires \valid_read(comp + (0..n-1));
    requires \valid(out + (0..n-1));
    requires \forall integer i; 0 <= i < n ==> 0 <= comp[i] < (1 << d);
    assigns out[0..n-1];
    ensures \forall integer i; 0 <= i < n ==> 0 <= out[i] < q;
*/
void rmdq_decompress(const int *comp, int n, int d, int q, int *out) {
    int i;
#ifdef __AVX2__
    /* c < 2^d (precondition) and d <= 12 => c*q + 2^{d-1} < 2^24, and
     * y = (c*q + 2^{d-1}) >> d < q for every d >= 1: y % q == y. */
    if (q == RMDQ_Q3329 && d >= 1 && d <= 12 && n >= 8) {
        for (i = 0; i + 8 <= n; i += 8)
            _mm256_storeu_si256((__m256i *)(out + i), rmdq_decompress8(
                _mm256_loadu_si256((const __m256i *)(comp + i)), d));
        for (; i < n; i++) {
            long y = ((long)comp[i] * q + (1L << (d - 1))) / (1L << d);
            out[i] = (int)(y % q);
        }
        return;
    }
#endif
    /*@ loop invariant 0 <= i <= n;
        loop invariant \forall integer j; 0 <= j < i ==> 0 <= out[j] < q;
        loop assigns i, out[0..n-1];
        loop variant n - i;
    */
    for (i = 0; i < n; i++) {
        long y = ((long)comp[i] * q + (1L << (d - 1))) / (1L << d);
        out[i] = (int)(y % q);
    }
}
