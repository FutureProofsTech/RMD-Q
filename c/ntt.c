/* NTT for (q=3329, n=256). See ntt.h. Tables generated, schedule verified
 * against CRT reduction + schoolbook in ref/ntt_gen.py. C90. */
#include "ntt.h"
#include "rmdq.h"
#include "ntt_tables.h"

#define Q 3329
/* Shared NTT scratch workspace (single-threaded ONLY): all entry points
 * reuse it sequentially; never hold pointers across calls. Max single use:
 * mat-vec Ahat(4096)+shat(1024)+ohat(1024) = 6144 ints. This replaces
 * ~60KB of per-function statics with 24KB shared (see m4-check). */
static int ntt_ws[16 * 256 + 4 * 256 + 4 * 256];
#define WS_AHAT (ntt_ws)
#define WS_SHAT (ntt_ws + 16 * 256)
#define WS_OHAT (ntt_ws + 16 * 256 + 4 * 256)
#define WS_FA (ntt_ws)
#define WS_FB (ntt_ws + 256)
/* Barrett q=3329, SHIFT=26, MU=20158: valid for x in [0,(Q-1)^2]; 1 correction max
 * (exhaustively verified in selftest). BRANCHLESS corrections (setcc, no
 * data-dependent jumps): required for the _ct paths, faster everywhere.
 * One multiply where unsigned long is 64-bit; on 32-bit targets (x86-32,
 * ARM/M4) x*MU overflows, so x = H*2^16 + L is split and
 * floor(x*MU/2^26) = floor((H*MU + floor(L*MU/2^16))/2^10) exactly. */
#define NTT_MU 20158
/*@ requires x <= 11082241;              // (Q-1)^2
    assigns \nothing;
    ensures 0 <= \result < Q;
    ensures \result == x % Q;
*/
static int barrett_u32(unsigned long x) {
#if defined(__LP64__) || defined(_LP64) || (defined(__SIZEOF_LONG__) && __SIZEOF_LONG__ == 8)
    unsigned long t = (x * NTT_MU) >> 26;
#else
    unsigned long t = ((x >> 16) * NTT_MU
                       + (((x & 0xFFFFUL) * NTT_MU) >> 16)) >> 10;
#endif
    unsigned long r = x - t * Q;
    unsigned long m;
    /* K15 declass: shift-extracted masks instead of `(r >= Q ? 1 : 0)`,
     * which GCC lowers to a conditional move (valgrind flags cmovs on
     * secret-derived r; see make declass-test). r - Q wraps to a huge
     * value exactly when r < Q, so the top bit gives the mask directly.
     * Bit-identical to the ternary form (KATs gate). */
    m = 0UL - (1UL ^ ((r - Q) >> (8 * sizeof(unsigned long) - 1)));
    r -= Q & m;
    m = 0UL - (1UL ^ ((r - Q) >> (8 * sizeof(unsigned long) - 1)));
    r -= Q & m;
    return (int)r;
}

/*@ axiomatic NttTableBounds {
      // Machine-checked in ref/ntt_matrix_check.py (closed forms + ranges).
      axiom fwt_bounds: \forall integer k; 0 <= k < 128 ==> 0 <= RMDQ_FWT[k] < 3329;
      axiom zinvw_bounds: \forall integer k; 0 <= k < 128 ==> 0 <= RMDQ_ZINVW[k] < 3329;
      axiom zp_bounds: \forall integer k; 0 <= k < 128 ==> 0 <= RMDQ_ZP[k] < 3329;
      axiom ninv128_bounds: 0 <= RMDQ_NINV128 < 3329;
    } */

/*@ requires \valid(a + (0 .. 255));
    requires \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
    assigns a[0..255];
    ensures \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
*/
void rmdq_ntt_fwd(int *a) {
    int len, start, j, k = 1;
    /*@ loop invariant 1 == len || 2 == len || 4 == len || 8 == len
                     || 16 == len || 32 == len || 64 == len || 128 == len;
        loop invariant k == 128 / len;
        loop invariant \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
        loop assigns len, start, j, k, a[0..255];
        loop variant len;
    */
    for (len = 128; len >= 2; len >>= 1) {
        /*@ loop invariant 0 <= start <= 255 + 2 * len;
            loop invariant start % (2 * len) == 0;
            loop invariant k == 128 / len + start / (2 * len);
            loop invariant \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
            loop assigns start, j, k, a[0..255];
            loop variant 256 - start;
        */
        for (start = 0; start < 256; start += 2 * len) {
            /*@ assert start + 2 * len <= 256; */
            /*@ assert k <= 127; */
            int zeta = RMDQ_FWT[k++];
            /*@ loop invariant start <= j <= start + len;
                loop invariant \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
                loop assigns j, a[0..255];
                loop variant start + len - j;
            */
            for (j = start; j < start + len; j++) {
                int t = barrett_u32((unsigned long)zeta * (unsigned long)a[j + len]);
                int x = a[j] - t;
                int y = a[j] + t - Q;
                /* branch-free reduce to [0,Q): x may be [-Q+1,Q-1] */
                if (x < 0) x += Q;
                if (y < 0) y += Q;
                if (y >= Q) y -= Q;
                a[j + len] = x;
                a[j] = y;
            }
            /*@ assert k == 128 / len + (start + 2 * len) / (2 * len); */
        }
        /*@ assert start == 256; */
        /*@ assert k == 128 / len + 256 / (2 * len); */
    }
}

/*@ requires \valid(a + (0 .. 255));
    requires \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
    assigns a[0..255];
    ensures \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
*/
void rmdq_ntt_inv(int *a) {
    /* mirror layers len=2..128; twiddle index map rebuilt identically, reversed */
    int lens[7], starts[7], li = 0;
    int len, L = 128;
    int k = 1;
    /* The loop states are enumerated exactly (7 deterministic iterations),
       so every obligation is a concrete-arithmetic case split. */
    /*@ loop invariant state: (li == 0 && L == 128 && k == 1)
                     || (li == 1 && L == 64 && k == 2
                         && lens[0] == 128 && starts[0] == 1)
                     || (li == 2 && L == 32 && k == 4
                         && lens[0] == 128 && starts[0] == 1
                         && lens[1] == 64 && starts[1] == 2)
                     || (li == 3 && L == 16 && k == 8
                         && lens[0] == 128 && starts[0] == 1
                         && lens[1] == 64 && starts[1] == 2
                         && lens[2] == 32 && starts[2] == 4)
                     || (li == 4 && L == 8 && k == 16
                         && lens[0] == 128 && starts[0] == 1
                         && lens[1] == 64 && starts[1] == 2
                         && lens[2] == 32 && starts[2] == 4
                         && lens[3] == 16 && starts[3] == 8)
                     || (li == 5 && L == 4 && k == 32
                         && lens[0] == 128 && starts[0] == 1
                         && lens[1] == 64 && starts[1] == 2
                         && lens[2] == 32 && starts[2] == 4
                         && lens[3] == 16 && starts[3] == 8
                         && lens[4] == 8 && starts[4] == 16)
                     || (li == 6 && L == 2 && k == 64
                         && lens[0] == 128 && starts[0] == 1
                         && lens[1] == 64 && starts[1] == 2
                         && lens[2] == 32 && starts[2] == 4
                         && lens[3] == 16 && starts[3] == 8
                         && lens[4] == 8 && starts[4] == 16
                         && lens[5] == 4 && starts[5] == 32)
                     || (li == 7 && L == 1 && k == 128
                         && lens[0] == 128 && starts[0] == 1
                         && lens[1] == 64 && starts[1] == 2
                         && lens[2] == 32 && starts[2] == 4
                         && lens[3] == 16 && starts[3] == 8
                         && lens[4] == 8 && starts[4] == 16
                         && lens[5] == 4 && starts[5] == 32
                         && lens[6] == 2 && starts[6] == 64);
        loop invariant canon: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
        loop assigns li, L, k, lens[0..6], starts[0..6];
        loop variant 8 - li;
    */
    while (L >= 2) { lens[li] = L; starts[li] = k; k += 128 / L; L >>= 1; li++; }
    /* lens[] = {128,64,...,2}, starts[] = k-offset per layer */
    /*@ assert map0: lens[0] == 128 && starts[0] == 1; */
    /*@ assert map1: lens[1] == 64 && starts[1] == 2; */
    /*@ assert map2: lens[2] == 32 && starts[2] == 4; */
    /*@ assert map3: lens[3] == 16 && starts[3] == 8; */
    /*@ assert map4: lens[4] == 8 && starts[4] == 16; */
    /*@ assert map5: lens[5] == 4 && starts[5] == 32; */
    /*@ assert map6: lens[6] == 2 && starts[6] == 64; */
    /*@ loop invariant main_li: li == -1 || (0 <= li && li <= 6);
        loop invariant main_canon: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
        loop assigns li, len, a[0..255];
        loop variant li + 1;
    */
    for (li = 6; li >= 0; li--) {
        int B, bb, j;
        len = lens[li];
        B = 128 / len;
        /*@ assert pb3: B * (2 * len) == 256; */
        /*@ loop invariant bb_range: 0 <= bb <= B;
            loop invariant bb_prod: bb == B || (bb + 1) * (2 * len) <= 256;
            loop invariant bb_sum: bb == B || 2 * (bb * len) + 2 * len <= 256;
            loop invariant bb_case: (li == 6 && len == 2 && B == 64 && starts[6] == 64)
                     || (li == 5 && len == 4 && B == 32 && starts[5] == 32)
                     || (li == 4 && len == 8 && B == 16 && starts[4] == 16)
                     || (li == 3 && len == 16 && B == 8 && starts[3] == 8)
                     || (li == 2 && len == 32 && B == 4 && starts[2] == 4)
                     || (li == 1 && len == 64 && B == 2 && starts[1] == 2)
                     || (li == 0 && len == 128 && B == 1 && starts[0] == 1);
            loop invariant bb_canon: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
            loop assigns bb, j, a[0..255];
            loop variant B - bb;
        */
        for (bb = 0; bb < B; bb++) {
            int zi = RMDQ_ZINVW[starts[li] + bb];
            int jj;
            /*@ loop invariant jj_range: 0 <= jj <= len;
                loop invariant jj_j: jj == 0 || (bb * 2 * len <= j && j <= bb * 2 * len + len);
                loop invariant jj_canon: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
                loop assigns jj, j, a[0..255];
                loop variant len - jj;
            */
            for (jj = 0; jj < len; jj++) {
                j = bb * 2 * len + jj;
                /*@ assert jb1: 0 <= j; */
                /*@ assert jb2: j + len <= 256; */
                /*@ assert jb3a: 2 * (bb * len) + 2 * len <= 256; */
                /*@ assert jb3: j + len <= 255; */
                /*@ assert jb4: \valid(a + j); */
                /*@ assert jb5: \valid(a + (j + len)); */
                {
                    int u = a[j], v = a[j + len];
                    /*@ assert ub: 0 <= u && u <= 3328; */
                    /*@ assert vb: 0 <= v && v <= 3328; */
                    int s = u + v;
                    int d = u - v;
                    if (s >= Q) s -= Q;
                    if (d < 0) d += Q;
                    a[j] = s;
                    a[j + len] = barrett_u32((unsigned long)d * (unsigned long)zi);
                }
            }
            /*@ assert bce: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q; */
        }
    }
    /*@ loop invariant burn_range: 0 <= k <= 256;
        loop invariant burn_canon: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
        loop assigns k, a[0..255];
        loop variant 256 - k;
    */
    for (k = 0; k < 256; k++)
        a[k] = barrett_u32((unsigned long)a[k] * (unsigned long)RMDQ_NINV128);
}

/* Production-config canonicality contract; toy fallback out of scope
 * (dead under the precondition). */
/*@ requires n == 256 && q == Q;
    requires \valid_read(a + (0 .. 255)) && \valid_read(b + (0 .. 255));
    requires \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
    requires \forall integer i; 0 <= i < 256 ==> 0 <= b[i] < Q;
    requires \valid(out + (0 .. 255));
    assigns out[0..255], ntt_ws[0..511];
    ensures \forall integer i; 0 <= i < 256 ==> 0 <= out[i] < Q;
*/
void rmdq_poly_mul_ntt(const int *a, const int *b, int *out, int n, int q) {
    if (n != 256 || q != Q) {
        /* fallback: schoolbook stream (toy params) */
        int k, j;
        for (k = 0; k < n; k++) {
            long sum = 0;
            for (j = 0; j < n; j++) {
                int b1 = k - j;
                if (b1 >= 0) sum += (long)a[j] * b[b1];
                else sum -= (long)a[j] * b[b1 + n];
            }
            {
                long v = sum % q;
                if (v < 0) v += q;
                out[k] = (int)v;
            }
        }
        return;
    }
    {
        int *fa = WS_FA, *fb = WS_FB;
        int i;
        /*@ loop invariant pm_in_a: \forall integer t; 0 <= t < 256 ==> fa[t] == a[t];
            loop invariant pm_in_b: \forall integer t; 0 <= t < 256 ==> fb[t] == b[t];
            loop invariant pm_ca: \forall integer t; 0 <= t < 256 ==> 0 <= fa[t] < Q;
            loop invariant pm_cb: \forall integer t; 0 <= t < 256 ==> 0 <= fb[t] < Q;
            loop assigns i, ntt_ws[0..511];
            loop variant 256 - i;
        */
        for (i = 0; i < 256; i++) { fa[i] = a[i]; fb[i] = b[i]; }
        rmdq_ntt_fwd(fa);
        rmdq_ntt_fwd(fb);
        /*@ loop invariant pm_fa: \forall integer t; 0 <= t < 256 ==> 0 <= fa[t] < Q;
            loop invariant pm_fb: \forall integer t; 0 <= t < 256 ==> 0 <= fb[t] < Q;
            loop assigns i, ntt_ws[0..255];
            loop variant 128 - i;
        */
        for (i = 0; i < 128; i++) {
            int a0 = fa[2*i], a1 = fa[2*i+1];
            int b0 = fb[2*i], b1 = fb[2*i+1];
            int z = RMDQ_ZP[i];
            long c0 = (long)a0*b0 + (((long)a1*b1) % Q)*z;
            long c1 = (long)a0*b1 + (long)a1*b0;
            fa[2*i] = (int)(c0 % Q < 0 ? c0 % Q + Q : c0 % Q);
            fa[2*i+1] = (int)(c1 % Q < 0 ? c1 % Q + Q : c1 % Q);
        }
        rmdq_ntt_inv(fa);
        /*@ loop invariant pm_out: \forall integer t; 0 <= t < i ==> out[t] == fa[t];
            loop invariant pm_oc: \forall integer t; 0 <= t < i ==> 0 <= out[t] < Q;
            loop invariant pm_fc: \forall integer t; 0 <= t < 256 ==> 0 <= fa[t] < Q;
            loop assigns i, out[0..255];
            loop variant 256 - i;
        */
        for (i = 0; i < 256; i++) out[i] = fa[i];
    }
}

/* ---- constant-time shape twins (masked arithmetic, no data branches) ----
 * Reductions assume inputs already in [0,Q) (NTT domain invariant) except
 * where noted. Arithmetic >>31 on negatives is implementation-defined but
 * universal on gcc/x86_64+ARM; equivalence vs branching twins is proven in
 * selftest on LCG vectors, plus objdump smoke check (see docs/05). */

/*@ requires 0 <= x < 2 * Q;
    assigns \nothing;
    ensures 0 <= \result < Q;
    ensures \result == x % Q;
*/
static int sub_q_masked(int x) {
    /* x in [0,2Q) -> [0,Q) */
    x -= Q;
    x += Q & (x >> 31);
    return x;
}

/*@ requires -Q < x < Q;
    assigns \nothing;
    ensures 0 <= \result < Q;
    ensures \result == (x % Q + Q) % Q;
*/
static int add_q_masked(int x) {
    /* x in (-Q,Q) -> [0,Q) */
    x += Q & (x >> 31);
    return x;
}

/* 4x butterfly block: schedule-identical to the unrolled loop it replaces;
 * extracted so the canonicality-preservation proof closes in a small context. */
/*@ requires \valid(a + (0 .. 255));
    requires 0 <= j && j + len + 3 <= 255;
    requires 0 <= zeta < Q;
    requires \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
    assigns a[j], a[j + 1], a[j + 2], a[j + 3],
            a[j + len], a[j + len + 1], a[j + len + 2], a[j + len + 3];
    ensures \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
*/
static void ntt_fwd_ct4(int *a, int j, int len, int zeta) {
    int t0 = barrett_u32((unsigned long)zeta * (unsigned long)a[j + len]);
    int t1 = barrett_u32((unsigned long)zeta * (unsigned long)a[j + len + 1]);
    int t2 = barrett_u32((unsigned long)zeta * (unsigned long)a[j + len + 2]);
    int t3 = barrett_u32((unsigned long)zeta * (unsigned long)a[j + len + 3]);
    a[j + len] = add_q_masked(a[j] - t0);
    a[j] = sub_q_masked(a[j] + t0);
    /*@ assert q1: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q; */
    a[j + len + 1] = add_q_masked(a[j + 1] - t1);
    a[j + 1] = sub_q_masked(a[j + 1] + t1);
    /*@ assert q2: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q; */
    a[j + len + 2] = add_q_masked(a[j + 2] - t2);
    a[j + 2] = sub_q_masked(a[j + 2] + t2);
    /*@ assert q3: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q; */
    a[j + len + 3] = add_q_masked(a[j + 3] - t3);
    a[j + 3] = sub_q_masked(a[j + 3] + t3);
}

/*@ requires \valid(a + (0 .. 255));
    requires \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
    assigns a[0..255];
    ensures \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
*/
void rmdq_ntt_fwd_ct(int *a) {
    int len, start, j, k = 1;
    /*@ loop invariant 1 == len || 2 == len || 4 == len || 8 == len
                     || 16 == len || 32 == len || 64 == len || 128 == len;
        loop invariant k == 128 / len;
        loop invariant \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
        loop assigns len, start, j, k, a[0..255];
        loop variant len;
    */
    for (len = 128; len >= 2; len >>= 1) {
        /*@ loop invariant 0 <= start <= 255 + 2 * len;
            loop invariant start % (2 * len) == 0;
            loop invariant k == 128 / len + start / (2 * len);
            loop invariant \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
            loop assigns start, j, k, a[0..255];
            loop variant 256 - start;
        */
        for (start = 0; start < 256; start += 2 * len) {
            /*@ assert cs1: start + 2 * len <= 256; */
            /*@ assert cs2: k <= 127; */
            int zeta = RMDQ_FWT[k++];
            int jend = start + len - 3;
            /* 4x unroll: independent butterflies, ILP-friendly, same schedule */
            /*@ loop invariant uj1: start <= j && j <= start + len;
                loop invariant uj2: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
                loop assigns j, a[0..255];
                loop variant jend - j;
            */
            for (j = start; j < jend; j += 4) {
                /*@ assert uj3: j + len + 3 <= 255; */
                /*@ assert zr: 0 <= zeta && zeta < Q; */
                ntt_fwd_ct4(a, j, len, zeta);
            }
            /*@ loop invariant cj1: start <= j && j <= start + len;
                loop invariant cj2: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
                loop assigns j, a[0..255];
                loop variant start + len - j;
            */
            for (; j < start + len; j++) {
                /*@ assert cj3: j + len <= 255; */
                int t = barrett_u32((unsigned long)zeta * (unsigned long)a[j + len]);
                a[j + len] = add_q_masked(a[j] - t);
                a[j] = sub_q_masked(a[j] + t);
            }
            /*@ assert ck: k == 128 / len + (start + 2 * len) / (2 * len); */
        }
        /*@ assert cd: start == 256; */
        /*@ assert ce: k == 128 / len + 256 / (2 * len); */
    }
}

/* 4x inverse butterfly block: schedule-identical to the unrolled loop it
 * replaces; extracted so the canonicality-preservation proof closes in a
 * small context. */
/*@ requires \valid(a + (0 .. 255));
    requires 0 <= j && j + len + 3 <= 255;
    requires 0 <= zi < Q;
    requires \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
    assigns a[j], a[j + 1], a[j + 2], a[j + 3],
            a[j + len], a[j + len + 1], a[j + len + 2], a[j + len + 3];
    ensures \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
*/
static void ntt_inv_ct4(int *a, int j, int len, int zi) {
    int u0 = a[j], v0 = a[j + len];
    int u1 = a[j + 1], v1 = a[j + len + 1];
    int u2 = a[j + 2], v2 = a[j + len + 2];
    int u3 = a[j + 3], v3 = a[j + len + 3];
    int s0 = sub_q_masked(u0 + v0), d0 = add_q_masked(u0 - v0);
    int s1 = sub_q_masked(u1 + v1), d1 = add_q_masked(u1 - v1);
    int s2 = sub_q_masked(u2 + v2), d2 = add_q_masked(u2 - v2);
    int s3 = sub_q_masked(u3 + v3), d3 = add_q_masked(u3 - v3);
    /*@ assert dq: 0 <= d0 && d0 < Q && 0 <= d1 && d1 < Q && 0 <= d2 && d2 < Q
                && 0 <= d3 && d3 < Q && 0 <= s0 && s0 < Q && 0 <= s1 && s1 < Q
                && 0 <= s2 && s2 < Q && 0 <= s3 && s3 < Q; */
    /*@ assert dr: d0 <= 3328 && d1 <= 3328 && d2 <= 3328 && d3 <= 3328; */
    /*@ assert pg: (unsigned long)d0 * (unsigned long)zi <= 11082241
                && (unsigned long)d1 * (unsigned long)zi <= 11082241
                && (unsigned long)d2 * (unsigned long)zi <= 11082241
                && (unsigned long)d3 * (unsigned long)zi <= 11082241; */
    a[j] = s0;
    a[j + len] = barrett_u32((unsigned long)d0 * (unsigned long)zi);
    /*@ assert q1: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q; */
    a[j + 1] = s1;
    a[j + len + 1] = barrett_u32((unsigned long)d1 * (unsigned long)zi);
    /*@ assert q2: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q; */
    a[j + 2] = s2;
    a[j + len + 2] = barrett_u32((unsigned long)d2 * (unsigned long)zi);
    /*@ assert q3: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q; */
    a[j + 3] = s3;
    a[j + len + 3] = barrett_u32((unsigned long)d3 * (unsigned long)zi);
}

/*@ requires \valid(a + (0 .. 255));
    requires \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
    assigns a[0..255];
    ensures \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
*/
void rmdq_ntt_inv_ct(int *a) {
    int lens[7], starts[7], li = 0;
    int len, L = 128;
    int k = 1;
    /* The loop states are enumerated exactly (7 deterministic iterations),
       so every obligation is a concrete-arithmetic case split. */
    /*@ loop invariant state: (li == 0 && L == 128 && k == 1)
                     || (li == 1 && L == 64 && k == 2
                         && lens[0] == 128 && starts[0] == 1)
                     || (li == 2 && L == 32 && k == 4
                         && lens[0] == 128 && starts[0] == 1
                         && lens[1] == 64 && starts[1] == 2)
                     || (li == 3 && L == 16 && k == 8
                         && lens[0] == 128 && starts[0] == 1
                         && lens[1] == 64 && starts[1] == 2
                         && lens[2] == 32 && starts[2] == 4)
                     || (li == 4 && L == 8 && k == 16
                         && lens[0] == 128 && starts[0] == 1
                         && lens[1] == 64 && starts[1] == 2
                         && lens[2] == 32 && starts[2] == 4
                         && lens[3] == 16 && starts[3] == 8)
                     || (li == 5 && L == 4 && k == 32
                         && lens[0] == 128 && starts[0] == 1
                         && lens[1] == 64 && starts[1] == 2
                         && lens[2] == 32 && starts[2] == 4
                         && lens[3] == 16 && starts[3] == 8
                         && lens[4] == 8 && starts[4] == 16)
                     || (li == 6 && L == 2 && k == 64
                         && lens[0] == 128 && starts[0] == 1
                         && lens[1] == 64 && starts[1] == 2
                         && lens[2] == 32 && starts[2] == 4
                         && lens[3] == 16 && starts[3] == 8
                         && lens[4] == 8 && starts[4] == 16
                         && lens[5] == 4 && starts[5] == 32)
                     || (li == 7 && L == 1 && k == 128
                         && lens[0] == 128 && starts[0] == 1
                         && lens[1] == 64 && starts[1] == 2
                         && lens[2] == 32 && starts[2] == 4
                         && lens[3] == 16 && starts[3] == 8
                         && lens[4] == 8 && starts[4] == 16
                         && lens[5] == 4 && starts[5] == 32
                         && lens[6] == 2 && starts[6] == 64);
        loop invariant canon: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
        loop assigns li, L, k, lens[0..6], starts[0..6];
        loop variant 8 - li;
    */
    while (L >= 2) { lens[li] = L; starts[li] = k; k += 128 / L; L >>= 1; li++; }
    /*@ assert map0: lens[0] == 128 && starts[0] == 1; */
    /*@ assert map1: lens[1] == 64 && starts[1] == 2; */
    /*@ assert map2: lens[2] == 32 && starts[2] == 4; */
    /*@ assert map3: lens[3] == 16 && starts[3] == 8; */
    /*@ assert map4: lens[4] == 8 && starts[4] == 16; */
    /*@ assert map5: lens[5] == 4 && starts[5] == 32; */
    /*@ assert map6: lens[6] == 2 && starts[6] == 64; */
    /*@ loop invariant main_li: li == -1 || (0 <= li && li <= 6);
        loop invariant main_canon: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
        loop assigns li, len, a[0..255];
        loop variant li + 1;
    */
    for (li = 6; li >= 0; li--) {
        int B, bb, j;
        len = lens[li];
        B = 128 / len;
        /*@ assert pb3: B * (2 * len) == 256; */
        /*@ loop invariant bb_range: 0 <= bb <= B;
            loop invariant bb_prod: bb == B || (bb + 1) * (2 * len) <= 256;
            loop invariant bb_sum: bb == B || 2 * (bb * len) + 2 * len <= 256;
            loop invariant bb_case: (li == 6 && len == 2 && B == 64 && starts[6] == 64)
                     || (li == 5 && len == 4 && B == 32 && starts[5] == 32)
                     || (li == 4 && len == 8 && B == 16 && starts[4] == 16)
                     || (li == 3 && len == 16 && B == 8 && starts[3] == 8)
                     || (li == 2 && len == 32 && B == 4 && starts[2] == 4)
                     || (li == 1 && len == 64 && B == 2 && starts[1] == 2)
                     || (li == 0 && len == 128 && B == 1 && starts[0] == 1);
            loop invariant bb_canon: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
            loop assigns bb, j, a[0..255];
            loop variant B - bb;
        */
        for (bb = 0; bb < B; bb++) {
            int zi = RMDQ_ZINVW[starts[li] + bb];
            int base = bb * 2 * len, bend = base + len - 3;
            /*@ assert jb3a: 2 * (bb * len) + 2 * len <= 256; */
            /* 4x unroll: same schedule, ILP-friendly */
            /*@ loop invariant uj1: base <= j && j <= base + len;
                loop invariant uj2: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
                loop assigns j, a[0..255];
                loop variant base + len - j;
            */
            for (j = base; j < bend; j += 4) {
                /*@ assert uj3: j + len + 3 <= 255; */
                /*@ assert zr: 0 <= zi && zi < Q; */
                ntt_inv_ct4(a, j, len, zi);
            }
            /*@ assert bpe: bb + 1 == B || (bb + 2) * (2 * len) <= 256; */
            /*@ loop invariant cj1: base <= j && j <= base + len;
                loop invariant cj2: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
                loop assigns j, a[0..255];
                loop variant base + len - j;
            */
            for (; j < base + len; j++) {
                /*@ assert cj3: j + len <= 255; */
                {
                    int u = a[j], v = a[j + len];
                    /*@ assert ub: 0 <= u && u <= 3328; */
                    /*@ assert vb: 0 <= v && v <= 3328; */
                    int s = u + v;
                    int d = u - v;
                    s = sub_q_masked(s);
                    d = add_q_masked(d);
                    a[j] = s;
                    a[j + len] = barrett_u32((unsigned long)d * (unsigned long)zi);
                }
            }
        }
    }
    /*@ loop invariant burn_range: 0 <= k <= 256;
        loop invariant burn_canon: \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
        loop assigns k, a[0..255];
        loop variant 256 - k;
    */
    for (k = 0; k < 256; k++)
        a[k] = barrett_u32((unsigned long)a[k] * (unsigned long)RMDQ_NINV128);
}

/* Production-config (n==256, q==Q) canonicality contract. The toy-params
 * fallback (n!=256 or q!=Q -> rmdq_poly_mul_ct) is out of scope here and
 * covered by the selftest/KATs; under the precondition it is dead code.
 * Value claims ride on the composed all-inputs pieces (fwd/inv canonicality,
 * basemul chain, probe matrix identity); see docs/results/formal-core.md. */
/*@ requires n == 256 && q == Q;
    requires \valid_read(a + (0 .. 255)) && \valid_read(b + (0 .. 255));
    requires \forall integer i; 0 <= i < 256 ==> 0 <= a[i] < Q;
    requires \forall integer i; 0 <= i < 256 ==> 0 <= b[i] < Q;
    requires \valid(out + (0 .. 255));
    assigns out[0..255], ntt_ws[0..511];
    ensures \forall integer i; 0 <= i < 256 ==> 0 <= out[i] < Q;
*/
void rmdq_poly_mul_ntt_ct(const int *a, const int *b, int *out, int n, int q) {
    if (n != 256 || q != Q) {
        rmdq_poly_mul_ct(a, b, out, n, q);
        return;
    }
    {
        int *fa = WS_FA, *fb = WS_FB;
        int i;
        /*@ loop invariant pm_in_a: \forall integer t; 0 <= t < 256 ==> fa[t] == a[t];
            loop invariant pm_in_b: \forall integer t; 0 <= t < 256 ==> fb[t] == b[t];
            loop invariant pm_ca: \forall integer t; 0 <= t < 256 ==> 0 <= fa[t] < Q;
            loop invariant pm_cb: \forall integer t; 0 <= t < 256 ==> 0 <= fb[t] < Q;
            loop assigns i, ntt_ws[0..511];
            loop variant 256 - i;
        */
        for (i = 0; i < 256; i++) { fa[i] = a[i]; fb[i] = b[i]; }
        rmdq_ntt_fwd_ct(fa);
        rmdq_ntt_fwd_ct(fb);
        /*@ loop invariant pm_fa: \forall integer t; 0 <= t < 256 ==> 0 <= fa[t] < Q;
            loop invariant pm_fb: \forall integer t; 0 <= t < 256 ==> 0 <= fb[t] < Q;
            loop assigns i, ntt_ws[0..255];
            loop variant 128 - i;
        */
        for (i = 0; i < 128; i++) {
            int p1 = barrett_u32((unsigned long)fa[2*i] * (unsigned long)fb[2*i]);
            int p2 = barrett_u32((unsigned long)fa[2*i+1] * (unsigned long)fb[2*i+1]);
            int p3 = barrett_u32((unsigned long)p2 * (unsigned long)RMDQ_ZP[i]);
            int p4 = barrett_u32((unsigned long)fa[2*i] * (unsigned long)fb[2*i+1]);
            int p5 = barrett_u32((unsigned long)fa[2*i+1] * (unsigned long)fb[2*i]);
            int c0 = p1 + p3;
            int c1 = p4 + p5;
            fa[2*i] = sub_q_masked(c0);
            fa[2*i+1] = sub_q_masked(c1);
        }
        rmdq_ntt_inv_ct(fa);
        /*@ loop invariant pm_out: \forall integer t; 0 <= t < i ==> out[t] == fa[t];
            loop invariant pm_oc: \forall integer t; 0 <= t < i ==> 0 <= out[t] < Q;
            loop invariant pm_fc: \forall integer t; 0 <= t < 256 ==> 0 <= fa[t] < Q;
            loop assigns i, out[0..255];
            loop variant 256 - i;
        */
        for (i = 0; i < 256; i++) out[i] = fa[i];
    }
}

/* Mat-vec via NTT, constant-time shape: CT transforms, Barrett basemul,
 * masked accumulation (acc invariant [0,Q)). Falls back to schoolbook CT.
 * Production-config canonicality contract; the schoolbook fallback is dead
 * under the precondition (toy params only, covered by the KATs). The value
 * claim out == A x s mod q composes from the all-inputs pieces (CT fwd/inv
 * canonicality, basemul chain, accumulate, probe matrix identity). */
/*@ requires \valid_read(p);
    requires p->n == 256 && p->q == Q && 1 <= p->k <= RMDQ_MAXK;
    requires \valid_read(A + (0 .. (p->k * p->k) * 256 - 1));
    requires \valid_read(s + (0 .. p->k * 256 - 1));
    requires \valid(out + (0 .. p->k * 256 - 1));
    requires \forall integer i; 0 <= i < (p->k * p->k) * 256 ==> 0 <= A[i] < Q;
    requires \forall integer i; 0 <= i < p->k * 256 ==> 0 <= s[i] < Q;
    assigns out[0 .. p->k * 256 - 1], ntt_ws[0 .. 6143];
    ensures \forall integer i; 0 <= i < p->k * 256 ==> 0 <= out[i] < Q;
*/
void rmdq_mat_vec_mul_ntt_ct(const int *A, const int *s, int *out, const rmdq_params *p) {
    if (p->n != 256 || p->q != Q || p->k > RMDQ_MAXK) {
        int i, j, t;
        /* schoolbook CT fallback (duplicated small to avoid dispatch churn) */
        for (i = 0; i < p->k; i++)
            for (t = 0; t < p->n; t++) {
                long sum = 0;
                for (j = 0; j < p->k; j++) {
                    const int *aij = A + (i * p->k + j) * p->n;
                    const int *sj = s + j * p->n;
                    int u;
                    for (u = 0; u < p->n; u++) {
                        int v = t - u;
                        int sv = (v >= 0) ? sj[v] : sj[v + p->n];
                        int sgn = (v >= 0) ? 1 : -1;
                        sum += (long)sgn * aij[u] * sv;
                    }
                }
                {
                    /* branch-free reduce (toy fallback; % itself remains an
                     * instruction-level timing caveat, documented in docs/05).
                     * Comparison compiles to setcc (no jump); avoids width
                     * assumptions of arithmetic-shift masks. */
                    long v = sum % p->q;
                    v += (long)p->q & -(v < 0);
                    out[i * p->n + t] = (int)v;
                }
            }
        return;
    }
    {
        int *Ahat = WS_AHAT, *shat = WS_SHAT, *ohat = WS_OHAT;
        int i, j, t;
        /*@ loop invariant ah_i: \forall integer tt; 0 <= tt < (i * p->k) * 256
                                 ==> 0 <= Ahat[tt] < Q;
            loop invariant ah_i_rng: 0 <= i <= p->k;
            loop assigns i, j, t, ntt_ws[0 .. 4095];
            loop variant p->k - i;
        */
        for (i = 0; i < p->k; i++)
            /*@ loop invariant ah_j: \forall integer tt; 0 <= tt < ((i * p->k) + j) * 256
                                     ==> 0 <= Ahat[tt] < Q;
                loop invariant ah_j_rng: 0 <= j <= p->k;
                loop assigns j, t, ntt_ws[0 .. 4095];
                loop variant p->k - j;
            */
            for (j = 0; j < p->k; j++) {
                int tmp[256];
                /*@ loop invariant tmp_in: \forall integer tt; 0 <= tt < t
                                           ==> tmp[tt] == A[(i * p->k + j) * 256 + tt];
                    loop invariant tmp_can: \forall integer tt; 0 <= tt < t ==> 0 <= tmp[tt] < Q;
                    loop assigns t, tmp[0..255];
                    loop variant 256 - t;
                */
                for (t = 0; t < 256; t++) tmp[t] = A[(i * p->k + j) * 256 + t];
                rmdq_ntt_fwd_ct(tmp);
                /*@ loop invariant cp: \forall integer tt; 0 <= tt < t
                                       ==> Ahat[(i * p->k + j) * 256 + tt] == tmp[tt];
                    loop invariant cp_can: \forall integer tt; 0 <= tt < t
                                           ==> 0 <= Ahat[(i * p->k + j) * 256 + tt] < Q;
                    loop invariant cp_tmp: \forall integer tt; 0 <= tt < 256 ==> 0 <= tmp[tt] < Q;
                    loop assigns t, ntt_ws[0 .. 4095];
                    loop variant 256 - t;
                */
                for (t = 0; t < 256; t++) Ahat[(i * p->k + j) * 256 + t] = tmp[t];
            }
        /*@ loop invariant sh: \forall integer tt; 0 <= tt < j * 256 ==> 0 <= shat[tt] < Q;
            loop invariant sh_rng: 0 <= j <= p->k;
            loop assigns j, t, ntt_ws[4096 .. 5119];
            loop variant p->k - j;
        */
        for (j = 0; j < p->k; j++) {
            int tmp[256];
            /*@ loop invariant tmp_in2: \forall integer tt; 0 <= tt < t
                                        ==> tmp[tt] == s[j * 256 + tt];
                loop invariant tmp_can2: \forall integer tt; 0 <= tt < t ==> 0 <= tmp[tt] < Q;
                loop assigns t, tmp[0..255];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) tmp[t] = s[j * 256 + t];
            rmdq_ntt_fwd_ct(tmp);
            /*@ loop invariant cp2: \forall integer tt; 0 <= tt < t
                                    ==> shat[j * 256 + tt] == tmp[tt];
                loop invariant cp2_can: \forall integer tt; 0 <= tt < t
                                        ==> 0 <= shat[j * 256 + tt] < Q;
                loop invariant cp2_tmp: \forall integer tt; 0 <= tt < 256 ==> 0 <= tmp[tt] < Q;
                loop assigns t, ntt_ws[4096 .. 5119];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) shat[j * 256 + t] = tmp[t];
        }
        /*@ loop invariant oc_i: \forall integer tt; 0 <= tt < i * 256 ==> 0 <= out[tt] < Q;
            loop invariant oc_i_rng: 0 <= i <= p->k;
            loop assigns i, j, t, ntt_ws[5120 .. 6143], out[0 .. p->k * 256 - 1];
            loop variant p->k - i;
        */
        for (i = 0; i < p->k; i++) {
            int acc[256];
            /*@ loop invariant ai: \forall integer tt; 0 <= tt < t ==> acc[tt] == 0;
                loop invariant ai_can: \forall integer tt; 0 <= tt < t ==> 0 <= acc[tt] < Q;
                loop assigns t, acc[0..255];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) acc[t] = 0;
            /*@ loop invariant aj_can: \forall integer tt; 0 <= tt < 256 ==> 0 <= acc[tt] < Q;
                loop assigns j, acc[0..255];
                loop variant p->k - j;
            */
            for (j = 0; j < p->k; j++) {
                int k2;
                /*@ loop invariant ak: \forall integer tt; 0 <= tt < 256 ==> 0 <= acc[tt] < Q;
                    loop assigns k2, acc[0..255];
                    loop variant 128 - k2;
                */
                for (k2 = 0; k2 < 128; k2++) {
                    int a0 = Ahat[(i * p->k + j) * 256 + 2 * k2];
                    int a1 = Ahat[(i * p->k + j) * 256 + 2 * k2 + 1];
                    int b0 = shat[j * 256 + 2 * k2];
                    int b1 = shat[j * 256 + 2 * k2 + 1];
                    int p1 = barrett_u32((unsigned long)a0 * (unsigned long)b0);
                    int p2 = barrett_u32((unsigned long)a1 * (unsigned long)b1);
                    int p3 = barrett_u32((unsigned long)p2 * (unsigned long)RMDQ_ZP[k2]);
                    int p4 = barrett_u32((unsigned long)a0 * (unsigned long)b1);
                    int p5 = barrett_u32((unsigned long)a1 * (unsigned long)b0);
                    int c0 = sub_q_masked(p1 + p3);
                    int c1 = sub_q_masked(p4 + p5);
                    acc[2 * k2] = sub_q_masked(acc[2 * k2] + c0);
                    acc[2 * k2 + 1] = sub_q_masked(acc[2 * k2 + 1] + c1);
                }
            }
            /*@ loop invariant ocp: \forall integer tt; 0 <= tt < t
                                    ==> ohat[i * 256 + tt] == acc[tt];
                loop invariant ocp_can: \forall integer tt; 0 <= tt < t
                                        ==> 0 <= ohat[i * 256 + tt] < Q;
                loop invariant ocp_acc: \forall integer tt; 0 <= tt < 256 ==> 0 <= acc[tt] < Q;
                loop assigns t, ntt_ws[5120 .. 6143];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) ohat[i * 256 + t] = acc[t];
            rmdq_ntt_inv_ct(ohat + i * 256);
            /*@ loop invariant oo: \forall integer tt; 0 <= tt < t
                                   ==> out[i * 256 + tt] == ohat[i * 256 + tt];
                loop invariant oo_can: \forall integer tt; 0 <= tt < t
                                       ==> 0 <= out[i * 256 + tt] < Q;
                loop invariant oo_oh: \forall integer tt; 0 <= tt < 256
                                      ==> 0 <= ohat[i * 256 + tt] < Q;
                loop assigns t, out[0 .. p->k * 256 - 1];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) out[i * 256 + t] = ohat[i * 256 + t];
        }
    }
}

/* Mat-vec via NTT: transform each A entry and s entry once, pointwise * accumulate in NTT domain, single inverse per output row. Falls back to
 * streaming schoolbook unless q==3329 && n==256.
 * Production-config canonicality contract; fallback dead under the
 * precondition (toy params only). Value composition as for the CT twin. */
/*@ requires \valid_read(p);
    requires p->n == 256 && p->q == Q && 1 <= p->k <= RMDQ_MAXK;
    requires \valid_read(A + (0 .. (p->k * p->k) * 256 - 1));
    requires \valid_read(s + (0 .. p->k * 256 - 1));
    requires \valid(out + (0 .. p->k * 256 - 1));
    requires \forall integer i; 0 <= i < (p->k * p->k) * 256 ==> 0 <= A[i] < Q;
    requires \forall integer i; 0 <= i < p->k * 256 ==> 0 <= s[i] < Q;
    assigns out[0 .. p->k * 256 - 1], ntt_ws[0 .. 6143];
    ensures \forall integer i; 0 <= i < p->k * 256 ==> 0 <= out[i] < Q;
*/
void rmdq_mat_vec_mul_ntt(const int *A, const int *s, int *out, const rmdq_params *p) {
    if (p->n != 256 || p->q != Q || p->k > RMDQ_MAXK) {
        rmdq_mat_vec_mul_stream(A, s, out, p);
        return;
    }
    {
        int *Ahat = WS_AHAT, *shat = WS_SHAT, *ohat = WS_OHAT;
        int i, j, t;
        /*@ loop invariant ah_i: \forall integer tt; 0 <= tt < (i * p->k) * 256
                                 ==> 0 <= Ahat[tt] < Q;
            loop invariant ah_i_rng: 0 <= i <= p->k;
            loop assigns i, j, t, ntt_ws[0 .. 4095];
            loop variant p->k - i;
        */
        for (i = 0; i < p->k; i++)
            /*@ loop invariant ah_j: \forall integer tt; 0 <= tt < ((i * p->k) + j) * 256
                                     ==> 0 <= Ahat[tt] < Q;
                loop invariant ah_j_rng: 0 <= j <= p->k;
                loop assigns j, t, ntt_ws[0 .. 4095];
                loop variant p->k - j;
            */
            for (j = 0; j < p->k; j++) {
                int tmp[256];
                /*@ loop invariant tmp_in: \forall integer tt; 0 <= tt < t
                                           ==> tmp[tt] == A[(i * p->k + j) * 256 + tt];
                    loop invariant tmp_can: \forall integer tt; 0 <= tt < t ==> 0 <= tmp[tt] < Q;
                    loop assigns t, tmp[0..255];
                    loop variant 256 - t;
                */
                for (t = 0; t < 256; t++) tmp[t] = A[(i * p->k + j) * 256 + t];
                rmdq_ntt_fwd(tmp);
                /*@ loop invariant cp: \forall integer tt; 0 <= tt < t
                                       ==> Ahat[(i * p->k + j) * 256 + tt] == tmp[tt];
                    loop invariant cp_can: \forall integer tt; 0 <= tt < t
                                           ==> 0 <= Ahat[(i * p->k + j) * 256 + tt] < Q;
                    loop invariant cp_tmp: \forall integer tt; 0 <= tt < 256 ==> 0 <= tmp[tt] < Q;
                    loop assigns t, ntt_ws[0 .. 4095];
                    loop variant 256 - t;
                */
                for (t = 0; t < 256; t++) Ahat[(i * p->k + j) * 256 + t] = tmp[t];
            }
        /*@ loop invariant sh: \forall integer tt; 0 <= tt < j * 256 ==> 0 <= shat[tt] < Q;
            loop invariant sh_rng: 0 <= j <= p->k;
            loop assigns j, t, ntt_ws[4096 .. 5119];
            loop variant p->k - j;
        */
        for (j = 0; j < p->k; j++) {
            int tmp[256];
            /*@ loop invariant tmp_in2: \forall integer tt; 0 <= tt < t
                                        ==> tmp[tt] == s[j * 256 + tt];
                loop invariant tmp_can2: \forall integer tt; 0 <= tt < t ==> 0 <= tmp[tt] < Q;
                loop assigns t, tmp[0..255];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) tmp[t] = s[j * 256 + t];
            rmdq_ntt_fwd(tmp);
            /*@ loop invariant cp2: \forall integer tt; 0 <= tt < t
                                    ==> shat[j * 256 + tt] == tmp[tt];
                loop invariant cp2_can: \forall integer tt; 0 <= tt < t
                                        ==> 0 <= shat[j * 256 + tt] < Q;
                loop invariant cp2_tmp: \forall integer tt; 0 <= tt < 256 ==> 0 <= tmp[tt] < Q;
                loop assigns t, ntt_ws[4096 .. 5119];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) shat[j * 256 + t] = tmp[t];
        }
        /*@ loop invariant oc_i: \forall integer tt; 0 <= tt < i * 256 ==> 0 <= out[tt] < Q;
            loop invariant oc_i_rng: 0 <= i <= p->k;
            loop assigns i, j, t, ntt_ws[5120 .. 6143], out[0 .. p->k * 256 - 1];
            loop variant p->k - i;
        */
        for (i = 0; i < p->k; i++) {
            int acc[256];
            /*@ loop invariant ai: \forall integer tt; 0 <= tt < t ==> acc[tt] == 0;
                loop invariant ai_can: \forall integer tt; 0 <= tt < t ==> 0 <= acc[tt] < Q;
                loop assigns t, acc[0..255];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) acc[t] = 0;
            /*@ loop invariant aj_sig: \forall integer tt; 0 <= tt < 256 ==> -Q < acc[tt] < Q;
                loop assigns j, acc[0..255];
                loop variant p->k - j;
            */
            for (j = 0; j < p->k; j++) {
                int k2;
                /* pointwise accumulation must respect pair structure:
                 * accumulate full 256-vec pointwise then basemul-style fold?
                 * Correct approach: accumulate per-pair linear combinations
                 * in the CRT domain: out_hat[pair] = sum_j Ahat*MUL shat
                 * where MUL is basemul mod (X^2-Z). */
                /*@ loop invariant ak_sig: \forall integer tt; 0 <= tt < 256 ==> -Q < acc[tt] < Q;
                    loop assigns k2, acc[0..255];
                    loop variant 128 - k2;
                */
                for (k2 = 0; k2 < 128; k2++) {
                    int a0 = Ahat[(i * p->k + j) * 256 + 2 * k2];
                    int a1 = Ahat[(i * p->k + j) * 256 + 2 * k2 + 1];
                    int b0 = shat[j * 256 + 2 * k2];
                    int b1 = shat[j * 256 + 2 * k2 + 1];
                    int z = RMDQ_ZP[k2];
                    long c0 = (long)a0 * b0 + (((long)a1 * b1) % Q) * z;
                    long c1 = (long)a0 * b1 + (long)a1 * b0;
                    long e0 = acc[2 * k2] + c0;
                    long e1 = acc[2 * k2 + 1] + c1;
                    acc[2 * k2] = (int)(e0 % Q);
                    acc[2 * k2 + 1] = (int)(e1 % Q);
                }
            }
            /* normalize acc to [0,Q) then inverse */
            /*@ loop invariant nz: \forall integer tt; 0 <= tt < t ==> 0 <= acc[tt] < Q;
                loop invariant nz_sig: \forall integer tt; t <= tt < 256 ==> -Q < acc[tt] < Q;
                loop assigns t, acc[0..255];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) { acc[t] %= Q; if (acc[t] < 0) acc[t] += Q; }
            /*@ loop invariant ocp: \forall integer tt; 0 <= tt < t
                                    ==> ohat[i * 256 + tt] == acc[tt];
                loop invariant ocp_can: \forall integer tt; 0 <= tt < t
                                        ==> 0 <= ohat[i * 256 + tt] < Q;
                loop invariant ocp_acc: \forall integer tt; 0 <= tt < 256 ==> 0 <= acc[tt] < Q;
                loop assigns t, ntt_ws[5120 .. 6143];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) ohat[i * 256 + t] = acc[t];
            rmdq_ntt_inv(ohat + i * 256);
            /*@ loop invariant oo: \forall integer tt; 0 <= tt < t
                                   ==> out[i * 256 + tt] == ohat[i * 256 + tt];
                loop invariant oo_can: \forall integer tt; 0 <= tt < t
                                       ==> 0 <= out[i * 256 + tt] < Q;
                loop invariant oo_oh: \forall integer tt; 0 <= tt < 256
                                      ==> 0 <= ohat[i * 256 + tt] < Q;
                loop assigns t, out[0 .. p->k * 256 - 1];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) out[i * 256 + t] = ohat[i * 256 + t];
        }
    }
}

/*@ requires \valid(a + (0 .. count * 256 - 1));
    requires 0 <= count;
    requires \forall integer i; 0 <= i < count * 256 ==> 0 <= a[i] < Q;
    assigns a[0 .. count * 256 - 1];
    ensures \forall integer i; 0 <= i < count * 256 ==> 0 <= a[i] < Q;
*/
void rmdq_ntt_batch_fwd(int *a, int count) {
    int c;
    /*@ loop invariant bf_can: \forall integer i; 0 <= i < count * 256 ==> 0 <= a[i] < Q;
        loop invariant bf_rng: 0 <= c <= count;
        loop assigns c, a[0 .. count * 256 - 1];
        loop variant count - c;
    */
    for (c = 0; c < count; c++)
        rmdq_ntt_fwd(a + c * 256);
}

/* Ahat-precomputed mat-vec: caller transforms A once (batch_fwd over k*k
 * polys) and reuses across ops (multi-encaps sessions, re-encrypt checks).
 * Production-config canonicality contract; Ahat must be the output of
 * rmdq_ntt_batch_fwd (canonical NTT-domain entries); fallback dead under
 * the precondition. Value composition as for the other matvec twins. */
/*@ requires \valid_read(p);
    requires p->n == 256 && p->q == Q && 1 <= p->k <= RMDQ_MAXK;
    requires \valid_read(Ahat + (0 .. (p->k * p->k) * 256 - 1));
    requires \valid_read(s + (0 .. p->k * 256 - 1));
    requires \valid(out + (0 .. p->k * 256 - 1));
    requires \forall integer i; 0 <= i < (p->k * p->k) * 256 ==> 0 <= Ahat[i] < Q;
    requires \forall integer i; 0 <= i < p->k * 256 ==> 0 <= s[i] < Q;
    assigns out[0 .. p->k * 256 - 1], ntt_ws[4096 .. 6143];
    ensures \forall integer i; 0 <= i < p->k * 256 ==> 0 <= out[i] < Q;
*/
void rmdq_mat_vec_mul_ahat(const int *Ahat, const int *s, int *out, const rmdq_params *p) {
    if (p->n != 256 || p->q != Q || p->k > RMDQ_MAXK) {
        rmdq_mat_vec_mul_stream(Ahat, s, out, p);
        return;
    }
    {
        int *shat = WS_SHAT, *ohat = WS_OHAT;
        int i, j, t;
        /*@ loop invariant sh: \forall integer tt; 0 <= tt < j * 256 ==> 0 <= shat[tt] < Q;
            loop invariant sh_rng: 0 <= j <= p->k;
            loop assigns j, t, ntt_ws[4096 .. 5119];
            loop variant p->k - j;
        */
        for (j = 0; j < p->k; j++) {
            int tmp[256];
            /*@ loop invariant tmp_in2: \forall integer tt; 0 <= tt < t
                                        ==> tmp[tt] == s[j * 256 + tt];
                loop invariant tmp_can2: \forall integer tt; 0 <= tt < t ==> 0 <= tmp[tt] < Q;
                loop assigns t, tmp[0..255];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) tmp[t] = s[j * 256 + t];
            rmdq_ntt_fwd(tmp);
            /*@ loop invariant cp2: \forall integer tt; 0 <= tt < t
                                    ==> shat[j * 256 + tt] == tmp[tt];
                loop invariant cp2_can: \forall integer tt; 0 <= tt < t
                                        ==> 0 <= shat[j * 256 + tt] < Q;
                loop invariant cp2_tmp: \forall integer tt; 0 <= tt < 256 ==> 0 <= tmp[tt] < Q;
                loop assigns t, ntt_ws[4096 .. 5119];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) shat[j * 256 + t] = tmp[t];
        }
        /*@ loop invariant oc_i: \forall integer tt; 0 <= tt < i * 256 ==> 0 <= out[tt] < Q;
            loop invariant oc_i_rng: 0 <= i <= p->k;
            loop assigns i, j, t, ntt_ws[5120 .. 6143], out[0 .. p->k * 256 - 1];
            loop variant p->k - i;
        */
        for (i = 0; i < p->k; i++) {
            int acc[256];
            /*@ loop invariant ai: \forall integer tt; 0 <= tt < t ==> acc[tt] == 0;
                loop invariant ai_can: \forall integer tt; 0 <= tt < t ==> 0 <= acc[tt] < Q;
                loop assigns t, acc[0..255];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) acc[t] = 0;
            /*@ loop invariant aj_sig: \forall integer tt; 0 <= tt < 256 ==> -Q < acc[tt] < Q;
                loop assigns j, acc[0..255];
                loop variant p->k - j;
            */
            for (j = 0; j < p->k; j++) {
                int k2;
                /*@ loop invariant ak_sig: \forall integer tt; 0 <= tt < 256 ==> -Q < acc[tt] < Q;
                    loop assigns k2, acc[0..255];
                    loop variant 128 - k2;
                */
                for (k2 = 0; k2 < 128; k2++) {
                    int a0 = Ahat[(i * p->k + j) * 256 + 2 * k2];
                    int a1 = Ahat[(i * p->k + j) * 256 + 2 * k2 + 1];
                    int b0 = shat[j * 256 + 2 * k2];
                    int b1 = shat[j * 256 + 2 * k2 + 1];
                    int z = RMDQ_ZP[k2];
                    long c0 = (long)a0 * b0 + (((long)a1 * b1) % Q) * z;
                    long c1 = (long)a0 * b1 + (long)a1 * b0;
                    long e0 = acc[2 * k2] + c0;
                    long e1 = acc[2 * k2 + 1] + c1;
                    acc[2 * k2] = (int)(e0 % Q);
                    acc[2 * k2 + 1] = (int)(e1 % Q);
                }
            }
            /*@ loop invariant nz: \forall integer tt; 0 <= tt < t ==> 0 <= acc[tt] < Q;
                loop invariant nz_sig: \forall integer tt; t <= tt < 256 ==> -Q < acc[tt] < Q;
                loop assigns t, acc[0..255];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) { acc[t] %= Q; if (acc[t] < 0) acc[t] += Q; }
            /*@ loop invariant ocp: \forall integer tt; 0 <= tt < t
                                    ==> ohat[i * 256 + tt] == acc[tt];
                loop invariant ocp_can: \forall integer tt; 0 <= tt < t
                                        ==> 0 <= ohat[i * 256 + tt] < Q;
                loop invariant ocp_acc: \forall integer tt; 0 <= tt < 256 ==> 0 <= acc[tt] < Q;
                loop assigns t, ntt_ws[5120 .. 6143];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) ohat[i * 256 + t] = acc[t];
            rmdq_ntt_inv(ohat + i * 256);
            /*@ loop invariant oo: \forall integer tt; 0 <= tt < t
                                   ==> out[i * 256 + tt] == ohat[i * 256 + tt];
                loop invariant oo_can: \forall integer tt; 0 <= tt < t
                                       ==> 0 <= out[i * 256 + tt] < Q;
                loop invariant oo_oh: \forall integer tt; 0 <= tt < 256
                                      ==> 0 <= ohat[i * 256 + tt] < Q;
                loop assigns t, out[0 .. p->k * 256 - 1];
                loop variant 256 - t;
            */
            for (t = 0; t < 256; t++) out[i * 256 + t] = ohat[i * 256 + t];
        }
    }
}
