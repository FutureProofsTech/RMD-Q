/* Phase-1 K3 network probe: emits, from the PRODUCTION transforms, the
 * 256x256 transfer matrices over Z_q obtained by running each transform on
 * every standard basis vector e_j (input 0 except a[j] = 1).
 *
 * Why this is a complete argument (not sampling): each butterfly step of
 * c/ntt.c is proven (Frama-C WP, docs/audit/wp_butterfly.c) to output the
 * canonical residue of a Z_q-linear combination of its two inputs. Every
 * step of the schedule is therefore linear over Z_q, so the whole transform
 * is a linear map (Z_q)^256 -> (Z_q)^256; a linear map is determined by its
 * values on the 256 basis vectors. ref/ntt_matrix_check.py verifies these
 * matrices against first principles (evaluation at odd powers of 17,
 * closed-form tables, mutual inverse), turning the schedule composition
 * into a machine-checked finite statement.
 *
 * Also emits deterministic linearity and negacyclic-multiply trials for
 * belt-and-braces cross-checks against ref/rmdq_ntt.py.
 *
 * Build: make ntt_probe      Run: ./ntt_probe
 */
#include <stdio.h>
#include "ntt.h"

#define N 256

static void print_vec(const int *a) {
    int i;
    for (i = 0; i < N; i++) printf(i ? " %d" : "%d", a[i]);
    printf("\n");
}

static void matrix(const char *tag, void (*f)(int *)) {
    int j, t, a[N];
    printf("TAG %s\n", tag);
    for (j = 0; j < N; j++) {
        for (t = 0; t < N; t++) a[t] = 0;
        a[j] = 1;
        f(a);
        print_vec(a);
    }
}

static unsigned long long rng_state = 88172645463325252ULL;

static int rnd(int mod) {
    rng_state = rng_state * 6364136223846793005ULL + 1442695040888963407ULL;
    return (int)((rng_state >> 33) % (unsigned long long)mod);
}

int main(void) {
    int i, trial;
    matrix("FWD", rmdq_ntt_fwd);
    matrix("INV", rmdq_ntt_inv);
    matrix("FWD_CT", rmdq_ntt_fwd_ct);
    matrix("INV_CT", rmdq_ntt_inv_ct);
#ifdef __AVX2__
    matrix("FWD_AVX2", rmdq_ntt_fwd_avx2);
    matrix("INV_AVX2", rmdq_ntt_inv_avx2);
#endif
    /* linearity trials: fwd(x+y) == fwd(x)+fwd(y) mod q */
    printf("TAG LIN\n");
    for (trial = 0; trial < 5; trial++) {
        int x[N], y[N], sx[N], fy[N], fs[N];
        for (i = 0; i < N; i++) {
            x[i] = rnd(3329);
            y[i] = rnd(3329);
            sx[i] = (x[i] + y[i]) % 3329;
        }
        rmdq_ntt_fwd(x);
        rmdq_ntt_fwd(y);
        rmdq_ntt_fwd(sx);
        for (i = 0; i < N; i++) { fy[i] = y[i]; fs[i] = sx[i]; }
        print_vec(x);
        print_vec(fy);
        print_vec(fs);
    }
    /* negacyclic multiply trials vs schoolbook (checked in Python) */
    printf("TAG MUL\n");
    for (trial = 0; trial < 3; trial++) {
        int a[N], b[N], c[N];
        for (i = 0; i < N; i++) { a[i] = rnd(3329); b[i] = rnd(3329); }
        rmdq_poly_mul_ntt(a, b, c, 256, 3329);
        print_vec(a);
        print_vec(b);
        print_vec(c);
    }
    printf("END\n");
    return 0;
}
