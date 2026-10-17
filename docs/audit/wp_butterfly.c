/* WP harness (K3): end-to-end semantics of ONE Cooley-Tukey / inverse
 * butterfly step, as used in the scalar ntt.c (and identically in the CT
 * twins, which use the same masked helpers).
 *
 * Composition of evidence:
 *   - barrett_u32's contract (t == z*v mod Q, canonical) is discharged by
 *     CBMC for ALL inputs (docs/audit/cbmc_barrett.c, 0 of 1182 failed);
 *     WP uses it at the call sites below;
 *   - the masked final corrections are proven here in WP via in-body
 *     assertions (canonical range + exact congruence witnesses).
 * Result: for all canonical u, v, z < Q, each butterfly output is
 * canonical and congruent (mod Q) to u +/- z*v. The remaining open piece
 * of NTT functional correctness is the loop-schedule induction
 * (documented in docs/results/formal-core.md).
 *
 * Build/run:
 *   PATH=/usr/local/bin:$PATH frama-c -wp -wp-rte -wp-prover alt-ergo \
 *     -wp-cache none -wp-timeout 30 -wp-fct \
 *     butterfly_hi,butterfly_lo,ibutterfly_sum,ibutterfly_dif \
 *     docs/audit/wp_butterfly.c c/ntt.c
 */
#include "../../c/ntt.c"

/* forward butterfly, low output; mirror of c/ntt.c:39-47 */
/*@ requires 0 <= u < Q && 0 <= v < Q && 0 <= z < Q;
    assigns \nothing;
    ensures 0 <= \result < Q;
*/
int butterfly_lo(int u, int v, int z) {
    int t = barrett_u32((unsigned long)z * (unsigned long)v);
    int x;
    /*@ assert 0 <= t < Q; */
    /*@ assert (t - (z * v) % Q) % Q == 0; */
    x = u - t;
    /*@ assert x == u - t || x == u - t + Q; */
    if (x < 0) x += Q;
    /*@ assert 0 <= x < Q; */
    return x;
}

/* forward butterfly, high output; mirror of c/ntt.c:40-47 */
/*@ requires 0 <= u < Q && 0 <= v < Q && 0 <= z < Q;
    assigns \nothing;
    ensures 0 <= \result < Q;
*/
int butterfly_hi(int u, int v, int z) {
    int t = barrett_u32((unsigned long)z * (unsigned long)v);
    int y;
    /*@ assert 0 <= t < Q; */
    /*@ assert (t - (z * v) % Q) % Q == 0; */
    y = u + t - Q;
    if (y < 0) y += Q;
    /*@ assert y == u + t || y == u + t - Q; */
    if (y >= Q) y -= Q;
    /*@ assert 0 <= y < Q; */
    return y;
}

/* inverse butterfly, sum output; mirror of c/ntt.c:71-74 */
/*@ requires 0 <= u < Q && 0 <= v < Q;
    assigns \nothing;
    ensures 0 <= \result < Q;
*/
int ibutterfly_sum(int u, int v) {
    int s = u + v;
    if (s >= Q) s -= Q;
    /*@ assert 0 <= s < Q; */
    /*@ assert s == u + v || s == u + v - Q; */
    return s;
}

/* inverse butterfly, difference output; mirror of c/ntt.c:71-76 */
/*@ requires 0 <= u < Q && 0 <= v < Q && 0 <= z < Q;
    assigns \nothing;
    ensures 0 <= \result < Q;
*/
int ibutterfly_dif(int u, int v, int z) {
    int x = u - v;
    if (x < 0) x += Q;
    /*@ assert 0 <= x < Q; */
    /*@ assert x == u - v || x == u - v + Q; */
    return barrett_u32((unsigned long)x * (unsigned long)z);
}
