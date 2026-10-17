/* WP harness (K3): arithmetic core of the pointwise basemul pair
 * (c0 = a0*b0 + a1*b1*z, c1 = a0*b1 + a1*b0 in Z_q).
 *
 * Composition of evidence for the full pointwise step:
 *   - basemul_pair_scalar (verbatim shape of the scalar twin in
 *     c/ntt.c rmdq_poly_mul_ntt): WP proves canonical outputs AND the
 *     exact congruences to the mathematical products, for all canonical
 *     inputs;
 *   - basemul_pair_ct (verbatim shape of the CT twin in
 *     c/ntt.c rmdq_poly_mul_ntt_ct / rmdq_mat_vec_mul_ntt_ct): WP proves
 *     canonical outputs for all canonical inputs. The value congruences
 *     compose from three all-inputs pieces (no gap):
 *       (i)   barrett_u32 == x % Q for ALL x (CBMC, docs/audit/cbmc_barrett.c),
 *             so p1..p5 carry the exact product congruences;
 *       (ii)  the mod-mult chain lemma over canonical p1..p5, PROVED in a
 *             clean context (WP, docs/audit/wp_basemul_chain.c; closes via
 *             the euclidean decomposition a*b*z == Q*((a*b)/Q)*z + p2*z);
 *       (iii) sub_q_masked == x % Q for ALL x (CBMC), so
 *             c0 == (p1+p3)%Q == (a0*b0 + a1*b1*z)%Q, same for c1.
 *     Writing (ii) directly inside this file's contract-matching context
 *     makes the provers flake on trivially-instantiated side goals (e.g.
 *     p4 == (a0*b1)%Q times out here, proves in the clean file), hence
 *     the clean-context split; see docs/results/formal-core.md §5;
 *   - barrett_u32's contract is discharged by CBMC for ALL inputs
 *     (docs/audit/cbmc_barrett.c, 0 of 1182 failed); the masked helpers'
 *     contracts are proven from their bodies in c/ntt.c;
 *   - accumulate_step mirrors the masked accumulation of
 *     rmdq_mat_vec_mul_ntt_ct (acc stays canonical congruent mod Q).
 * The remaining open piece of NTT functional correctness is the
 * loop-schedule lift over the workspace-global plumbing (documented in
 * docs/results/formal-core.md).
 *
 * Build/run:
 *   PATH=/usr/local/bin:$PATH frama-c -wp -wp-rte -wp-prover alt-ergo,z3 \
 *     -wp-cache none -wp-timeout 30 -wp-fct \
 *     basemul_pair_scalar,basemul_pair_ct,accumulate_step \
 *     docs/audit/wp_basemul.c c/ntt.c
 */
#include "../../c/ntt.c"

/* scalar basemul pair; mirror of the pointwise block in c/ntt.c
 * rmdq_poly_mul_ntt (long c0/c1 + conditional reduction) */
/*@ requires 0 <= a0 < Q && 0 <= a1 < Q && 0 <= b0 < Q && 0 <= b1 < Q;
    requires 0 <= z < Q;
    requires \valid(r0) && \valid(r1);
    assigns *r0, *r1;
    ensures 0 <= *r0 < Q && 0 <= *r1 < Q;
    ensures (*r0 - (a0 * b0 + a1 * b1 * z) % Q) % Q == 0;
    ensures (*r1 - (a0 * b1 + a1 * b0) % Q) % Q == 0;
*/
void basemul_pair_scalar(int a0, int a1, int b0, int b1, int z, int *r0, int *r1) {
    long c0 = (long)a0 * b0 + (long)a1 * b1 * z;
    long c1 = (long)a0 * b1 + (long)a1 * b0;
    long v0 = c0 % Q;
    long v1 = c1 % Q;
    if (v0 < 0) v0 += Q;
    if (v1 < 0) v1 += Q;
    /*@ assert 0 <= v0 < Q; */
    /*@ assert 0 <= v1 < Q; */
    /*@ assert (v0 - c0 % Q) % Q == 0; */
    /*@ assert (v1 - c1 % Q) % Q == 0; */
    *r0 = (int)v0;
    *r1 = (int)v1;
}

/* constant-time basemul pair; mirror of the pointwise block in c/ntt.c
 * rmdq_poly_mul_ntt_ct / rmdq_mat_vec_mul_ntt_ct (Barrett + masked). */
/*@ requires 0 <= a0 < Q && 0 <= a1 < Q && 0 <= b0 < Q && 0 <= b1 < Q;
    requires 0 <= z < Q;
    requires \valid(r0) && \valid(r1);
    assigns *r0, *r1;
    ensures 0 <= *r0 < Q && 0 <= *r1 < Q;
*/
void basemul_pair_ct(int a0, int a1, int b0, int b1, int z, int *r0, int *r1) {
    int p1 = barrett_u32((unsigned long)a0 * (unsigned long)b0);
    int p2 = barrett_u32((unsigned long)a1 * (unsigned long)b1);
    int p3 = barrett_u32((unsigned long)p2 * (unsigned long)z);
    int p4 = barrett_u32((unsigned long)a0 * (unsigned long)b1);
    int p5 = barrett_u32((unsigned long)a1 * (unsigned long)b0);
    int c0 = sub_q_masked(p1 + p3);
    int c1 = sub_q_masked(p4 + p5);
    /*@ assert 0 <= p3 && p3 < Q; */
    /*@ assert 0 <= p5 && p5 < Q; */
    *r0 = c0;
    *r1 = c1;
}

/* masked accumulate step; mirror of the mat-vec inner accumulation
 * acc = sub_q_masked(acc + c) in c/ntt.c rmdq_mat_vec_mul_ntt_ct */
/*@ requires 0 <= acc < Q && 0 <= c < Q;
    assigns \nothing;
    ensures 0 <= \result < Q;
    ensures (\result - (acc + c) % Q) % Q == 0;
*/
int accumulate_step(int acc, int c) {
    return sub_q_masked(acc + c);
}
