/* wp_basemul_chain.c -- the mod-mult chain lemma, proved in a clean
 * context (WP, alt-ergo+z3, all goals green: 23/23).
 *
 * This isolates the value-step of the CT basemul pair (c/ntt.c):
 *     c0 = (p1 + p3) % Q,  p1 == (a0*b0) % Q,  p3 == (p2*z) % Q
 *                       p2 == (a1*b1) % Q
 * against the mathematical products
 *     (a0*b0 + a1*b1*z) % Q   and   (a0*b1 + a1*b0) % Q.
 * In production, p1..p5 come from barrett_u32 (CBMC-all-inputs:
 * docs/audit/cbmc_barrett.c) and the final reduction from sub_q_masked
 * (CBMC-all-inputs), both replacing the `%` used here;
 * docs/audit/wp_basemul.c carries the canonicality half of the same
 * pair in the contract-matching context. See
 * docs/results/formal-core.md section 5 for the composition.
 *
 * The key step: the mod-mult congruence (a1*b1*z) % Q == (p2*z) % Q
 * from p2 == (a1*b1) % Q is beyond the provers as stated, but closes
 * once the euclidean decomposition is materialized first
 * (assert `base`: a1*b1*z == Q*((a1*b1)/Q)*z + p2*z). Both provers then
 * discharge the multiple-removal. This trick was found in K3.2 while
 * minimizing the failing goal; it is an assert-only device, the C
 * statements are just the reduction.
 *
 * Reproduce (all green, 23/23):
 *   PATH=/usr/local/bin:$PATH frama-c -wp -wp-rte -wp-prover alt-ergo,z3 \
 *     -wp-cache none -wp-timeout 30 -wp-fct ct_c0,ct_c1 \
 *     docs/audit/wp_basemul_chain.c
 */

#define Q 3329

/*@ requires 0 <= a0 < Q && 0 <= a1 < Q && 0 <= b0 < Q && 0 <= b1 < Q;
    requires 0 <= z < Q;
    requires 0 <= p1 < Q && p1 == (a0 * b0) % Q;
    requires 0 <= p2 < Q && p2 == (a1 * b1) % Q;
    requires 0 <= p3 < Q && p3 == (p2 * z) % Q;
    assigns \nothing;
    ensures 0 <= \result < Q;
    ensures \result == (p1 + p3) % Q;
    ensures (\result - (a0 * b0 + a1 * b1 * z) % Q) % Q == 0;
*/
int ct_c0(int a0, int a1, int b0, int b1, int z, int p1, int p2, int p3) {
    /*@ assert m1b: (p2 * z) % Q == p3; */
    /*@ assert base: a1 * b1 * z == Q * ((a1 * b1) / Q) * z + p2 * z; */
    /*@ assert m1: (a1 * b1 * z) % Q == (p2 * z) % Q; */
    /*@ assert m2: (a0 * b0 + a1 * b1 * z) % Q == (p1 + p3) % Q; */
    return (p1 + p3) % Q;
}

/*@ requires 0 <= a0 < Q && 0 <= a1 < Q && 0 <= b0 < Q && 0 <= b1 < Q;
    requires 0 <= p4 < Q && p4 == (a0 * b1) % Q;
    requires 0 <= p5 < Q && p5 == (a1 * b0) % Q;
    assigns \nothing;
    ensures 0 <= \result < Q;
    ensures \result == (p4 + p5) % Q;
    ensures (\result - (a0 * b1 + a1 * b0) % Q) % Q == 0;
*/
int ct_c1(int a0, int a1, int b0, int b1, int p4, int p5) {
    /*@ assert m3: (a0 * b1) % Q == p4; */
    /*@ assert m4: (a1 * b0) % Q == p5; */
    /*@ assert m5: (a0 * b1 + a1 * b0) % Q == (p4 + p5) % Q; */
    return (p4 + p5) % Q;
}
