/* RMD-Q-SIG v4 ring arithmetic: q = 8380417, n = 256, R = 2^32.
 * Conventions and tables frozen by ref/ntt32_tables_gen.py (all
 * self-checks run there); this file is the C authority for c/sig4.c.
 * Arrays are unsigned long[256], coefficients in [0, q). Forward NTT
 * output is Montgomery-scaled with bit-reversed index storage; polymul()
 * hides all domain details (plain in, plain out, negacyclic mod q). */
#ifndef RMDQ_NTT32_H
#define RMDQ_NTT32_H

/* a*b*2^-32 mod q (Dilithium-style signed REDC32), inputs in [0,q). */
unsigned long rmdq32_redc(unsigned long a, unsigned long b);

/* Forward CT butterfly, len 128 -> 1; input converted to Montgomery. */
void rmdq32_ntt(unsigned long a[256]);

/* Inverse GS butterfly, len 1 -> 128, final fold by N^-1 (Montgomery). */
void rmdq32_intt(unsigned long a[256]);

/* Negacyclic product in Z_q[x]/(x^256+1): c = intt(pointwise(ntt(a),
 * ntt(b))). Inputs and output plain (not Montgomery-scaled). */
void rmdq32_polymul(unsigned long c[256], const unsigned long a[256],
                    const unsigned long b[256]);

#endif
