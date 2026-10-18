/* RMD-Q-SIG v4 ring arithmetic (see ntt32.h). Mirrors
 * ref/ntt32_tables_gen.py 1:1 (REDC32 signed form, CT forward with
 * k = 256/(2L)+m ascending, GS inverse with the same k pairing, final
 * N^-1 fold). 64-bit intermediates use unsigned long long (C90 + GCC
 * extension; strict target omits -Wpedantic accordingly). */
#include "ntt32_tables.h"
#include "ntt32.h"

#define Q32 8380417UL

unsigned long rmdq32_redc(unsigned long a, unsigned long b) {
    unsigned long long t = (unsigned long long)a * (unsigned long long)b;
    unsigned long m = ((unsigned long)(unsigned int)t * RMDQ32_QINV) &
                      0xFFFFFFFFUL;
    long long r = (long long)t -
                  (long long)((unsigned long long)m * (unsigned long long)Q32);
    r >>= 32;
    if (r < 0) r += (long long)Q32;
    return (unsigned long)r;
}

void rmdq32_ntt(unsigned long a[256]) {
    int k = 0, length = 128, start, j;
    for (j = 0; j < 256; j++) a[j] = rmdq32_redc(a[j], RMDQ32_R2);
    while (length >= 1) {
        for (start = 0; start < 256; start += 2 * length) {
            unsigned long z = RMDQ32_ZETAS[++k];
            for (j = start; j < start + length; j++) {
                unsigned long t = rmdq32_redc(z, a[j + length]);
                unsigned long s = a[j] + t;
                if (s >= Q32) s -= Q32;
                a[j + length] = a[j] >= t ? a[j] - t : a[j] + Q32 - t;
                a[j] = s;
            }
        }
        length >>= 1;
    }
}

void rmdq32_intt(unsigned long a[256]) {
    int length = 1, kbase, start, m, j;
    while (length <= 128) {
        kbase = 256 / (2 * length);
        m = 0;
        for (start = 0; start < 256; start += 2 * length) {
            unsigned long z = RMDQ32_IZETAS[kbase + m];
            for (j = start; j < start + length; j++) {
                unsigned long u = a[j], v = a[j + length];
                unsigned long s = u + v;
                if (s >= Q32) s -= Q32;
                a[j] = s;
                a[j + length] =
                    rmdq32_redc(u >= v ? u - v : u + Q32 - v, z);
            }
            m++;
        }
        length <<= 1;
    }
    for (j = 0; j < 256; j++) a[j] = rmdq32_redc(a[j], RMDQ32_NINV);
}

void rmdq32_polymul(unsigned long c[256], const unsigned long a[256],
                    const unsigned long b[256]) {
    unsigned long ta[256], tb[256];
    int i;
    for (i = 0; i < 256; i++) {
        ta[i] = a[i];
        tb[i] = b[i];
    }
    rmdq32_ntt(ta);
    rmdq32_ntt(tb);
    for (i = 0; i < 256; i++) ta[i] = rmdq32_redc(ta[i], tb[i]);
    rmdq32_intt(ta);
    for (i = 0; i < 256; i++) c[i] = ta[i];
}
