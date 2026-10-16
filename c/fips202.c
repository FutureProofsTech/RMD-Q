/* Keccak-f1600 reference permutation + Keccak sponge for SHAKE. C90. */
#include "fips202.h"

static unsigned long long load64(const unsigned char *x) {
    unsigned long long r = 0;
    int i;
    for (i = 0; i < 8; i++) r |= ((unsigned long long)x[i]) << (8 * i);
    return r;
}

static void store64(unsigned char *x, unsigned long long v) {
    int i;
    for (i = 0; i < 8; i++) x[i] = (unsigned char)(v >> (8 * i));
}
static unsigned long long ROL(unsigned long long a, int o) {
    return (a << o) ^ (a >> (64 - o));
}

/* round constants */
static const unsigned long long RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};
/* Rho/Pi schedule is unrolled with literal lanes+rotations inside keccakf
 * (chain verified mechanically); no tables needed. */
static void keccakf(unsigned long long s[25]) {
    int round, j;
    unsigned long long t, bc[5];
    for (round = 0; round < 24; round++) {
        /* Theta */
        for (j = 0; j < 5; j++)
            bc[j] = s[j] ^ s[j+5] ^ s[j+10] ^ s[j+15] ^ s[j+20];
        for (j = 0; j < 5; j++) {
            t = bc[(j+4)%5] ^ ROL(bc[(j+1)%5], 1);
            s[j] ^= t; s[j+5] ^= t; s[j+10] ^= t; s[j+15] ^= t; s[j+20] ^= t;
        }
        /* Rho+Pi, fully unrolled: literal lanes + rotations (chain
         * verified: lanes 1..24 exactly once; byte-identical schedule) */
        t = s[1];
        bc[0] = s[10]; s[10] = ROL(t, 1); t = bc[0];
        bc[0] = s[7]; s[7] = ROL(t, 3); t = bc[0];
        bc[0] = s[11]; s[11] = ROL(t, 6); t = bc[0];
        bc[0] = s[17]; s[17] = ROL(t, 10); t = bc[0];
        bc[0] = s[18]; s[18] = ROL(t, 15); t = bc[0];
        bc[0] = s[3]; s[3] = ROL(t, 21); t = bc[0];
        bc[0] = s[5]; s[5] = ROL(t, 28); t = bc[0];
        bc[0] = s[16]; s[16] = ROL(t, 36); t = bc[0];
        bc[0] = s[8]; s[8] = ROL(t, 45); t = bc[0];
        bc[0] = s[21]; s[21] = ROL(t, 55); t = bc[0];
        bc[0] = s[24]; s[24] = ROL(t, 2); t = bc[0];
        bc[0] = s[4]; s[4] = ROL(t, 14); t = bc[0];
        bc[0] = s[15]; s[15] = ROL(t, 27); t = bc[0];
        bc[0] = s[23]; s[23] = ROL(t, 41); t = bc[0];
        bc[0] = s[19]; s[19] = ROL(t, 56); t = bc[0];
        bc[0] = s[13]; s[13] = ROL(t, 8); t = bc[0];
        bc[0] = s[12]; s[12] = ROL(t, 25); t = bc[0];
        bc[0] = s[2]; s[2] = ROL(t, 43); t = bc[0];
        bc[0] = s[20]; s[20] = ROL(t, 62); t = bc[0];
        bc[0] = s[14]; s[14] = ROL(t, 18); t = bc[0];
        bc[0] = s[22]; s[22] = ROL(t, 39); t = bc[0];
        bc[0] = s[9]; s[9] = ROL(t, 61); t = bc[0];
        bc[0] = s[6]; s[6] = ROL(t, 20); t = bc[0];
        bc[0] = s[1]; s[1] = ROL(t, 44); t = bc[0];
        /* Chi */
        for (j = 0; j < 25; j += 5) {
            unsigned long long a0=s[j],a1=s[j+1],a2=s[j+2],a3=s[j+3],a4=s[j+4];
            s[j]=a0^((~a1)&a2); s[j+1]=a1^((~a2)&a3); s[j+2]=a2^((~a3)&a4);
            s[j+3]=a3^((~a4)&a0); s[j+4]=a4^((~a0)&a1);
        }
        /* Iota */
        s[0] ^= RC[round];
    }
}

static void keccak_absorb_squeeze(unsigned char *out, unsigned long outlen,
                                  const unsigned char *in, unsigned long inlen,
                                  int rate, unsigned char delim) {
    unsigned long long s[25];
    unsigned char t[200];
    int i, j;
    for (i = 0; i < 25; i++) s[i] = 0;
    /* absorb full blocks */
    while (inlen >= (unsigned long)rate) {
        for (i = 0; i < rate / 8; i++) s[i] ^= load64(in + 8 * i);
        keccakf(s);
        in += rate; inlen -= rate;
    }
    /* last block + padding */
    for (i = 0; i < rate; i++) t[i] = 0;
    for (i = 0; i < (int)inlen; i++) t[i] = in[i];
    t[inlen] ^= delim;
    t[rate - 1] ^= 0x80;
    for (i = 0; i < rate / 8; i++) s[i] ^= load64(t + 8 * i);
    keccakf(s);
    /* squeeze: lane-wise stores (byte-identical to per-byte extraction) */
    while (outlen > 0) {
        int block = outlen < (unsigned long)rate ? (int)outlen : rate;
        int nlane = block / 8, k;
        for (k = 0; k < nlane; k++) store64(out + 8 * k, s[k]);
        for (j = 8 * nlane; j < block; j++) {
            /* extract byte j of state */
            out[j] = (unsigned char)((s[j / 8] >> (8 * (j % 8))));
        }
        outlen -= (unsigned long)block;
        out += block;
        if (outlen) keccakf(s);
    }
}

void rmdq_shake128(unsigned char *out, unsigned long outlen,
                   const unsigned char *in, unsigned long inlen) {
    keccak_absorb_squeeze(out, outlen, in, inlen, 168, 0x1F);
}
void rmdq_shake256(unsigned char *out, unsigned long outlen,
                   const unsigned char *in, unsigned long inlen) {
    keccak_absorb_squeeze(out, outlen, in, inlen, 136, 0x1F);
}
