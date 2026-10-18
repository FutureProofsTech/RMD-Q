/* Minimal Keccak-f1600 + SHAKE128/256 one-shot (public-domain style, C90).
 * Follows FIPS 202 padding 0x1F ... 0x80, rates 168 (SHAKE128) / 136 (SHAKE256).
 * For test + embedded portability. NOT optimized.
 */
#ifndef RMDQ_FIPS202_H
#define RMDQ_FIPS202_H

void rmdq_shake128(unsigned char *out, unsigned long outlen,
                   const unsigned char *in, unsigned long inlen);
void rmdq_shake256(unsigned char *out, unsigned long outlen,
                   const unsigned char *in, unsigned long inlen);

#ifdef __AVX2__
/* Batched 4-way SHAKE128, 24-byte in -> 1024-byte out per state
 * (c/keccak4x_avx2.c; x86_64 only). out = 4x1024 bytes state-major,
 * in = 4x24 bytes. Byte-identical to 4 scalar rmdq_shake128 calls
 * (selftest "avx2 shake128x4 equiv"). Used by expand_A batching only. */
void rmdq_shake128x4_1024(unsigned char *out, const unsigned char *in);
#endif

#endif
