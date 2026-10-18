/* BLAKE3 (unkeyed) one-shot hash + XOF, portable C90, constant-time.
 * K5 suite: replaces SHAKE128/256 hash/XOF roles.
 * `rmdq_prf_stream` = ChaCha20 keystream under a BLAKE3-derived key
 * (b"RMDQ-prf" || in -> 32-byte key, zero nonce, counter 0).
 */
#ifndef RMDQ_BLAKE3_H
#define RMDQ_BLAKE3_H

void rmdq_blake3_xof(unsigned char *out, unsigned long outlen,
                     const unsigned char *in, unsigned long inlen);
void rmdq_blake3(unsigned char *out32, const unsigned char *in,
                 unsigned long inlen);
void rmdq_prf_stream(unsigned char *out, unsigned long outlen,
                     const unsigned char *in, unsigned long inlen);

#endif
