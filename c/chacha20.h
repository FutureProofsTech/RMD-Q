/* ChaCha20 (RFC 8439) keystream, portable C90, constant-time.
 * K5 suite: stream/PRF role (key/error streams, coins) -- callers use the
 * raw keystream bytes via rmdq_prf_stream (blake3.h).
 */
#ifndef RMDQ_CHACHA20_H
#define RMDQ_CHACHA20_H

void rmdq_chacha20_keystream(unsigned char *out, unsigned long outlen,
                             const unsigned char key[32],
                             const unsigned char nonce[12],
                             unsigned counter);

#endif
