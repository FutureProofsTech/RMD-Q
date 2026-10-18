/* RMD-Q-SIG v4 (large-q redesign) C API -- G4.3 port of
 * ref/rmdq_sig4.py (the byte-exact reference; all streams, packings and
 * loop orders there are the frozen contract). q = 8380417, n = 256,
 * gamma1 = 2^17, eta = 2 fixed; tau = 39/49/60 for k = 2/3/4.
 *
 * pk = seed_A(16) || seed_P(16) || pack23(b) || triples(7B each)
 * sk = pack23(s) || pack23(e) || pk
 * wire = ctilde(32) || h(3B each, t) || z_lat(18b/coeff) ||
 *        z_mq(18b/coeff) || nh(u16) || positions(u16 each) || sign bits
 *
 * Signing is variable-time by design (ML-DSA-style rejection loop);
 * verification is shaped for constant time (fixed loops, aggregate
 * accept). Single-threaded (static scratch), as with v3. */
#ifndef RMDQ_SIG4_H
#define RMDQ_SIG4_H

#define RMDQ_SIG4_MAXMSG 4096

int rmdq_sig4_pklen(int k, int t, int m);
int rmdq_sig4_sklen(int k, int t, int m);

int rmdq_sig4_keygen(int k, int t, int m, int w, int eta_e,
                     const unsigned char *seedA, const unsigned char *seedP,
                     const unsigned char *seedS,
                     unsigned char *pk, unsigned char *sk);

int rmdq_sig4_sign(int k, int t, int m, const unsigned char *sk,
                   const unsigned char *msg, int msglen,
                   const unsigned char *rnd_or_null,
                   unsigned char *sig, int *siglen_out);

int rmdq_sig4_verify(int k, int t, int m, const unsigned char *pk,
                     const unsigned char *msg, int msglen,
                     const unsigned char *sig, int siglen);

#endif
