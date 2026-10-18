/* RMD-Q-SIG v5 (P0.2 redesign: MQ leg REMOVED) C API -- K16.3 port of
 * ref/rmdq_sig5.py (the byte-exact reference; all streams, packings and
 * loop orders there are the frozen contract). q = 8380417, n = 256,
 * gamma1 = 2^17, gamma2 = (q-1)/88, eta = 2 fixed; tau = 39/49/60 for
 * k = 2/3/4.
 *
 * v4's planted-MQ leg (seed_P, P triples, py, h, z_mq, c_scalar) leaked
 * the secret key (docs/audit/P0.2-signature-key-recovery.md) and carried
 * no soundness (K15e, docs/14 Sec B). v5 deletes it:
 *
 * pk  = seed_A(16) || pack23(b)
 * sk  = pack23(s) || pack23(e) || pk
 * wire = ctilde(32) || z(18b/coeff, k*576 B) || nh(u16) ||
 *        positions(u16 each) || sign bits
 *
 * Signing is variable-time by design (ML-DSA-style rejection loop);
 * verification is shaped for constant time (fixed loops, aggregate
 * accept). Single-threaded (static scratch), as with v3/v4. */
#ifndef RMDQ_SIG5_H
#define RMDQ_SIG5_H

#define RMDQ_SIG5_MAXMSG 4096

int rmdq_sig5_pklen(int k);
int rmdq_sig5_sklen(int k);
int rmdq_sig5_siglen_max(int k);

int rmdq_sig5_keygen(int k, int w, int eta_e,
                     const unsigned char *seedA,
                     const unsigned char *seedS,
                     unsigned char *pk, unsigned char *sk);

int rmdq_sig5_sign(int k, const unsigned char *sk,
                   const unsigned char *msg, int msglen,
                   const unsigned char *rnd_or_null,
                   unsigned char *sig, int *siglen_out);

int rmdq_sig5_verify(int k, const unsigned char *pk,
                     const unsigned char *msg, int msglen,
                     const unsigned char *sig, int siglen);

#endif
