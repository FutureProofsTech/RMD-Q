/* RMD-Q hybrid signature HYB1 (K18): lattice leg = RMD-Q-SIG v5, MQ leg =
 * vendored MAYO round-3 (third_party/mayo, Apache-2.0, pinned upstream).
 * Both legs are signed over domain-labeled message derivatives with
 * independent keys and independent randomness; verification requires
 * BOTH legs to accept. Sequential composition -- no shared mask, no
 * fused equations -- so the P0.2 cancellation/linearization channels
 * cannot reappear by construction. Design: docs/19; wire: spec/08.
 *
 * Wire: sig = 0x01 || u16le(len5) || v5_wire || mayo_sig
 *       pk  = 0x01 || v5_pk  || mayo_cpk
 *       sk  = 0x01 || v5_sk  || mayo_csk
 * Labeled messages: "RMDQ-HYB1-LAT-v1" || msg (v5),
 *                   "RMDQ-HYB1-MQ-v1"  || msg (MAYO).
 *
 * Levels: 0/1/2 -> (k=2, MAYO_1), (k=3, MAYO_3), (k=4, MAYO_5).
 * Signing is variable-time (v5 rejection loop, MAYO sampling);
 * verification is fail-closed and accepts only on both-legs-accept.
 * Single-threaded (static scratch), as with sig5.c. */
#ifndef RMDQ_HYBRID_H
#define RMDQ_HYBRID_H

#define RMDQ_HYB1_VERSION 1

#define RMDQ_HYB1_512  0
#define RMDQ_HYB1_768  1
#define RMDQ_HYB1_1024 2

int rmdq_hyb1_k(int level);
int rmdq_hyb1_pklen(int level);
int rmdq_hyb1_sklen(int level);
int rmdq_hyb1_siglen_max(int level);

int rmdq_hyb1_keygen(int level,
                     const unsigned char *seedA,
                     const unsigned char *seedS,
                     unsigned char *pk, unsigned char *sk);

int rmdq_hyb1_sign(int level, const unsigned char *sk,
                   const unsigned char *msg, int msglen,
                   const unsigned char *rnd_or_null,
                   unsigned char *sig, int *siglen_out);

int rmdq_hyb1_verify(int level, const unsigned char *pk,
                     const unsigned char *msg, int msglen,
                     const unsigned char *sig, int siglen);

#endif
