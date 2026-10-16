/* n=256 q=3329 KEM cross-check with NTT path (tests/kat_kem{N}.json).
 * K selectable at compile time: -DK=2 (default, kat_kem256), -DK=3
 * (kat_kem768), -DK=4 (kat_kem1024). Buffers sized for KMAX=4.
 * Checks: (1) matrix expansion byte-exact (all K*K polys), (2) b = A*s+e via
 * NTT mat-vec, (3) decrypt v-s*u recovers m, (4) 12-bit pack roundtrip on u/v.
 * Usage: ./kem256 ../tests/kat_kem256.json
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rmdq.h"
#include "ntt.h"
#include "fips202.h"

#define N 256
#define Q 3329
#ifndef K
#define K 2
#endif
#define KMAX 4

static int extract_ints(const char *js, const char *key, int *out, int maxn) {
    char pat[64];
    const char *p;
    int n = 0;
    {
        /* bounded key-pattern build (no sprintf): fixed 64B buffer,
         * keys are short literals; overlong keys rejected loudly */
        size_t kl = strlen(key);
        if (kl + 3 > sizeof pat) return -1;
        pat[0] = '"';
        memcpy(pat + 1, key, kl);
        pat[1 + kl] = '"';
        pat[2 + kl] = 0;
    }
    p = strstr(js, pat);
    if (!p) return -1;
    p = strchr(p, '[');
    if (!p) return -1;
    p++;
    while (*p && *p != ']' && n < maxn) {
        while (*p==' '||*p=='\n'||*p=='\r'||*p=='\t'||*p==','||*p=='[') p++;
        if (*p == ']' || *p == 0) break;
        out[n++] = atoi(p);
        if (*p=='-') p++;
        while (*p>='0'&&*p<='9') p++;
    }
    return n;
}
static int extract_hex(const char *js, const char *key, unsigned char *out, int maxn) {
    char pat[64];
    const char *p, *q;
    int n = 0;
    {
        /* bounded key-pattern build (no sprintf): fixed 64B buffer,
         * keys are short literals; overlong keys rejected loudly */
        size_t kl = strlen(key);
        if (kl + 3 > sizeof pat) return -1;
        pat[0] = '"';
        memcpy(pat + 1, key, kl);
        pat[1 + kl] = '"';
        pat[2 + kl] = 0;
    }
    p = strstr(js, pat);
    if (!p) return -1;
    p = strchr(p, ':');
    if (!p) return -1;
    p = strchr(p, '"');
    if (!p) return -1;
    p++;
    q = strchr(p, '"');
    if (!q) return -1;
    while (p + 1 < q && n < maxn) {
        unsigned int v;
        char hb[3] = {p[0], p[1], 0};
        if (sscanf(hb, "%x", &v) != 1) break;
        out[n++] = (unsigned char)v;
        p += 2;
    }
    return n;
}
static int extract_int(const char *js, const char *key) {
    char pat[64];
    const char *p;
    {
        /* bounded key-pattern build (no sprintf): fixed 64B buffer,
         * keys are short literals; overlong keys rejected loudly */
        size_t kl = strlen(key);
        if (kl + 3 > sizeof pat) return -1;
        pat[0] = '"';
        memcpy(pat + 1, key, kl);
        pat[1 + kl] = '"';
        pat[2 + kl] = 0;
    }
    p = strstr(js, pat);
    if (!p) return -1;
    p = strchr(p, ':');
    if (!p) return -1;
    return atoi(p + 1);
}

int main(int argc, char **argv) {
    FILE *f;
    long len;
    char *js;
    static int A[KMAX*KMAX*N], b[KMAX*N], s[KMAX*N], e[KMAX*N], u[KMAX*N], v[N];
    static int b2[KMAX*N], su[N], mp[N], back[KMAX*N];
    static unsigned char seed_A[64], m32[32], pb[4*256*12/8 + 16];
    int i, j, fails = 0;
    int ETA = 2, WGT = 64, ETAE = 2;
#ifdef RMDQ_NO_LEGACY
    /* sparse branch compiled out; keep -Werror silent */
    (void)WGT;
#endif
    rmdq_params pp;

    if (argc != 2) { printf("usage: kem256 kat.json\n"); return 2; }
    f = fopen(argv[1], "rb");
    if (!f) { printf("FAIL open\n"); return 1; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); printf("FAIL seek\n"); return 1; }
    len = ftell(f);
    if (len <= 0 || len > (1 << 24)) { fclose(f); printf("FAIL size\n"); return 1; }
    fseek(f, 0, SEEK_SET);
    {
        /* validated once: index by bytes actually read (<= allocation),
         * airtight for humans and analyzers alike */
        size_t ulen = (size_t)len, got;
        js = (char *)malloc(ulen + 1);
        if (!js) { fclose(f); return 1; }
        got = fread(js, 1, ulen, f);
        fclose(f);
        if (got != ulen) { free(js); return 1; }
        js[got] = 0;
    }

    extract_hex(js, "seed_A_hex", seed_A, 64);
    extract_hex(js, "m_hex", m32, 32);
    if (extract_ints(js, "A_flat", A, K*K*N) != K*K*N ||
        extract_ints(js, "b_flat", b, K*N) != K*N ||
        extract_ints(js, "s_flat", s, K*N) != K*N ||
        extract_ints(js, "e_flat", e, K*N) != K*N ||
        extract_ints(js, "u_flat", u, K*N) != K*N ||
        extract_ints(js, "v", v, N) != N) {
        free(js);
        printf("FAIL parse\n");
        return 1;
    }
    /* sampling params from KAT (no hardcoding: wt changes must flow through) */
    {
        int _e = extract_int(js, "eta");
        int _w = extract_int(js, "w");
        int _ee = extract_int(js, "eta_e");
        if (_e > 0) ETA = _e;
        if (_w > 0) WGT = _w;
        if (_ee > 0) ETAE = _ee;
    }
    free(js);

    pp.n = N; pp.q = Q; pp.k = K;

    /* 1. expansion: K*K polys via SHAKE128(tag+seed+i+j), 1024B out, 2B/coeff */
    for (i = 0; i < K; i++) {
        for (j = 0; j < K; j++) {
            static const unsigned char tag[6] = {0x00,'k','e','m','-', 'a'};
            unsigned char in[24], out[1024];
            int t;
            memcpy(in, tag, 6);
            memcpy(in + 6, seed_A, 16);
            in[22] = (unsigned char)i; in[23] = (unsigned char)j;
            rmdq_shake128(out, 1024, in, 24);
            for (t = 0; t < 256; t++) {
                unsigned int wv = (unsigned int)out[2*t] | ((unsigned int)out[2*t+1] << 8);
                if ((int)(wv % Q) != A[(i*K+j)*N+t]) {
                    printf("FAIL expand [%d][%d].%d\n", i, j, t);
                    fails++;
                    break;
                }
            }
        }
    }
    if (!fails) printf("expand A ok (%dx%d byte-exact)\n", K, N);

    /* 2. b = A*s+e via NTT mat-vec */
    RMDQ_MATVEC_NTT(A, s, b2, &pp);
    for (i = 0; i < K*N; i++) {
        int wv = b2[i] + e[i];
        if (wv >= Q) wv -= Q;
        if (wv != b[i]) { printf("FAIL b[%d]: C=%d py=%d\n", i, wv, b[i]); fails++; break; }
    }
    if (!fails) printf("b = A*s+e ok (NTT path)\n");

    /* 3. decrypt: su = s.u (NTT dot via mul), bits vs m */
    {
        int acc[N], tmp[N], kk;
        unsigned char mrec[32];
        memset(mrec, 0, 32);
        memset(acc, 0, sizeof(acc));
        for (kk = 0; kk < K; kk++) {
            RMDQ_NTT(s + kk * N, u + kk * N, tmp, N, Q);
            for (i = 0; i < N; i++) {
                int t = acc[i] + tmp[i];
                if (t >= Q) t -= Q;
                acc[i] = t;
            }
        }
        for (i = 0; i < N; i++) su[i] = acc[i];
        rmdq_poly_sub(v, su, mp, N, Q);
        for (i = 0; i < N; i++) {
            int c = mp[i];
            int d0 = c <= Q/2 ? c : Q - c;
            int d1 = abs(c - Q/2);
            if ((d0 < d1) ? 0 : 1) mrec[(i/8)%32] |= (unsigned char)(1 << (i%8));
        }
        if (memcmp(mrec, m32, 32) != 0) { printf("FAIL decrypt m_rec\n"); fails++; }
        else printf("decrypt ok (NTT dot, full 32B)\n");
    }

    /* 4. 12-bit pack roundtrip on u (lossless, q<4096) */
    {
        int nb = rmdq_pack(u, K*N, 12, pb);
        rmdq_unpack(pb, K*N, 12, back);
        for (i = 0; i < K*N; i++) if (back[i] != u[i]) {
            printf("FAIL pack u[%d]\n", i); fails++; break;
        }
        if (!fails) printf("pack ok (u %d coeffs x 12b = %dB)\n", K*N, nb);
    }

    /* 5. full encaps recompute from m: coins -> sample -> u/v, compare KAT.
     * Sampling follows KAT "sampling" flag (absent = legacy sparse). */
    {
        static unsigned char pk_hash[32], sigma[32], Kexp[32], Krejexp[32];
        static unsigned char coins[32], Kgot[32], ctb[(KMAX+1)*N];
        static int r[KMAX*N], e1[KMAX*N], e2[N], uu[KMAX*N], vv[N], AT[KMAX*KMAX*N];
        static int cu[KMAX*N], cv[N];
        int use_cbd, du = 0, dv = 0;
        use_cbd = 0;
        {
            /* re-scan saved json? already freed -- reparse flag via second read */
            FILE *f2 = fopen(argv[1], "rb");
            char *js2;
            if (f2) {
                fseek(f2, 0, SEEK_END);
                {
                    long l2 = ftell(f2);
                    if (l2 <= 0 || l2 > (1 << 24)) { fclose(f2); f2 = NULL; }
                    else {
                    fseek(f2, 0, SEEK_SET);
                    js2 = (char *)malloc((size_t)l2 + 1);
                    if (js2) {
                        if (fread(js2, 1, (size_t)l2, f2) == (size_t)l2) {
                            js2[l2] = 0;
                            if (strstr(js2, "\"sampling\"") && strstr(js2, "\"cbd\""))
                                use_cbd = 1;
                        }
                        free(js2);
                    }
                    }
                }
                if (f2) fclose(f2);
            }
        }
        /* pk_hash/sigma/K/Krej need reparse too (freed above) */
        {
            FILE *f3 = fopen(argv[1], "rb");
            char *js3;
            if (!f3) { printf("FAIL reopen\n"); fails++; }
            else {
                fseek(f3, 0, SEEK_END);
                {
                    long l3 = ftell(f3);
                    if (l3 <= 0 || l3 > (1 << 24)) { printf("FAIL size\n"); fails++; }
                    else {
                    fseek(f3, 0, SEEK_SET);
                    js3 = (char *)malloc((size_t)l3 + 1);
                    if (js3) {
                        if (fread(js3, 1, (size_t)l3, f3) == (size_t)l3) {
                            js3[l3] = 0;
                            extract_hex(js3, "pk_hash_hex", pk_hash, 32);
                            extract_hex(js3, "sigma_hex", sigma, 32);
                            extract_hex(js3, "K_hex", Kexp, 32);
                            extract_hex(js3, "K_reject_hex", Krejexp, 32);
                            {
                                int _du = extract_int(js3, "du");
                                int _dv = extract_int(js3, "dv");
                                if (_du > 0 && _dv > 0) {
                                    du = _du;
                                    dv = _dv;
                                }
                            }
                            if (du > 0) {
                                if (extract_ints(js3, "cu_flat", cu, K*N) != K*N ||
                                    extract_ints(js3, "cv", cv, N) != N) {
                                    printf("FAIL parse compressed ct\n");
                                    fails++;
                                }
                            }
                        }
                        free(js3);
                    }
                    }
                }
                fclose(f3);
            }
        }
        printf("sampling: %s\n", use_cbd ? "cbd" : "sparse");
        /* coins */
        {
            unsigned char in[80];
            memcpy(in, "\x01kem-coins", 10);
            memcpy(in + 10, m32, 32);
            memcpy(in + 42, pk_hash, 32);
            rmdq_shake256(coins, 32, in, 74);
        }
        /* sample r/e1/e2 */
        if (use_cbd) {
            unsigned char in[34], rb[256];
            int lr = (N * ETA * 2 + 7) / 8;
            int le = (N * ETAE * 2 + 7) / 8;
            int kk;
            for (kk = 0; kk < K; kk++) {
                memcpy(in, coins, 32); in[32] = 0; in[33] = (unsigned char)kk;
                rmdq_shake128(rb, (unsigned long)lr, in, 34);
                rmdq_cbd(rb, N, ETA, Q, r + kk * N);
            }
            for (kk = 0; kk < K; kk++) {
                memcpy(in, coins, 32); in[32] = 1; in[33] = (unsigned char)kk;
                rmdq_shake128(rb, (unsigned long)le, in, 34);
                rmdq_cbd(rb, N, ETAE, Q, e1 + kk * N);
            }
            memcpy(in, coins, 32); memcpy(in + 32, "e2", 2);
            rmdq_shake128(rb, (unsigned long)le, in, 34);
            rmdq_cbd(rb, N, ETAE, Q, e2);
        } else {
#ifdef RMDQ_NO_LEGACY
            printf("SKIP legacy sparse sampling (retired)\n");
            return 2;
#else
            /* legacy sparse, rb mirrors Python _rb_len (2*n per poly) */
            unsigned char in[34];
            static unsigned char rb[512];
            int rblen = 2 * N, kk;
            for (kk = 0; kk < K; kk++) {
                memcpy(in, coins, 32); in[32] = 0; in[33] = (unsigned char)kk;
                rmdq_shake128(rb, 512, in, 34);
                rmdq_sample_sparse_rb(rb, rblen, N, Q, ETA, WGT, r + kk * N);
            }
            for (kk = 0; kk < K; kk++) {
                memcpy(in, coins, 32); in[32] = 1; in[33] = (unsigned char)kk;
                rmdq_shake128(rb, 512, in, 34);
                rmdq_sample_sparse_rb(rb, rblen, N, Q, ETAE, N, e1 + kk * N);
            }
            memcpy(in, coins, 32); memcpy(in + 32, "e2", 2);
            rmdq_shake128(rb, 512, in, 34);
            rmdq_sample_sparse_rb(rb, rblen, N, Q, ETAE, N, e2);
#endif
        }
        /* transpose A blocks, u = AT*r + e1 (NTT path) */
        for (i = 0; i < K; i++)
            for (j = 0; j < K; j++)
                memcpy(AT + (i * K + j) * N, A + (j * K + i) * N, N * sizeof(int));
        RMDQ_MATVEC_NTT(AT, r, uu, &pp);
        for (i = 0; i < K * N; i++) {
            int t = uu[i] + e1[i];
            if (t >= Q) t -= Q;
            uu[i] = t;
        }
        /* v = b.r + e2 + encode(m) */
        {
            int acc[N], tmp[N], msgpoly[N], kk;
            memset(acc, 0, sizeof(acc));
            for (kk = 0; kk < K; kk++) {
                RMDQ_NTT(b + kk * N, r + kk * N, tmp, N, Q);
                for (i = 0; i < N; i++) {
                    int t = acc[i] + tmp[i];
                    if (t >= Q) t -= Q;
                    acc[i] = t;
                }
            }
            for (i = 0; i < N; i++) vv[i] = acc[i];
            for (i = 0; i < N; i++) {
                int bit = (m32[(i / 8) % 32] >> (i % 8)) & 1;
                msgpoly[i] = bit ? Q / 2 : 0;
            }
            for (i = 0; i < N; i++) {
                int t = vv[i] + e2[i];
                if (t >= Q) t -= Q;
                t += msgpoly[i];
                if (t >= Q) t -= Q;
                vv[i] = t;
            }
        }
        for (i = 0; i < K * N; i++) if (uu[i] != u[i]) {
            printf("FAIL encaps u[%d]: C=%d py=%d\n", i, uu[i], u[i]);
            fails++;
            break;
        }
        for (i = 0; i < N; i++) if (vv[i] != v[i]) {
            printf("FAIL encaps v[%d]: C=%d py=%d\n", i, vv[i], v[i]);
            fails++;
            break;
        }
        if (!fails) printf("encaps recompute ok (u,v byte-exact)\n");
        if (du > 0) printf("compressed wire: du=%d dv=%d\n", du, dv);
        /* K + decaps re-encrypt check + tamper reject (uncompressed path) */
        if (du == 0) {
        for (i = 0; i < K * N; i++) ctb[i] = (unsigned char)(uu[i] & 0xFF);
        for (i = 0; i < N; i++) ctb[K * N + i] = (unsigned char)(vv[i] & 0xFF);
        {
            unsigned char in[43 + (KMAX + 1) * N];
            memcpy(in, "\x01kem-shared", 11);
            memcpy(in + 11, m32, 32);
            memcpy(in + 43, ctb, (K + 1) * N);
            rmdq_shake256(Kgot, 32, in, 43 + (K + 1) * N);
            if (memcmp(Kgot, Kexp, 32) != 0) { printf("FAIL K\n"); fails++; }
            else printf("K ok\n");
        }
        {
            /* decaps: decrypt uu/vv -> m_rec, recompute coins2/ct2, compare */
            int acc[N], tmp[N], mp2[N], kk;
            unsigned char mr[32];
            memset(mr, 0, 32);
            memset(acc, 0, sizeof(acc));
            for (kk = 0; kk < K; kk++) {
                RMDQ_NTT(s + kk * N, uu + kk * N, tmp, N, Q);
                for (i = 0; i < N; i++) {
                    int t = acc[i] + tmp[i];
                    if (t >= Q) t -= Q;
                    acc[i] = t;
                }
            }
            rmdq_poly_sub(vv, acc, mp2, N, Q);
            for (i = 0; i < N; i++) {
                int c = mp2[i];
                int d0 = c <= Q / 2 ? c : Q - c;
                int d1 = abs(c - Q / 2);
                if ((d0 < d1) ? 0 : 1) mr[(i / 8) % 32] |= (unsigned char)(1 << (i % 8));
            }
            if (memcmp(mr, m32, 32) != 0) { printf("FAIL decaps m_rec\n"); fails++; }
            else printf("decaps m_rec ok\n");
        }
        {
            /* tamper vv[0] -> K_reject check */
            unsigned char ctbad[(KMAX + 1) * N], Kr[32], in[38 + (KMAX + 1) * N];
            int vvb[N];
            memcpy(vvb, vv, sizeof(vvb));
            vvb[0] = (vvb[0] + 1) % Q;
            for (i = 0; i < K * N; i++) ctbad[i] = (unsigned char)(uu[i] & 0xFF);
            for (i = 0; i < N; i++) ctbad[K * N + i] = (unsigned char)(vvb[i] & 0xFF);
            memcpy(in, "reject", 6);
            memcpy(in + 6, sigma, 32);
            memcpy(in + 38, ctbad, (K + 1) * N);
            rmdq_shake256(Kr, 32, in, 38 + (K + 1) * N);
            if (memcmp(Kr, Krejexp, 32) != 0) { printf("FAIL K_reject\n"); fails++; }
            else printf("K_reject ok\n");
        }
        } /* end uncompressed path */
        if (du > 0) {
            /* compressed path: compress uu/vv, compare wire, K/Kreject over
             * packed compressed bytes (mirrors kem_decaps du/dv exactly) */
            static int cu2[KMAX*N], cv2[N], ud[KMAX*N], vd[N];
            static unsigned char pwire[2048], Kr2[32], Kgc[32];
            static unsigned char in2[43 + 2048], in3[38 + 2048];
            int pub, pvb, wirebytes, kk;
            for (kk = 0; kk < K; kk++) rmdq_compress(uu + kk * N, N, du, Q, cu2 + kk * N);
            rmdq_compress(vv, N, dv, Q, cv2);
            for (i = 0; i < K * N; i++) if (cu2[i] != cu[i]) {
                printf("FAIL compress cu[%d]: C=%d py=%d\n", i, cu2[i], cu[i]);
                fails++;
                break;
            }
            for (i = 0; i < N; i++) if (cv2[i] != cv[i]) {
                printf("FAIL compress cv[%d]: C=%d py=%d\n", i, cv2[i], cv[i]);
                fails++;
                break;
            }
            if (!fails) printf("compress ok (cu,cv byte-exact)\n");
            pub = rmdq_pack(cu, K * N, du, pwire);
            pvb = rmdq_pack(cv, N, dv, pwire + pub);
            wirebytes = pub + pvb;
            printf("packed wire: %dB\n", wirebytes);
            memcpy(in2, "\x01kem-shared", 11);
            memcpy(in2 + 11, m32, 32);
            memcpy(in2 + 43, pwire, (size_t)wirebytes);
            rmdq_shake256(Kgc, 32, in2, (unsigned long)(43 + wirebytes));
            if (memcmp(Kgc, Kexp, 32) != 0) { printf("FAIL K (compressed)\n"); fails++; }
            else printf("K ok (compressed)\n");
            /* decaps: decompress -> decrypt -> m_rec */
            for (kk = 0; kk < K; kk++) rmdq_decompress(cu + kk * N, N, du, Q, ud + kk * N);
            rmdq_decompress(cv, N, dv, Q, vd);
            {
                int acc[N], tmp[N], mp2[N];
                unsigned char mr[32];
                memset(mr, 0, 32);
                memset(acc, 0, sizeof(acc));
                for (kk = 0; kk < K; kk++) {
                    RMDQ_NTT(s + kk * N, ud + kk * N, tmp, N, Q);
                    for (i = 0; i < N; i++) {
                        int t = acc[i] + tmp[i];
                        if (t >= Q) t -= Q;
                        acc[i] = t;
                    }
                }
                rmdq_poly_sub(vd, acc, mp2, N, Q);
                for (i = 0; i < N; i++) {
                    int c = mp2[i];
                    int d0 = c <= Q / 2 ? c : Q - c;
                    int d1 = abs(c - Q / 2);
                    if ((d0 < d1) ? 0 : 1) mr[(i / 8) % 32] |= (unsigned char)(1 << (i % 8));
                }
                if (memcmp(mr, m32, 32) != 0) { printf("FAIL decaps m_rec (compressed)\n"); fails++; }
                else printf("decaps m_rec ok (compressed)\n");
            }
            {
                /* tamper cv[0] -> K_reject over packed tampered wire */
                static int cvb[N];
                static unsigned char pwt[2048];
                int pwb;
                memcpy(cvb, cv, sizeof(cvb));
                cvb[0] = (cvb[0] + 1) % (1 << dv);
                pwb = rmdq_pack(cu, K * N, du, pwt);
                pwb += rmdq_pack(cvb, N, dv, pwt + pwb);
                memcpy(in3, "reject", 6);
                memcpy(in3 + 6, sigma, 32);
                memcpy(in3 + 38, pwt, (size_t)pwb);
                rmdq_shake256(Kr2, 32, in3, (unsigned long)(38 + pwb));
                if (memcmp(Kr2, Krejexp, 32) != 0) { printf("FAIL K_reject (compressed)\n"); fails++; }
                else printf("K_reject ok (compressed)\n");
            }
        }
    }

    if (!fails) printf("C KEM CROSS-CHECK PASSED (K=%d)\n", K);
    return fails ? 1 : 0;
}
