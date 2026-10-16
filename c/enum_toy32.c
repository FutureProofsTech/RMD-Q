/* Support+value enumeration for TOY-32 (n=32 q=97 wt<=6 values +-1).
 * C(32,6)*2^6 = 58M candidates max; residual prefilter (<=2) then MQ check.
 * Usage: ./enum_toy32 ../tests/kat_toy32_noisy.json
 * (JSON parsing is minimal/specific; test harness only.)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "rmdq.h"

static int N = 32, Q = 97;
static int A[32], b[32], Ptri[512*3], Poff[8], Plen[8], Strue[32];
static int NT = 0, NO = 0, NL = 0;

static int getints(const char *js, const char *key, int *out, int maxn) {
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

int main(int argc, char **argv) {
    FILE *f;
    long len, checked = 0;
    char *js;
    int sup[6];
    int lvl, found = 0, i;
    clock_t t0;
    int kk;

    if (argc != 2) { printf("usage: enum_toy32 kat.json\n"); return 2; }
    f = fopen(argv[1], "rb");
    if (!f) return 1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); printf("FAIL seek\n"); return 1; }
    len = ftell(f);
    if (len <= 0 || len > (1 << 24)) { fclose(f); printf("FAIL size\n"); return 1; }
    fseek(f, 0, SEEK_SET);
    js = (char *)malloc((size_t)len + 1);
    if (!js) { fclose(f); return 1; }
    if (fread(js, 1, (size_t)len, f) != (size_t)len) { free(js); fclose(f); return 1; }
    js[len] = 0; fclose(f);
    if (getints(js, "A_flat", A, 32) != 32 ||
        getints(js, "b", b, 32) != 32 ||
        getints(js, "s_true", Strue, 32) != 32) {
        free(js);
        printf("FAIL parse\n");
        return 1;
    }
    NT = getints(js, "P_triples", Ptri, 512*3);
    NO = getints(js, "P_off", Poff, 8);
    NL = getints(js, "P_len", Plen, 8);
    if (NT <= 0 || NO <= 0 || NL <= 0 || NO > 8 || NL > 8) {
        free(js);
        printf("FAIL parse MQ\n");
        return 1;
    }
    free(js);

    /*Mq eval params: t=3 implicit via Plen[0..2]; use rmdq_mq_eval directly */
    t0 = clock();
    /* weight 0..6 nested loops via odometer on support+signs is complex;
       iterate wt exactly: use recursive combination through explicit stack */
    for (kk = 0; kk <= 6 && !found; kk++) {
        /* init first combination */
        for (i = 0; i < kk; i++) { sup[i] = i; }
        if (kk == 0) {
            int cand[32] = {0};
            int Av[32], df[32], mq[8];
            rmdq_poly_mul(A, cand, Av, N, Q);
            rmdq_poly_sub(Av, b, df, N, Q);
            checked++;
            if (rmdq_norm_inf(df, N, Q) <= 2) {
                rmdq_mq_eval(Ptri, Poff, Plen, 3, cand, N, Q, mq);
                if (!mq[0] && !mq[1] && !mq[2]) {
                    printf("HIT wt=0\n"); found = 1;
                }
            }
            continue;
        }
        for (;;) {
            /* all 2^kk sign combos for current support */
            int done = 0, mask;
            for (mask = 0; mask < (1 << kk); mask++) {
                int cand[32] = {0};
                int Av[32], df[32], mq[8];
                for (i = 0; i < kk; i++)
                    cand[sup[i]] = (mask & (1 << i)) ? Q - 1 : 1;
                rmdq_poly_mul(A, cand, Av, N, Q);
                rmdq_poly_sub(Av, b, df, N, Q);
                checked++;
                if (rmdq_norm_inf(df, N, Q) > 2) continue;
                rmdq_mq_eval(Ptri, Poff, Plen, 3, cand, N, Q, mq);
                if (!mq[0] && !mq[1] && !mq[2]) {
                    int match = 1;
                    for (i = 0; i < N; i++) if (cand[i] != Strue[i]) { match = 0; break; }
                    printf("HIT wt=%d match=%d (%.1fs, %ld checks)\n",
                           kk, match, (double)(clock()-t0)/CLOCKS_PER_SEC, checked);
                    found = 1;
                    done = 1;
                    break;
                }
            }
            if (done || found) break;
            /* next combination */
            lvl = kk - 1;
            while (lvl >= 0 && sup[lvl] == N - kk + lvl) lvl--;
            if (lvl < 0) break;
            sup[lvl]++;
            for (i = lvl + 1; i < kk; i++) sup[i] = sup[i-1] + 1;
            if ((checked & 0xFFFFFF) == 0) { printf("... %ld\n", checked); fflush(stdout); }
        }
    }
    printf("done: found=%d checked=%ld %.1fs\n", found, checked,
           (double)(clock()-t0)/CLOCKS_PER_SEC);
    return found ? 0 : 2;
}
