/* Differential driver: print sigprod_sample_challenge output for a hex seed.
 * Usage: chal_test <seedhex> <tau>  -> "pos:sign ..." lines + count.
 * Compared against Python sample_poly_challenge in tests/test_challenge_diff.py.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rmdq.h"

int sigprod_sample_challenge(const unsigned char *seed, int tau, int n, int q, int *c);

int main(int argc, char **argv) {
    unsigned char seed[32];
    static int c[256];
    int tau, i, hz;
    if (argc != 3) { printf("usage: chal_test seedhex tau\n"); return 2; }
    if (strlen(argv[1]) != 64) { printf("FAIL seedlen\n"); return 1; }
    for (i = 0; i < 32; i++) {
        char hb[3] = {argv[1][2 * i], argv[1][2 * i + 1], 0};
        if (sscanf(hb, "%x", &hz) != 1) { printf("FAIL hex\n"); return 1; }
        seed[i] = (unsigned char)hz;
    }
    tau = atoi(argv[2]);
    if (tau <= 0 || tau > 256) { printf("FAIL tau\n"); return 1; }
    if (sigprod_sample_challenge(seed, tau, 256, 3329, c) != 0) {
        printf("FAIL stream\n");
        return 1;
    }
    for (i = 0; i < 256; i++) if (c[i]) printf("%d:%d\n", i, c[i]);
    return 0;
}
