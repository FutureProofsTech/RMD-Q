/* K4: Cortex-M4 core footprint probe (deployment measurement for the
 * docs/11 scoreboard "Crypto core object size" row).
 *
 * References exactly the core entry points that the production API object
 * (c/rmdq_api.o, KEM + signature) links against -- verified with
 * `arm-none-eabi-nm -u rmdq_api.o` -- plus libc mem* emitted by the
 * compiler. Linked with --gc-sections this measures the footprint a real
 * firmware pays for the shared core; the test-only cross-check variants
 * (non-CT rmdq_ntt_fwd/inv, rmdq_poly_mul_ntt, rmdq_mat_vec_mul_ntt,
 * rmdq_mat_vec_mul_ahat) drop out as dead code.
 *
 * Not executed; sized only. Build via `make -C c m4-check`.
 */
#include "rmdq.h"
#include "ntt.h"
#include "blake3.h"
#include "chacha20.h"

static const void *volatile sinks[16];
static unsigned idx;

static void use(const void *p)
{
    sinks[idx++ & 15] = p;
}

int main(void)
{
    use((const void *)rmdq_cbd);
    use((const void *)rmdq_compress);
    use((const void *)rmdq_decompress);
    use((const void *)rmdq_mat_vec_mul_ntt_ct);
    use((const void *)rmdq_mq_eval);
    use((const void *)rmdq_pack);
    use((const void *)rmdq_poly_mul_ntt_ct);
    use((const void *)rmdq_poly_sub);
    use((const void *)rmdq_sample_sparse_ct);
    use((const void *)rmdq_blake3_xof);
    use((const void *)rmdq_prf_stream);
    use((const void *)rmdq_unpack);
    return (int)(sinks[0] != 0);
}
