"""KAT metadata guard: every KAT consumed by C must carry the params C parses.
Regressions caught: hardcoded fields drifting from generation params."""
import json
import os

DIR = os.path.join(os.path.dirname(__file__))

REQUIRED = {
    "kat_kem256.json": ["n", "q", "k", "eta", "w", "eta_e", "K_reject_hex"],
    "kat_kem256_cbd.json": ["n", "q", "k", "eta", "w", "eta_e", "sampling", "K_reject_hex"],
    "kat_kem768.json": ["n", "q", "k", "eta", "w", "eta_e", "K_reject_hex"],
    "kat_kem768_cbd.json": ["n", "q", "k", "eta", "w", "eta_e", "sampling", "K_reject_hex"],
    "kat_kem1024.json": ["n", "q", "k", "eta", "w", "eta_e", "K_reject_hex"],
    "kat_kem1024_cbd.json": ["n", "q", "k", "eta", "w", "eta_e", "sampling", "K_reject_hex"],
    "kat_kem256_comp.json": ["n", "q", "k", "eta", "w", "eta_e", "du", "dv", "K_reject_hex"],
    "kat_kem256_comp_cbd.json": ["n", "q", "k", "eta", "w", "eta_e", "du", "dv", "sampling", "K_reject_hex"],
    "kat_kem768_comp.json": ["n", "q", "k", "eta", "w", "eta_e", "du", "dv", "K_reject_hex"],
    "kat_kem768_comp_cbd.json": ["n", "q", "k", "eta", "w", "eta_e", "du", "dv", "sampling", "K_reject_hex"],
    "kat_kem1024_comp.json": ["n", "q", "k", "eta", "w", "eta_e", "du", "dv", "K_reject_hex"],
    "kat_kem1024_comp_cbd.json": ["n", "q", "k", "eta", "w", "eta_e", "du", "dv", "sampling", "K_reject_hex"],
    "kat_fo16.json": ["n", "q", "k", "eta", "w", "eta_e", "K_reject_hex"],
    "kat_fo_cbd16.json": ["n", "q", "k", "eta", "w", "eta_e", "sampling", "K_reject_hex"],
    "kat_sigv1_16.json": ["n", "q", "k", "y_flat", "gamma", "attempt"],
    "kat_toy16.json": ["n", "q", "k"],
    "kat_toy32_noisy.json": ["n", "q"],
}

HYB1_KEYS = ["level", "k", "tau", "w", "eta_e", "lbl_lat_hex",
             "lbl_mq_hex", "seed_A_hex", "seed_S_hex", "mayo_param",
             "mayo_rng_seed_hex", "mayo_cpk_bytes", "mayo_csk_bytes",
             "mayo_sig_bytes", "msg_hex", "pk_len", "sk_len", "pk_hex",
             "sk_hex", "pk5_hex", "mayopk_hex", "v5_wire_len",
             "v5_wire_hex", "mq_sig_hex", "sig_wire_len", "sig_wire_hex"]
for _n in (512, 768, 1024):
    REQUIRED["kat_hyb1_%d.json" % _n] = HYB1_KEYS


def test_kat_meta():
    for fn, keys in REQUIRED.items():
        with open(os.path.join(DIR, fn)) as f:
            kat = json.load(f)
        missing = [k for k in keys if k not in kat]
        assert not missing, f"{fn} missing {missing}"
    print("KAT metadata ok")


if __name__ == "__main__":
    test_kat_meta()
