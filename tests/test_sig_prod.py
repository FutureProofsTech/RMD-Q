import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))
from rmdq_toy import Params, keygen, flatten, poly_mul_negacyclic, poly_sub, norm_inf_poly, mat_vec_mul
from rmdq_sig import _pk_hash
from rmdq_sig_prod import sig_sign_prod, sig_verify_prod, sig_size_bytes, TAU_BY_K


def test_prod_toy_roundtrip():
    p = Params(n=16, q=17, k=1, eta=1, w=4, eta_e=1, t=2, m=4)
    _, sk = prod_key(p, b"PT-A-000", b"PT-P-000", b"PT-S-000")
    pk = sk["pk"]
    msg = b"hello production"
    sig = sig_sign_prod(sk, msg, p, tau=2)
    ok, why = sig_verify_prod(pk, msg, sig, p, tau=2)
    assert ok, f"toy prod roundtrip: {why}"
    # tamper paths (toy q=17: slack=16 covers the whole centered range, so
    # the lattice-slack tamper is only meaningful at production q; here we
    # exercise the EXACT checks: MQ identity, challenge binding, mu).
    # NOTE: tamper a variable that actually occurs in P (planted systems
    # may leave some variables unused -- tampering those is a no-op).
    v0 = pk["P"][0][0][1] % (p.n * p.k)
    sig2 = dict(sig); sig2["z_mq"] = [list(z) for z in sig["z_mq"]]
    sig2["z_mq"][v0 // p.n][v0 % p.n] = (sig2["z_mq"][v0 // p.n][v0 % p.n] + 1) % p.q
    ok2, why2 = sig_verify_prod(pk, msg, sig2, p, tau=2)
    assert not ok2, "tampered z_mq must fail"
    sig3 = dict(sig); sig3["c_poly"] = list(sig["c_poly"])
    sig3["c_poly"][0] = 0
    for i, x in enumerate(sig3["c_poly"]):
        if x == 0 and i != 0:
            sig3["c_poly"][i] = 1
            break
    ok3, _ = sig_verify_prod(pk, msg, sig3, p, tau=2)
    assert not ok3, "tampered c must fail"
    ok4, _ = sig_verify_prod(pk, b"wrong message!!", sig, p, tau=2)
    assert not ok4, "wrong msg must fail"
    print("prod toy roundtrip + tamper ok (MQ/binding/mu)")


def prod_key(p, sA, sP, sS):
    from rmdq_planted import keygen_planted
    kg = keygen_planted(p, sA, sP, sS)
    pk = {"A": kg["A"], "P": kg["P"], "b": kg["b"], "seed_A": sA, "seed_P": sP}
    sk = {"s": kg["s"], "e": kg["e"], "pk": pk, "pk_hash": _pk_hash(pk, p)}
    return pk, sk


def test_prod_256():
    p = Params(n=256, q=3329, k=2, eta=2, w=128, eta_e=2, t=8, m=12)
    import time
    t0 = time.time()
    pk, sk = prod_key(p, b"P256-A-00000000", b"P256-P-00000000", b"P256-S-00000000")
    print(f"keygen 256 k=2 t=8: {time.time()-t0:.1f}s")
    msg = b"RMD-Q production signature test vector"
    t0 = time.time()
    sig = sig_sign_prod(sk, msg, p)
    print(f"sign: {time.time()-t0:.2f}s tau={sig['tau']}")
    t0 = time.time()
    ok, why = sig_verify_prod(pk, msg, sig, p)
    print(f"verify: {time.time()-t0:.2f}s -> {ok} ({why})")
    assert ok, why
    # determinism + hedging
    sig_d = sig_sign_prod(sk, msg, p)
    assert sig_d["z_lat"] == sig["z_lat"], "deterministic signing must repeat"
    sig_h = sig_sign_prod(sk, msg, p, rnd=b"hedge-00000000000000000000000001")
    okh, whyh = sig_verify_prod(pk, msg, sig_h, p)
    assert okh, whyh
    assert sig_h["z_lat"] != sig["z_lat"], "hedge must rerandomize"
    # lattice-slack tamper at production q (meaningful here: uniform column
    # shift >> slack=312)
    sigt = dict(sig); sigt["z_lat"] = [list(z) for z in sig["z_lat"]]
    sigt["z_lat"][0][0] = (sigt["z_lat"][0][0] + 1) % p.q
    okt, whyt = sig_verify_prod(pk, msg, sigt, p)
    assert not okt, f"tampered z_lat must fail (got {whyt})"
    print("z_lat tamper correctly rejected")
    # hint tampers: drop a hint, flip a sign, break canonicality
    if sig["hints"]:
        s1 = dict(sig); s1["hints"] = sig["hints"][1:]
        okh, _ = sig_verify_prod(pk, msg, s1, p)
        assert not okh, "dropped hint must fail"
        pos, sgn = sig["hints"][0]
        s2 = dict(sig); s2["hints"] = [(pos, -sgn)] + sig["hints"][1:]
        okh2, _ = sig_verify_prod(pk, msg, s2, p)
        assert not okh2, "flipped hint must fail"
        s3 = dict(sig); s3["hints"] = list(reversed(sig["hints"]))
        okh3, whyh3 = sig_verify_prod(pk, msg, s3, p)
        assert not okh3, f"non-canonical hints must fail (got {whyh3})"
        print("hint tampers correctly rejected")
    else:
        print("note: zero hints this transcript (skip hint tampers)")
    # residual measurement: ||c*e|| over the transcript justifies slack=8*tau
    ce = [poly_mul_negacyclic(sig["c_poly"], ei, p.q) for ei in sk["e"]]
    rmax = max(norm_inf_poly(c, p.q) for c in ce)
    print(f"max ||c*e|| = {rmax} vs slack {8 * sig['tau']}")
    assert rmax <= 8 * sig["tau"], "slack covers honest residual"
    print(f"sig wire estimate: {sig_size_bytes(sig, p)}B")
    print(f"hints: {len(sig['hints'])} (rate {len(sig['hints']) / (p.k * p.n):.3f})")
    print("prod 256 sign/verify/determinism/hedge ok")


if __name__ == "__main__":
    test_prod_toy_roundtrip()
    test_prod_256()
    print("ALL SIG-PROD TESTS PASSED")
