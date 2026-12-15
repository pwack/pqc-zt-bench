"""Run the whole benchmark and write results/*.csv plus results/environment.json.

    python3 run_all.py            # full run, a few minutes
    python3 run_all.py --quick    # smoke test, under a minute
    python3 plot.py               # figures from the CSVs
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import ssl
import statistics
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.asymmetric import mlkem

from zt_common import (SIG_ALGS, b64u, default_claims, environment, make_token, spki_len,
                       timeit, verify_token)

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results")

# profile name, TLS key-exchange group, algorithm for certificates and tokens
PROFILES = [
    ("Classical (X25519 + ECDSA-P256)",        "X25519",         "ECDSA-P256"),
    ("Classical (X25519 + RSA-2048)",          "X25519",         "RSA-2048"),
    ("Hybrid KEX (X25519MLKEM768 + ECDSA-P256)", "X25519MLKEM768", "ECDSA-P256"),
    ("Hybrid KEX + PQC auth (X25519MLKEM768 + ML-DSA-65)", "X25519MLKEM768", "ML-DSA-65"),
    ("PQC level 2 (ML-KEM-768 + ML-DSA-44)",   "MLKEM768",       "ML-DSA-44"),
    ("PQC level 3 (ML-KEM-768 + ML-DSA-65)",   "MLKEM768",       "ML-DSA-65"),
    ("PQC level 5 (ML-KEM-1024 + ML-DSA-87)",  "MLKEM1024",      "ML-DSA-87"),
]

OPENSSL_CNF = """openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = tls_defaults
[tls_defaults]
Groups = {group}
"""


def preflight():
    v = ssl.OPENSSL_VERSION_INFO
    if (v[0], v[1]) < (3, 5):
        sys.exit(f"Python is linked against {ssl.OPENSSL_VERSION}. ML-KEM and ML-DSA in TLS "
                 "need OpenSSL 3.5 or newer. See README, section 'Getting a suitable Python'.")
    print("preflight ok:", ssl.OPENSSL_VERSION)


def write_csv(name, rows):
    path = os.path.join(OUT, name)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    print("wrote", os.path.relpath(path, HERE), f"({len(rows)} rows)")


def bench_tokens(n, rounds=1):
    """Sign and verify a realistic access token. Algorithms are interleaved across
    rounds; each reported time is the median of the per-round medians."""
    med = statistics.median
    state, acc = {}, {}
    for alg in SIG_ALGS.values():
        key = alg.keygen()
        # same claims as the PEP loop, including a certificate thumbprint, so token
        # sizes in tokens.csv and pep.csv agree
        claims = default_claims(cert_thumbprint=b64u(hashlib.sha256(b"client-leaf").digest()).decode())
        state[alg.name] = (key, key.public_key(), claims, make_token(alg, key, claims))
        acc[alg.name] = {"kg": [], "sg": [], "sg95": [], "vf": [], "vf95": []}
    per = max(50, n // rounds)
    for _ in range(rounds):
        for alg in SIG_ALGS.values():
            key, pub, claims, token = state[alg.name]
            keygen_n = max(3, per // 50) if alg.name.startswith("RSA") else per
            kg = timeit(alg.keygen, keygen_n, warmup=2)
            sg = timeit(lambda: make_token(alg, key, claims), per)
            vf = timeit(lambda: verify_token(alg, pub, token), per)
            a = acc[alg.name]
            a["kg"].append(kg["median_us"]); a["sg"].append(sg["median_us"])
            a["sg95"].append(sg["p95_us"]); a["vf"].append(vf["median_us"])
            a["vf95"].append(vf["p95_us"])
    rows = []
    for alg in SIG_ALGS.values():
        key, pub, claims, token = state[alg.name]; a = acc[alg.name]
        sign_us, verify_us = med(a["sg"]), med(a["vf"])
        rows.append({
            "alg": alg.name, "family": alg.family, "nist_level": alg.nist_level,
            "public_key_spki_bytes": spki_len(key),
            "signature_bytes": len(alg.sign(key, b"x" * 64)),
            "token_bytes": len(token),
            "keygen_median_us": round(med(a["kg"]), 1),
            "sign_median_us": round(sign_us, 1), "sign_p95_us": round(med(a["sg95"]), 1),
            "verify_median_us": round(verify_us, 1), "verify_p95_us": round(med(a["vf95"]), 1),
            "verify_round_min_us": round(min(a["vf"]), 1),
            "verify_round_max_us": round(max(a["vf"]), 1),
            "verifies_per_sec_one_core": round(1e6 / verify_us),
            "signs_per_sec_one_core": round(1e6 / sign_us),
            "rounds": rounds,
        })
        print(f"  {alg.name:11s} token {len(token):5d} B  sign {sign_us:8.1f} us  "
              f"verify {verify_us:7.1f} us")
    return rows


def bench_kex(n):
    """Key establishment primitives: what each side computes and sends."""
    rows = []

    def ecdh(gen, exchange, name, share):
        a = gen(); b = gen()
        rows.append({
            "alg": name, "family": "classical",
            "client_share_bytes": share, "server_share_bytes": share,
            "keygen_median_us": timeit(gen, n)["median_us"],
            "server_op_median_us": timeit(lambda: exchange(gen(), a.public_key()), n)["median_us"],
            "client_finish_median_us": timeit(lambda: exchange(a, b.public_key()), n)["median_us"],
        })

    ecdh(x25519.X25519PrivateKey.generate, lambda k, p: k.exchange(p), "X25519", 32)
    ecdh(lambda: ec.generate_private_key(ec.SECP256R1()),
         lambda k, p: k.exchange(ec.ECDH(), p), "ECDH-P256", 65)
    for name, cls in (("ML-KEM-768", mlkem.MLKEM768PrivateKey),
                      ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey)):
        k = cls.generate(); pub = k.public_key()
        _, ct = pub.encapsulate()
        rows.append({
            "alg": name, "family": "pqc",
            "client_share_bytes": len(pub.public_bytes_raw()), "server_share_bytes": len(ct),
            "keygen_median_us": timeit(cls.generate, n)["median_us"],
            "server_op_median_us": timeit(pub.encapsulate, n)["median_us"],
            "client_finish_median_us": timeit(lambda: k.decapsulate(ct), n)["median_us"],
        })
    return rows


def run_profile(name, group, sig, handshakes, requests, reauth):
    # the config lives in the system temp directory, not in results/
    fd, cnf = tempfile.mkstemp(prefix=f"openssl-{group}-", suffix=".cnf")
    with os.fdopen(fd, "w") as f:
        f.write(OPENSSL_CNF.format(group=group))
    env = dict(os.environ, OPENSSL_CONF=cnf)
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "worker.py"), "--profile", name, "--group", group,
         "--sig", sig, "--handshakes", str(handshakes), "--requests", str(requests),
         "--reauth", reauth],
        env=env, capture_output=True, text=True, cwd=HERE)
    os.remove(cnf)
    if proc.returncode != 0:
        sys.exit(f"profile '{name}' failed:\n{proc.stderr}")
    return json.loads(proc.stdout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="small sample sizes for a smoke test")
    ap.add_argument("--part", choices=["all", "primitives", "profiles"], default="all",
                    help="rerun only the token and key-exchange primitives, or only the TLS profiles")
    ap.add_argument("--resume", action="store_true",
                    help="continue an interrupted profile run from results/rounds_raw.json")
    ap.add_argument("--rounds", type=int, default=5,
                    help="independent rounds per profile; results are the median across rounds")
    a = ap.parse_args()
    n_tok, n_hs, n_req = (200, 40, 400) if a.quick else (2000, 200, 2000)
    rounds = 1 if a.quick else a.rounds
    reauth = "1,10,100,1000"

    preflight()
    os.makedirs(OUT, exist_ok=True)
    env = environment()
    env["sample_sizes"] = {"token_ops": n_tok, "handshakes_per_round": n_hs,
                           "pep_requests_target_per_round": n_req, "rounds": rounds}
    with open(os.path.join(OUT, "environment.json"), "w") as f:
        json.dump(env, f, indent=2)

    if a.part in ("all", "primitives"):
        print(f"[1/3] identity tokens, {rounds} round(s)")
        write_csv("tokens.csv", bench_tokens(n_tok, rounds))
        print("[2/3] key establishment primitives")
        write_csv("kex.csv", bench_kex(n_tok))
    if a.part == "primitives":
        return

    print(f"[3/3] mutual TLS handshake and PEP loop, {rounds} round(s), one process per profile")
    # Rounds are interleaved across profiles so a noisy period on a shared machine
    # cannot bias one profile. Each reported value is the median of the round values.
    # Raw per-round data is saved after every completed round, so an interrupted
    # run can continue with --resume instead of starting over.
    raw_path = os.path.join(OUT, "rounds_raw.json")
    runs = {name: [] for name, _, _ in PROFILES}
    if a.resume and os.path.exists(raw_path):
        with open(raw_path) as f:
            saved = json.load(f)
        if set(saved) == set(runs):
            runs = saved
    done = min(len(v) for v in runs.values())
    for rnd in range(done, rounds):
        this = {name: run_profile(name, group, sig, n_hs, n_req, reauth)
                for name, group, sig in PROFILES}
        for name in runs:
            runs[name] = runs[name][:rnd] + [this[name]]
        with open(raw_path, "w") as f:
            json.dump(runs, f)
        print(f"  round {rnd + 1}/{rounds} done", flush=True)
    med = statistics.median
    hs_rows, pep_rows = [], []
    for name, group, sig in PROFILES:
        rs = runs[name]; h = rs[0]["handshake"]
        srv = [r["handshake"]["server_cpu"]["median_us"] for r in rs]
        cli = [r["handshake"]["client_cpu"]["median_us"] for r in rs]
        hs_rows.append({
            "profile": name, "group": group, "sig": sig,
            "leaf_cert_der_bytes": rs[0]["cert_sizes"]["server_leaf_der"],
            "intermediate_cert_der_bytes": rs[0]["cert_sizes"]["intermediate_der"],
            "client_hello_bytes": h["client_hello_bytes"],
            "server_flight_bytes": round(med(r["handshake"]["server_flight_bytes"] for r in rs)),
            "client_auth_flight_bytes": round(med(r["handshake"]["client_auth_flight_bytes"] for r in rs)),
            "total_handshake_bytes": round(med(r["handshake"]["total_bytes"] for r in rs)),
            "server_flight_exceeds_initcwnd": h["server_flight_exceeds_initcwnd"],
            "client_flight_exceeds_initcwnd": h["client_flight_exceeds_initcwnd"],
            "server_cpu_median_us": round(med(srv), 1),
            "server_cpu_round_min_us": round(min(srv), 1),
            "server_cpu_round_max_us": round(max(srv), 1),
            "server_cpu_p95_us": round(med(r["handshake"]["server_cpu"]["p95_us"] for r in rs), 1),
            "client_cpu_median_us": round(med(cli), 1),
            "client_cpu_p95_us": round(med(r["handshake"]["client_cpu"]["p95_us"] for r in rs), 1),
            "server_handshakes_per_sec_one_core": round(1e6 / med(srv)),
            "rounds": len(rs),
        })
        for i, p in enumerate(rs[0]["pep"]):
            rps = [r["pep"][i]["requests_per_sec_one_core"] for r in rs]
            pep_rows.append({
                "profile": name, "group": group, "sig": sig,
                "mode": p["mode"], "reauth_every": p["reauth_every"],
                "token_bytes": p["token_bytes"], "request_bytes": p["request_bytes"],
                "requests_per_sec_one_core": round(med(rps), 1),
                "rps_round_min": round(min(rps), 1), "rps_round_max": round(max(rps), 1),
                "us_per_request_both_ends": round(1e6 / med(rps), 2),
                "handshake_share_of_server_cpu": round(
                    med(r["pep"][i]["handshake_share_of_server_cpu"] for r in rs), 4),
                "rounds": len(rs),
            })
        print(f"  {name:52s} {hs_rows[-1]['total_handshake_bytes']:6d} B  "
              f"server {med(srv):7.0f} us  (rounds {min(srv):.0f} to {max(srv):.0f})")
    write_csv("handshake.csv", hs_rows)
    write_csv("pep.csv", pep_rows)
    print("done. Next: python3 plot.py")


if __name__ == "__main__":
    main()
