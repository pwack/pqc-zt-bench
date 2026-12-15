"""One benchmark profile, run in its own process.

The TLS key-exchange group is fixed for the whole process through an OpenSSL
config file (OPENSSL_CONF), which run_all.py writes. That is why each profile
gets a fresh interpreter. Prints one JSON object on stdout.

Measures, for one (group, certificate algorithm, token algorithm) profile:
  1. full mutual-TLS 1.3 handshake: bytes per flight, client CPU, server CPU
  2. Policy Enforcement Point loop: every request carries an identity token
     that the PEP verifies, with a new handshake every K requests
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import time

from zt_common import (SIG_ALGS, Session, build_pki, default_claims, make_token,
                       summarize, tls_contexts, verify_token)

INITCWND_BYTES = 10 * 1460   # RFC 6928 initial congestion window at a 1460-byte MSS


def bench_handshake(cctx, sctx, n: int) -> dict:
    for _ in range(10):
        Session(cctx, sctx).handshake()
    client, server, total = [], [], []
    last = None
    for _ in range(n):
        t = time.perf_counter_ns()
        last = Session(cctx, sctx).handshake()
        total.append(time.perf_counter_ns() - t)
        client.append(last.client_ns); server.append(last.server_ns)
    s2c_first = next(nb for d, nb in last.flights if d == "s2c")
    c2s_auth = [nb for d, nb in last.flights if d == "c2s"][-1]
    return {
        "tls_version": last.c.version(), "cipher": last.c.cipher()[0],
        "flights": last.flights,
        "client_hello_bytes": last.flights[0][1],
        "server_flight_bytes": s2c_first,
        "client_auth_flight_bytes": c2s_auth,
        "c2s_bytes": last.bytes("c2s"), "s2c_bytes": last.bytes("s2c"),
        "total_bytes": last.bytes("c2s") + last.bytes("s2c"),
        "server_flight_exceeds_initcwnd": s2c_first > INITCWND_BYTES,
        "client_flight_exceeds_initcwnd": c2s_auth > INITCWND_BYTES,
        "client_cpu": summarize(client), "server_cpu": summarize(server),
        "both_cpu": summarize(total),
    }


def bench_pep(cctx, sctx, alg, pki, reauth_every: list[int], target_requests: int) -> list[dict]:
    """Continuous verification at the PEP.

    Each request is an HTTP/1.1 message with the token in the Authorization
    header, sent over the mTLS channel. The PEP decrypts it, verifies the token
    signature, checks expiry, audience and the certificate binding, makes a
    policy decision and answers. `reauth_every` = K means the connection is torn
    down and a full handshake is repeated after K requests.
    """
    idp_key = alg.keygen()
    idp_pub = idp_key.public_key()
    claims = default_claims(cert_thumbprint=pki["client_thumb"])
    token = make_token(alg, idp_key, claims)
    request = (b"GET /v1/ledger/accounts/42 HTTP/1.1\r\nHost: settlement.zt.example\r\n"
               b"Authorization: Bearer " + token + b"\r\n\r\n")
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
    policy = {("spiffe://zt.example/ns/payments/sa/ledger-api", "GET"): 40}   # max risk allowed
    clock = time.perf_counter_ns
    out = []

    def pep_handle(sess, thumb, cache):
        raw = sess.c2s(request)
        tok = raw.split(b"Authorization: Bearer ", 1)[1].split(b"\r\n", 1)[0]
        if cache is not None:
            digest = hashlib.sha256(tok).digest()
            c = cache.get(digest)
            if c is None:
                c = verify_token(alg, idp_pub, tok); cache[digest] = c
        else:
            c = verify_token(alg, idp_pub, tok)
        now = time.time()
        ok = (c["exp"] > now and c["aud"].endswith("settlement")
              and c["cnf"]["x5t#S256"] == thumb
              and c["risk"] <= policy.get((c["sub"], "GET"), -1))
        if not ok:
            raise RuntimeError("policy denied a request that should pass")
        sess.s2c(response)

    for mode in ("verify", "cached"):
        for k in reauth_every:
            sessions = max(5, -(-target_requests // k))
            cache = {} if mode == "cached" else None
            t0 = clock(); server_ns = 0; done = 0
            for _ in range(sessions):
                sess = Session(cctx, sctx).handshake()
                server_ns += sess.server_ns
                thumb = pki["client_thumb"]
                for _ in range(k):
                    pep_handle(sess, thumb, cache); done += 1
            wall = clock() - t0
            out.append({
                "mode": mode, "reauth_every": k, "sessions": sessions, "requests": done,
                "us_per_request_both_ends": round(wall / done / 1000, 2),
                "requests_per_sec_one_core": round(done / (wall / 1e9), 1),
                "handshake_share_of_server_cpu": round(server_ns / wall, 4),
            })
    return [dict(r, token_bytes=len(token), request_bytes=len(request)) for r in out]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True)
    ap.add_argument("--group", required=True)
    ap.add_argument("--sig", required=True, choices=list(SIG_ALGS))
    ap.add_argument("--handshakes", type=int, default=300)
    ap.add_argument("--requests", type=int, default=3000)
    ap.add_argument("--reauth", default="1,10,100,1000")
    a = ap.parse_args()

    alg = SIG_ALGS[a.sig]
    with tempfile.TemporaryDirectory() as d:
        pki = build_pki(alg, d)
        cctx, sctx = tls_contexts(pki)
        result = {
            "profile": a.profile, "group": a.group, "sig": a.sig,
            "cert_sizes": pki["sizes"],
            "handshake": bench_handshake(cctx, sctx, a.handshakes),
            "pep": bench_pep(cctx, sctx, alg, pki,
                             [int(x) for x in a.reauth.split(",")], a.requests),
        }
    json.dump(result, sys.stdout)


if __name__ == "__main__":
    main()
