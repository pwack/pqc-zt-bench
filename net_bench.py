"""Real-socket check of the latency model: time to first response on a fresh mTLS connection.

Run it on Linux with emulated delay to measure what the in-memory benchmark can only model:

    sudo ip link set dev lo mtu 1500                      # realistic segment size on loopback
    sudo tc qdisc add dev lo root netem delay 10ms        # 10 ms each way = 20 ms RTT
    python3 net_bench.py --group MLKEM768 --sig ML-DSA-65
    python3 net_bench.py --group X25519   --sig ECDSA-P256
    sudo tc qdisc del dev lo root; sudo ip link set dev lo mtu 65536

Better still, run the server on one AWS instance and the client on another
(--listen on the server, --connect HOST on the client). Appends to results/net.csv.
"""
from __future__ import annotations

import argparse
import csv
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CNF = "openssl_conf=i\n[i]\nssl_conf=s\n[s]\nsystem_default=d\n[d]\nGroups={g}\n"


def serve(sctx, sock, stop):
    sock.settimeout(0.5)
    while not stop.is_set():
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        try:
            with sctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(65536)
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        except (ssl.SSLError, OSError) as e:
            print("server:", e, file=sys.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--group", default="X25519")
    ap.add_argument("--sig", default="ECDSA-P256")
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--connect", default="127.0.0.1", help="server address (client side)")
    ap.add_argument("--listen", action="store_true", help="only run the server")
    ap.add_argument("--pki", default=os.path.join(HERE, "results", "pki"),
                    help="directory holding the test PKI; copy it to both hosts")
    ap.add_argument("--label", default="loopback", help="free text, e.g. 'netem 20ms RTT'")
    a = ap.parse_args()

    if os.environ.get("ZT_NET_CHILD") != "1":     # re-exec with the group pinned
        with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as f:
            f.write(CNF.format(g=a.group))
        env = dict(os.environ, OPENSSL_CONF=f.name, ZT_NET_CHILD="1")
        rc = subprocess.call([sys.executable] + sys.argv, env=env)
        os.remove(f.name); sys.exit(rc)

    sys.path.insert(0, HERE)
    from zt_common import SIG_ALGS, build_pki, default_claims, make_token, summarize, tls_contexts
    alg = SIG_ALGS[a.sig]
    pkidir = os.path.join(a.pki, a.sig)
    marker = os.path.join(pkidir, "root.pem")
    if os.path.exists(marker):                    # reuse so two hosts share one PKI
        pki = {"ca": marker, **{f"{r}_{k}": os.path.join(pkidir, f"{r}-{k}.pem")
                               for r in ("server", "client") for k in ("chain", "key")}}
        pki["client_thumb"] = ""
    else:
        pki = build_pki(alg, pkidir)
    cctx, sctx = tls_contexts(pki)
    cctx.check_hostname = False

    stop = threading.Event()
    if a.listen or a.connect == "127.0.0.1":
        sock = socket.socket(); sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", a.port)); sock.listen(64)
        t = threading.Thread(target=serve, args=(sctx, sock, stop), daemon=True); t.start()
        if a.listen:
            print(f"serving {a.group} + {a.sig} on :{a.port}, Ctrl-C to stop")
            try:
                t.join()
            except KeyboardInterrupt:
                return

    token = make_token(alg, alg.keygen(), default_claims())
    req = b"GET /v1/ledger HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + token + b"\r\n\r\n"
    samples = []
    for i in range(a.n + 5):
        t0 = time.perf_counter_ns()
        with socket.create_connection((a.connect, a.port)) as raw:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with cctx.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(req)
                tls.recv(65536)
                dt = time.perf_counter_ns() - t0
        if i >= 5:
            samples.append(dt)
    stop.set()
    s = summarize(samples)
    row = {"label": a.label, "group": a.group, "sig": a.sig, "n": s["n"],
           "ttfb_median_ms": round(s["median_us"] / 1000, 3),
           "ttfb_p95_ms": round(s["p95_us"] / 1000, 3), "request_bytes": len(req)}
    out = os.path.join(HERE, "results", "net.csv")
    new = not os.path.exists(out)
    with open(out, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row))
        if new:
            w.writeheader()
        w.writerow(row)
    print(row)


if __name__ == "__main__":
    main()
