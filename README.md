# pqc-zt-bench

Measures what post-quantum cryptography costs in Zero Trust continuous authentication:
ML-DSA identity tokens, ML-KEM and ML-DSA mutual TLS 1.3, and the throughput of a
Policy Enforcement Point (PEP) that verifies a token on every request.

It uses the ML-KEM (FIPS 203) and ML-DSA (FIPS 204) implementations that ship in
OpenSSL 3.5. There is no liboqs or OQS provider to build.

## Run it

```bash
python3 -m pip install -r requirements.txt
python3 run_all.py --quick     # smoke test, about 30 seconds
python3 run_all.py             # full run, 5 rounds, about 5 to 10 minutes
python3 plot.py                # figures in results/figures/
```

If a run is interrupted, `python3 run_all.py --part profiles --resume` continues from
the last completed round. `--part primitives` reruns only the token and key-exchange
measurements.

`run_all.py` stops with a clear message if your Python is linked against an OpenSSL
older than 3.5.

### Getting a suitable Python

Check with:

```bash
python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"
```

If it prints a version below 3.5, the simplest fix is a container whose system
OpenSSL is 3.5 or newer. Check the version inside the image with the command above
before trusting any numbers. On macOS, a Homebrew Python built against Homebrew
`openssl@3` (3.5 or newer) works. For final paper numbers prefer a Linux machine
that is doing nothing else: plugged in, no browser, turbo and frequency scaling
noted in the paper.

## Published data

Two complete runs are in `data/`, each with the CSVs, `environment.json`, raw
per-round values where recorded, and figures.

| Folder | Platform |
| --- | --- |
| `data/macbook-pro-m5-max/` | Apple MacBook Pro (M5 Max). The benchmark ran in a 4-core aarch64 Linux virtual machine on that host. OpenSSL 3.5.9, Python 3.13.18, cryptography 51.0.1. |
| `data/cloud-x86-xeon/` | Shared 2-vCPU Intel Xeon 2.30 GHz cloud machine. OpenSSL 3.5.9, Python 3.13.18, cryptography 50.0.1. |

Verified requests per second on one core at 1,000 requests per connection:

| Profile | MacBook Pro M5 Max | Against classical | Cloud x86 | Against classical |
| --- | --- | --- | --- | --- |
| Classical (X25519 + ECDSA P-256) | 26,176 | baseline | 12,434 | baseline |
| Hybrid key exchange (X25519MLKEM768 + ECDSA) | 26,283 | 0% | 12,193 | -2% |
| ML-KEM-768 + ML-DSA-44 | 24,926 | -5% | 8,796 | -29% |
| ML-KEM-768 + ML-DSA-65 | 17,244 | -34% | 6,005 | -52% |
| ML-KEM-1024 + ML-DSA-87 | 11,239 | -57% | 3,969 | -68% |

`run_all.py` writes new runs to `results/`, which is not tracked.

## What each file does

| File | Purpose |
| --- | --- |
| `zt_common.py` | Signature algorithms, JWT tokens, certificate chains, TLS contexts, in-memory TLS session, statistics |
| `worker.py` | One profile in its own process: handshake bytes and CPU, then the PEP loop at each re-authentication interval K |
| `run_all.py` | Runs token, key-exchange and all profile benchmarks; writes the CSVs and `environment.json` |
| `plot.py` | Six figures (PNG at 300 dpi and PDF) |
| `net_bench.py` | Real TCP sockets: time to first response on a new mTLS connection, for use with netem or two hosts |

## Outputs

| File | Contents |
| --- | --- |
| `results/tokens.csv` | Per signature algorithm: public key, signature and token bytes; keygen, sign, verify times |
| `results/kex.csv` | X25519, ECDH P-256, ML-KEM-768, ML-KEM-1024: share sizes and operation times |
| `results/handshake.csv` | Per profile: bytes per flight, client and server CPU, initial-window flags |
| `results/pep.csv` | Per profile, mode and K: verified requests per second on one core |
| `results/net.csv` | Measured time to first response (written by `net_bench.py`) |
| `results/environment.json` | CPU, OS, Python, OpenSSL, library versions, sample sizes |

## How the measurements work

- **Group pinning.** Python 3.13 cannot select ML-KEM groups through its `ssl` API, so
  each profile runs in a fresh process with `OPENSSL_CONF` pointing at a config file
  that sets `Groups = <group>`. Both endpoints live in that process, so a completed
  handshake proves that group was used.
- **In-memory transport.** Client and server exchange TLS records through memory
  buffers. That gives exact byte counts per flight and CPU time with no network noise.
- **Full handshakes only.** Session tickets are off, so every handshake authenticates
  both sides with certificates. Chain: root, intermediate, leaf; each side sends leaf
  plus intermediate.
- **PEP loop.** Each request is an HTTP/1.1 message with the token in the
  `Authorization` header, encrypted over the TLS session. The PEP decrypts, verifies
  the token signature, checks expiry, audience, the RFC 8705 certificate binding and a
  policy rule, then replies. After K requests the connection is dropped and a full
  handshake is repeated. `cached` mode looks the token up by SHA-256 digest after the
  first verification.
- **Rounds.** Profiles are run in interleaved rounds and the reported value is the
  median across rounds, with the minimum and maximum round values kept in the CSV.
- **Latency model.** `fig_latency_model` is a model, not a measurement: three round
  trips for a new connection (TCP, TLS, request) plus one for each flight larger than
  the initial window of 10 x 1460 bytes, plus measured CPU. Use `net_bench.py` to
  replace it with measurements.

## Measuring real latency

One Linux machine with emulated delay:

```bash
sudo ip link set dev lo mtu 1500
sudo tc qdisc add dev lo root netem delay 10ms      # 20 ms round trip
python3 net_bench.py --group X25519   --sig ECDSA-P256 --label "20ms RTT"
python3 net_bench.py --group MLKEM768 --sig ML-DSA-44  --label "20ms RTT"
python3 net_bench.py --group MLKEM768 --sig ML-DSA-65  --label "20ms RTT"
sudo tc qdisc del dev lo root
sudo ip link set dev lo mtu 65536
```

Two hosts (better): run once locally so `results/pki/` exists, copy that directory to
both hosts, then

```bash
# server host
python3 net_bench.py --listen --group MLKEM768 --sig ML-DSA-65
# client host
python3 net_bench.py --connect SERVER_IP --group MLKEM768 --sig ML-DSA-65 --label "two hosts, same region"
```

## Limits to state in the paper

- The PEP is Python calling OpenSSL. Absolute requests per second are lower than a
  C, Go or Rust proxy would give; ratios between profiles are the result.
- One core, closed loop, both endpoints on one machine for the in-memory numbers.
- Synthetic identity and workload. No production telemetry.
- The latency model assumes no loss and a 10-segment initial window.
- No composite (classical plus PQC) signatures; OpenSSL 3.5 does not provide them.
- JWT `alg` names for ML-DSA follow the IETF JOSE and COSE ML-DSA draft; check its
  current status before citing it.

## License

MIT. See `LICENSE`.
