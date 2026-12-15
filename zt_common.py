"""Shared pieces for the PQC Zero Trust benchmark.

Signature algorithms, a compact JWT implementation, certificate chains,
TLS 1.3 mutual-auth contexts, an in-memory handshake driver, and statistics.

Everything uses OpenSSL's native ML-KEM / ML-DSA (OpenSSL 3.5 or newer) through
the Python `ssl` module and the `cryptography` package. No liboqs is required.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import platform
import ssl
import statistics
import time
from dataclasses import dataclass
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.x509.oid import NameOID

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "This build of `cryptography` has no ML-DSA / ML-KEM support. "
        "Upgrade it (pip install -U cryptography) and run preflight again."
    ) from exc


# --------------------------------------------------------------------------
# Signature algorithms
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class SigAlg:
    name: str            # label used in results and figures
    jose: str            # value of the JWT "alg" header
    family: str          # "classical" or "pqc"
    nist_level: int      # NIST PQC security category (0 = classical, not quantum safe)
    keygen: Callable
    sign: Callable       # (private_key, message) -> signature bytes as carried in a JWT
    verify: Callable     # (public_key, signature, message) -> None, raises on failure
    cert_hash: object    # hash used when this key signs an X.509 certificate


def _es256_sign(key, msg):
    r, s = decode_dss_signature(key.sign(msg, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")   # JWS uses raw r||s


def _es256_verify(pub, sig, msg):
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    pub.verify(der, msg, ec.ECDSA(hashes.SHA256()))


def _rsa(bits):
    return dict(
        keygen=lambda: rsa.generate_private_key(public_exponent=65537, key_size=bits),
        sign=lambda k, m: k.sign(m, padding.PKCS1v15(), hashes.SHA256()),
        verify=lambda p, s, m: p.verify(s, m, padding.PKCS1v15(), hashes.SHA256()),
        cert_hash=hashes.SHA256(),
    )


def _mldsa(cls):
    return dict(
        keygen=cls.generate,
        sign=lambda k, m: k.sign(m),
        verify=lambda p, s, m: p.verify(s, m),
        cert_hash=None,
    )


SIG_ALGS: dict[str, SigAlg] = {
    a.name: a
    for a in [
        SigAlg("ECDSA-P256", "ES256", "classical", 0,
               keygen=lambda: ec.generate_private_key(ec.SECP256R1()),
               sign=_es256_sign, verify=_es256_verify, cert_hash=hashes.SHA256()),
        SigAlg("Ed25519", "EdDSA", "classical", 0,
               keygen=ed25519.Ed25519PrivateKey.generate,
               sign=lambda k, m: k.sign(m), verify=lambda p, s, m: p.verify(s, m),
               cert_hash=None),
        SigAlg("RSA-2048", "RS256", "classical", 0, **_rsa(2048)),
        SigAlg("RSA-3072", "RS256", "classical", 0, **_rsa(3072)),
        SigAlg("ML-DSA-44", "ML-DSA-44", "pqc", 2, **_mldsa(mldsa.MLDSA44PrivateKey)),
        SigAlg("ML-DSA-65", "ML-DSA-65", "pqc", 3, **_mldsa(mldsa.MLDSA65PrivateKey)),
        SigAlg("ML-DSA-87", "ML-DSA-87", "pqc", 5, **_mldsa(mldsa.MLDSA87PrivateKey)),
    ]
}


def spki_len(private_key) -> int:
    """Size of the public key as it appears in a certificate or JWKS (DER SPKI)."""
    return len(private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


# --------------------------------------------------------------------------
# Identity tokens (JWT compact serialization)
# --------------------------------------------------------------------------
def b64u(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def b64u_dec(data: bytes) -> bytes:
    return base64.urlsafe_b64decode(data + b"=" * (-len(data) % 4))


def default_claims(now: int | None = None, cert_thumbprint: str = "") -> dict:
    """A Zero Trust access token: workload identity, device posture, risk, cert binding."""
    now = int(time.time()) if now is None else now
    return {
        "iss": "https://idp.zt.example/realms/prod",
        "sub": "spiffe://zt.example/ns/payments/sa/ledger-api",
        "aud": "spiffe://zt.example/ns/payments/sa/settlement",
        "iat": now, "nbf": now, "exp": now + 300,
        "jti": hashlib.sha256(str(now).encode()).hexdigest()[:32],
        "scope": "ledger.read ledger.write",
        "groups": ["payments-svc", "pci-zone"],
        "amr": ["mtls", "hwk"],
        "device": {"id": "d-7f3a91c2", "compliant": True, "posture": "healthy"},
        "risk": 12,
        "cnf": {"x5t#S256": cert_thumbprint},   # RFC 8705 certificate-bound token
    }


def make_token(alg: SigAlg, key, claims: dict, kid: str = "k1") -> bytes:
    header = {"alg": alg.jose, "typ": "at+jwt", "kid": kid}
    signing_input = b64u(json.dumps(header, separators=(",", ":")).encode()) + b"." + \
        b64u(json.dumps(claims, separators=(",", ":")).encode())
    return signing_input + b"." + b64u(alg.sign(key, signing_input))


def verify_token(alg: SigAlg, public_key, token: bytes) -> dict:
    signing_input, _, sig = token.rpartition(b".")
    alg.verify(public_key, b64u_dec(sig), signing_input)
    return json.loads(b64u_dec(signing_input.split(b".")[1]))


# --------------------------------------------------------------------------
# Certificates and TLS contexts
# --------------------------------------------------------------------------
def _cert(subject_cn, key, issuer_cert, issuer_key, alg: SigAlg, issuer_alg: SigAlg, ca: bool):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_cert.subject if issuer_cert is not None else name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2026, 1, 1))
        .not_valid_after(datetime.datetime(2030, 1, 1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if not ca:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.UniformResourceIdentifier(f"spiffe://zt.example/{subject_cn}"),
            ]), critical=False)
    return builder.sign(issuer_key if issuer_key is not None else key, issuer_alg.cert_hash)


def build_pki(alg: SigAlg, outdir: str) -> dict:
    """Root -> intermediate -> {server, client}. Peers send leaf + intermediate."""
    os.makedirs(outdir, exist_ok=True)
    pem = serialization.Encoding.PEM

    def key_pem(k):
        return k.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    root_k = alg.keygen(); root = _cert("zt-root", root_k, None, None, alg, alg, True)
    int_k = alg.keygen(); inter = _cert("zt-intermediate", int_k, root, root_k, alg, alg, True)
    paths = {"ca": os.path.join(outdir, "root.pem")}
    with open(paths["ca"], "wb") as f:
        f.write(root.public_bytes(pem))
    sizes = {}
    for role in ("server", "client"):
        k = alg.keygen()
        leaf = _cert(f"ns/payments/sa/{role}", k, inter, int_k, alg, alg, False)
        paths[role + "_chain"] = os.path.join(outdir, f"{role}-chain.pem")
        paths[role + "_key"] = os.path.join(outdir, f"{role}-key.pem")
        with open(paths[role + "_chain"], "wb") as f:
            f.write(leaf.public_bytes(pem) + inter.public_bytes(pem))
        with open(paths[role + "_key"], "wb") as f:
            f.write(key_pem(k))
        sizes[role + "_leaf_der"] = len(leaf.public_bytes(serialization.Encoding.DER))
        paths[role + "_thumb"] = b64u(hashlib.sha256(
            leaf.public_bytes(serialization.Encoding.DER)).digest()).decode()
    sizes["intermediate_der"] = len(inter.public_bytes(serialization.Encoding.DER))
    paths["sizes"] = sizes
    return paths


def tls_contexts(pki: dict) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """TLS 1.3 only, mutual authentication, no session tickets (every handshake is full)."""
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = ssl.TLSVersion.TLSv1_3
    server.load_cert_chain(pki["server_chain"], pki["server_key"])
    server.load_verify_locations(pki["ca"])
    server.verify_mode = ssl.CERT_REQUIRED
    server.num_tickets = 0
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.minimum_version = ssl.TLSVersion.TLSv1_3
    client.load_cert_chain(pki["client_chain"], pki["client_key"])
    client.load_verify_locations(pki["ca"])
    return client, server


class Session:
    """A TLS connection between two in-memory endpoints.

    Using memory BIOs removes the network from the measurement, so the numbers
    are pure compute plus exact bytes on the wire. Network effects are then
    modelled from the byte counts (see README).
    """

    def __init__(self, client_ctx, server_ctx):
        self.ci, self.co, self.si, self.so = (ssl.MemoryBIO() for _ in range(4))
        self.c = client_ctx.wrap_bio(self.ci, self.co, server_hostname="localhost")
        self.s = server_ctx.wrap_bio(self.si, self.so, server_side=True)
        self.flights: list[tuple[str, int]] = []
        self.client_ns = 0
        self.server_ns = 0

    def handshake(self):
        c_done = s_done = False
        clock = time.perf_counter_ns
        for _ in range(16):
            if not c_done:
                t = clock()
                try:
                    self.c.do_handshake(); c_done = True
                except ssl.SSLWantReadError:
                    pass
                self.client_ns += clock() - t
            data = self.co.read()
            if data:
                self.flights.append(("c2s", len(data))); self.si.write(data)
            if not s_done:
                t = clock()
                try:
                    self.s.do_handshake(); s_done = True
                except ssl.SSLWantReadError:
                    pass
                self.server_ns += clock() - t
            data = self.so.read()
            if data:
                self.flights.append(("s2c", len(data))); self.ci.write(data)
            if c_done and s_done:
                return self
        raise RuntimeError("handshake did not complete")

    def bytes(self, direction: str) -> int:
        return sum(n for d, n in self.flights if d == direction)

    # application data helpers
    def c2s(self, data: bytes) -> bytes:
        self.c.write(data); self.si.write(self.co.read()); return self.s.read(65536)

    def s2c(self, data: bytes) -> bytes:
        self.s.write(data); self.ci.write(self.so.read()); return self.c.read(65536)


# --------------------------------------------------------------------------
# Statistics and environment
# --------------------------------------------------------------------------
def summarize(samples_ns: list[int]) -> dict:
    """Median, mean, p95 and stdev in microseconds."""
    us = sorted(x / 1000 for x in samples_ns)
    return {
        "n": len(us),
        "median_us": round(statistics.median(us), 2),
        "mean_us": round(statistics.fmean(us), 2),
        "p95_us": round(us[min(len(us) - 1, int(0.95 * len(us)))], 2),
        "stdev_us": round(statistics.pstdev(us), 2),
    }


def timeit(fn, n: int, warmup: int = 20) -> dict:
    for _ in range(warmup):
        fn()
    clock = time.perf_counter_ns
    out = []
    for _ in range(n):
        t = clock(); fn(); out.append(clock() - t)
    return summarize(out)


def environment() -> dict:
    cpu = platform.processor()
    try:
        with open("/proc/cpuinfo") as f:
            cpu = next(l.split(":", 1)[1].strip() for l in f if l.startswith("model name"))
    except Exception:
        pass
    import cryptography
    return {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "cpu": cpu, "cores": os.cpu_count(), "machine": platform.machine(),
        "os": platform.platform(), "python": platform.python_version(),
        "openssl": ssl.OPENSSL_VERSION, "cryptography": cryptography.__version__,
    }
