"""Figures for the paper, from results/*.csv. Writes PNG (300 dpi) and PDF to results/figures/.

Colour marks the algorithm family and never changes between figures:
classical = blue, post-quantum = orange, hybrid = aqua. PQC bars are also hatched
so the figures survive greyscale printing.
"""
from __future__ import annotations

import csv
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "results")
FIG = os.path.join(RES, "figures")
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
INK, MUTED, GRID = "#191919", "#666666", "#e3e3e3"
INITCWND = 14600

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 8, "axes.edgecolor": MUTED,
    "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED,
    "axes.spines.top": False, "axes.spines.right": False, "axes.axisbelow": True,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6,
    "legend.frameon": False, "savefig.dpi": 300, "savefig.bbox": "tight",
})

SHORT = {
    "Classical (X25519 + ECDSA-P256)": "Classical\nX25519 + ECDSA-P256",
    "Classical (X25519 + RSA-2048)": "Classical\nX25519 + RSA-2048",
    "Hybrid KEX (X25519MLKEM768 + ECDSA-P256)": "Hybrid KEX\nX25519MLKEM768 + ECDSA-P256",
    "Hybrid KEX + PQC auth (X25519MLKEM768 + ML-DSA-65)": "Hybrid KEX + PQC auth\nX25519MLKEM768 + ML-DSA-65",
    "PQC level 2 (ML-KEM-768 + ML-DSA-44)": "PQC level 2\nML-KEM-768 + ML-DSA-44",
    "PQC level 3 (ML-KEM-768 + ML-DSA-65)": "PQC level 3\nML-KEM-768 + ML-DSA-65",
    "PQC level 5 (ML-KEM-1024 + ML-DSA-87)": "PQC level 5\nML-KEM-1024 + ML-DSA-87",
}


def load(name):
    with open(os.path.join(RES, name)) as f:
        return list(csv.DictReader(f))


def profile_color(row):
    if row["sig"].startswith("ML-DSA"):
        return ORANGE if row["group"].startswith("MLKEM") else AQUA
    return AQUA if "MLKEM" in row["group"] else BLUE


def save(fig, name):
    os.makedirs(FIG, exist_ok=True)
    for ext in ("png", "pdf"):
        fig.savefig(os.path.join(FIG, f"{name}.{ext}"))
    plt.close(fig)
    print("wrote results/figures/" + name + ".png")


def hbar(ax, labels, values, colors, fmt="{:,.0f}", hatch_pqc=True):
    bars = ax.barh(labels, values, color=colors, height=0.62)
    for b, c in zip(bars, colors):
        if hatch_pqc and c == ORANGE:
            b.set_hatch("////"); b.set_edgecolor("white"); b.set_linewidth(0)
    top = max(values)
    for b, v in zip(bars, values):
        ax.text(v + top * 0.015, b.get_y() + b.get_height() / 2, fmt.format(v),
                va="center", ha="left", color=INK, fontsize=7.5)
    ax.set_xlim(0, top * 1.16)
    ax.invert_yaxis()
    ax.grid(axis="y", visible=False)
    ax.tick_params(axis="y", length=0, labelcolor=INK)


def fig_token_size(tok):
    fig, ax = plt.subplots(figsize=(3.5, 2.3))
    colors = [ORANGE if r["family"] == "pqc" else BLUE for r in tok]
    hbar(ax, [r["alg"] for r in tok], [int(r["token_bytes"]) for r in tok], colors)
    ax.axvline(8192, color=MUTED, lw=0.8, ls=(0, (4, 3)))
    ax.set_xlim(0, 9600)
    ax.text(8192, -0.75, "8 KB header limit", ha="right", va="bottom", color=MUTED, fontsize=7)
    ax.set_xlabel("Signed access token size (bytes)")
    save(fig, "fig_token_size")


def fig_sign_verify(tok):
    fig, axes = plt.subplots(1, 2, figsize=(7.16, 2.3))
    colors = [ORANGE if r["family"] == "pqc" else BLUE for r in tok]
    for ax, col, title in ((axes[0], "sign_median_us", "Issue a token (sign), median µs"),
                           (axes[1], "verify_median_us", "Verify a token at the PEP, median µs")):
        hbar(ax, [r["alg"] for r in tok], [float(r[col]) for r in tok], colors, "{:,.0f}")
        ax.set_xlabel(title)
    axes[1].set_yticklabels([])
    save(fig, "fig_sign_verify")


def fig_handshake_bytes(hs):
    fig, ax = plt.subplots(figsize=(7.16, 3.0))
    labels = [SHORT[r["profile"]] for r in hs]
    y = range(len(hs)); h = 0.36
    srv = [int(r["server_flight_bytes"]) for r in hs]
    cli = [int(r["client_auth_flight_bytes"]) for r in hs]
    ax.barh([i - h / 2 - 0.02 for i in y], srv, height=h, color=BLUE, label="Server flight (certificate chain + CertificateVerify)")
    ax.barh([i + h / 2 + 0.02 for i in y], cli, height=h, color=ORANGE, hatch="////",
            edgecolor="white", linewidth=0, label="Client authentication flight")
    ax.axvline(INITCWND, color=MUTED, lw=0.8, ls=(0, (4, 3)), zorder=1)
    box = dict(facecolor="white", edgecolor="none", pad=0.6)
    for i in y:
        ax.text(srv[i] + 250, i - h / 2 - 0.02, f"{srv[i]:,}", va="center", fontsize=7, color=INK, bbox=box)
        ax.text(cli[i] + 250, i + h / 2 + 0.02, f"{cli[i]:,}", va="center", fontsize=7, color=INK, bbox=box)
    ax.text(INITCWND + 250, 0.5, "TCP initial window\n10 × 1460 B = 14,600 B", ha="left", va="center",
            color=MUTED, fontsize=7)
    ax.set_yticks(list(y)); ax.set_yticklabels(labels, color=INK)
    ax.invert_yaxis(); ax.grid(axis="y", visible=False); ax.tick_params(axis="y", length=0)
    ax.set_xlim(0, max(srv) * 1.12)
    ax.set_xlabel("Bytes in one handshake flight (mutual TLS 1.3, leaf + intermediate)")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.13), ncol=2, fontsize=7.5)
    save(fig, "fig_handshake_bytes")


def fig_handshake_cpu(hs):
    fig, ax = plt.subplots(figsize=(7.16, 2.8))
    labels = [SHORT[r["profile"]] for r in hs]
    med = [float(r["server_cpu_median_us"]) for r in hs]
    p95 = [float(r["server_cpu_p95_us"]) for r in hs]
    colors = [profile_color(r) for r in hs]
    hbar(ax, labels, med, colors, "{:,.0f}")
    for i, (m, p) in enumerate(zip(med, p95)):
        ax.plot([m, p], [i + 0.31, i + 0.31], color=MUTED, lw=1)
        ax.plot([p], [i + 0.31], marker="|", color=MUTED, ms=5)
    ax.set_xlim(0, max(p95) * 1.12)
    ax.set_xlabel("Server-side CPU per full handshake, median µs (tick = 95th percentile)")
    save(fig, "fig_handshake_cpu")


def fig_pep(pep):
    fig, ax = plt.subplots(figsize=(3.5, 2.6))
    show = [("Classical (X25519 + ECDSA-P256)", BLUE, "-", "Classical"),
            ("Hybrid KEX (X25519MLKEM768 + ECDSA-P256)", AQUA, "-", "Hybrid KEX"),
            ("PQC level 3 (ML-KEM-768 + ML-DSA-65)", ORANGE, "--", "PQC level 3"),]
    for name, color, ls, label in show:
        rows = sorted((r for r in pep if r["profile"] == name and r["mode"] == "verify"),
                      key=lambda r: int(r["reauth_every"]))
        xs = [int(r["reauth_every"]) for r in rows]
        ys = [float(r["requests_per_sec_one_core"]) for r in rows]
        ax.plot(xs, ys, color=color, lw=2, ls=ls, marker="o", ms=4, label=label)
    ax.set_xscale("log"); ax.set_xticks([1, 10, 100, 1000]); ax.set_xticklabels(["1", "10", "100", "1000"])
    ax.set_ylim(0, None)
    ax.set_xlabel("Requests between full re-authentications (K)")
    ax.set_ylabel("Verified requests / s, one core")
    ax.legend(loc="upper left", fontsize=7.5)
    save(fig, "fig_pep_throughput")


def fig_latency_model(hs):
    """Time to first response byte on a fresh connection, MODELLED from measured bytes and CPU.

    3 round trips (TCP, TLS, request) plus one more for each flight that overflows the
    initial congestion window, plus measured CPU on both ends. Loss-free path assumed.
    """
    fig, ax = plt.subplots(figsize=(3.5, 2.6))
    show = [("Classical (X25519 + ECDSA-P256)", BLUE, "-", "Classical"),
            ("PQC level 2 (ML-KEM-768 + ML-DSA-44)", AQUA, "-.", "PQC level 2"),
            ("PQC level 3 (ML-KEM-768 + ML-DSA-65)", ORANGE, "--", "PQC level 3")]
    rtts = [1, 5, 10, 20, 50, 100]
    for name, color, ls, label in show:
        r = next(x for x in hs if x["profile"] == name)
        trips = 3 + (r["server_flight_exceeds_initcwnd"] == "True") + \
            (r["client_flight_exceeds_initcwnd"] == "True")
        cpu_ms = (float(r["server_cpu_median_us"]) + float(r["client_cpu_median_us"])) / 1000
        ax.plot(rtts, [trips * t + cpu_ms for t in rtts], color=color,
                lw=4 if color == BLUE else 2, ls=ls, marker="o", ms=4,
                label=f"{label} ({trips} round trips)")
    ax.set_xlabel("Round-trip time (ms)")
    ax.set_ylabel("Modelled time to first response (ms)")
    ax.set_ylim(0, None); ax.set_xlim(0, None)
    ax.legend(loc="upper left", fontsize=7.5)
    save(fig, "fig_latency_model")


if __name__ == "__main__":
    tok, hs, pep = load("tokens.csv"), load("handshake.csv"), load("pep.csv")
    fig_token_size(tok); fig_sign_verify(tok); fig_handshake_bytes(hs)
    fig_handshake_cpu(hs); fig_pep(pep); fig_latency_model(hs)
