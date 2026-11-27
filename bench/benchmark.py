"""Benchmark: post-quantum vs classical public-key cryptography.

For each algorithm it measures the public key and ciphertext/signature sizes,
and the median time of key generation and of each operation.

  Key establishment: ML-KEM-768, ML-KEM-1024  vs  X25519, ECDH secp256k1, RSA-2048/3072 OAEP
  Signatures:        ML-DSA-44/65/87          vs  ECDSA secp256k1, Ed25519, RSA-2048/3072 PSS

For ECDH, "encapsulate" means making an ephemeral key and doing the exchange,
and the "ciphertext" is the ephemeral public key (as in ECIES and HPKE's
DHKEM). For RSA, it means RSA-OAEP-encrypting a random 32-byte secret.

Run from the project folder:

    python bench/benchmark.py [--iterations 200]

Writes results/benchmark.csv, results/benchmark.md, results/sizes.png and
results/speed.png.
"""

from __future__ import annotations

import argparse
import csv
import os
import platform
import statistics
import sys
import time
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Callable

import cryptography
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

RESULTS = Path(__file__).resolve().parent.parent / "results"
MESSAGE = os.urandom(32)  # stands in for a 32-byte transaction hash

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


@dataclass
class Algorithm:
    name: str
    kind: str  # "kem" or "signature"
    quantum_safe: bool
    security: str
    keygen: Callable
    public_size: Callable  # private key -> public key size in bytes
    op1: Callable  # (private key, public key) -> output: encapsulate or sign
    op2: Callable  # (private key, public key, output) -> None: decapsulate or verify
    output_size: Callable  # output -> ciphertext or signature size in bytes
    slow_keygen: bool = False


def _ecdh_encapsulate(curve):
    def encapsulate(_, public_key):
        ephemeral = ec.generate_private_key(curve)
        shared = ephemeral.exchange(ec.ECDH(), public_key)
        return shared, ephemeral.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)

    return encapsulate


def _x25519_encapsulate(_, public_key):
    ephemeral = x25519.X25519PrivateKey.generate()
    return ephemeral.exchange(public_key), ephemeral.public_key().public_bytes_raw()


def _rsa_encapsulate(_, public_key):
    secret = os.urandom(32)
    return secret, public_key.encrypt(secret, OAEP)


def _spki_size(key) -> int:
    return len(key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))


def _compressed_size(key) -> int:
    return len(key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint))


ALGORITHMS = [
    # --- key establishment ---
    Algorithm(
        "ML-KEM-768", "kem", True, "NIST level 3",
        keygen=mlkem.MLKEM768PrivateKey.generate,
        public_size=lambda k: len(k.public_key().public_bytes_raw()),
        op1=lambda k, pub: pub.encapsulate(),
        op2=lambda k, pub, out: k.decapsulate(out[1]),
        output_size=lambda out: len(out[1]),
    ),
    Algorithm(
        "ML-KEM-1024", "kem", True, "NIST level 5",
        keygen=mlkem.MLKEM1024PrivateKey.generate,
        public_size=lambda k: len(k.public_key().public_bytes_raw()),
        op1=lambda k, pub: pub.encapsulate(),
        op2=lambda k, pub, out: k.decapsulate(out[1]),
        output_size=lambda out: len(out[1]),
    ),
    Algorithm(
        "X25519", "kem", False, "128-bit classical",
        keygen=x25519.X25519PrivateKey.generate,
        public_size=lambda k: len(k.public_key().public_bytes_raw()),
        op1=_x25519_encapsulate,
        op2=lambda k, pub, out: k.exchange(x25519.X25519PublicKey.from_public_bytes(out[1])),
        output_size=lambda out: len(out[1]),
    ),
    Algorithm(
        "ECDH secp256k1", "kem", False, "128-bit classical",
        keygen=lambda: ec.generate_private_key(ec.SECP256K1()),
        public_size=_compressed_size,
        op1=_ecdh_encapsulate(ec.SECP256K1()),
        op2=lambda k, pub, out: k.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), out[1])),
        output_size=lambda out: len(out[1]),
    ),
    Algorithm(
        "RSA-2048 OAEP", "kem", False, "112-bit classical",
        keygen=lambda: rsa.generate_private_key(65537, 2048),
        public_size=_spki_size,
        op1=_rsa_encapsulate,
        op2=lambda k, pub, out: k.decrypt(out[1], OAEP),
        output_size=lambda out: len(out[1]),
        slow_keygen=True,
    ),
    Algorithm(
        "RSA-3072 OAEP", "kem", False, "128-bit classical",
        keygen=lambda: rsa.generate_private_key(65537, 3072),
        public_size=_spki_size,
        op1=_rsa_encapsulate,
        op2=lambda k, pub, out: k.decrypt(out[1], OAEP),
        output_size=lambda out: len(out[1]),
        slow_keygen=True,
    ),
    # --- signatures ---
    Algorithm(
        "ML-DSA-44", "signature", True, "NIST level 2",
        keygen=mldsa.MLDSA44PrivateKey.generate,
        public_size=lambda k: len(k.public_key().public_bytes_raw()),
        op1=lambda k, pub: k.sign(MESSAGE),
        op2=lambda k, pub, sig: pub.verify(sig, MESSAGE),
        output_size=len,
    ),
    Algorithm(
        "ML-DSA-65", "signature", True, "NIST level 3",
        keygen=mldsa.MLDSA65PrivateKey.generate,
        public_size=lambda k: len(k.public_key().public_bytes_raw()),
        op1=lambda k, pub: k.sign(MESSAGE),
        op2=lambda k, pub, sig: pub.verify(sig, MESSAGE),
        output_size=len,
    ),
    Algorithm(
        "ML-DSA-87", "signature", True, "NIST level 5",
        keygen=mldsa.MLDSA87PrivateKey.generate,
        public_size=lambda k: len(k.public_key().public_bytes_raw()),
        op1=lambda k, pub: k.sign(MESSAGE),
        op2=lambda k, pub, sig: pub.verify(sig, MESSAGE),
        output_size=len,
    ),
    Algorithm(
        "ECDSA secp256k1", "signature", False, "128-bit classical",
        keygen=lambda: ec.generate_private_key(ec.SECP256K1()),
        public_size=_compressed_size,
        op1=lambda k, pub: k.sign(MESSAGE, ec.ECDSA(hashes.SHA256())),
        op2=lambda k, pub, sig: pub.verify(sig, MESSAGE, ec.ECDSA(hashes.SHA256())),
        output_size=len,
    ),
    Algorithm(
        "Ed25519", "signature", False, "128-bit classical",
        keygen=ed25519.Ed25519PrivateKey.generate,
        public_size=lambda k: len(k.public_key().public_bytes_raw()),
        op1=lambda k, pub: k.sign(MESSAGE),
        op2=lambda k, pub, sig: pub.verify(sig, MESSAGE),
        output_size=len,
    ),
    Algorithm(
        "RSA-2048 PSS", "signature", False, "112-bit classical",
        keygen=lambda: rsa.generate_private_key(65537, 2048),
        public_size=_spki_size,
        op1=lambda k, pub: k.sign(MESSAGE, PSS, hashes.SHA256()),
        op2=lambda k, pub, sig: pub.verify(sig, MESSAGE, PSS, hashes.SHA256()),
        output_size=len,
        slow_keygen=True,
    ),
    Algorithm(
        "RSA-3072 PSS", "signature", False, "128-bit classical",
        keygen=lambda: rsa.generate_private_key(65537, 3072),
        public_size=_spki_size,
        op1=lambda k, pub: k.sign(MESSAGE, PSS, hashes.SHA256()),
        op2=lambda k, pub, sig: pub.verify(sig, MESSAGE, PSS, hashes.SHA256()),
        output_size=len,
        slow_keygen=True,
    ),
]

OPERATION_NAMES = {"kem": ("encapsulate", "decapsulate"), "signature": ("sign", "verify")}


def median_us(fn: Callable, iterations: int) -> float:
    fn()  # warm-up
    samples = []
    for _ in range(iterations):
        start = time.perf_counter_ns()
        fn()
        samples.append(time.perf_counter_ns() - start)
    return statistics.median(samples) / 1000


def measure(alg: Algorithm, iterations: int) -> dict:
    key = alg.keygen()
    public_key = key.public_key()
    output = alg.op1(key, public_key)
    alg.op2(key, public_key, output)  # sanity check: raises if verify fails
    if alg.kind == "kem":
        assert alg.op2(key, public_key, output) == output[0], f"{alg.name}: shared secrets differ"
    # ECDSA's DER signature length varies (70-72 bytes), so average a few
    sizes = [alg.output_size(alg.op1(key, public_key)) for _ in range(50)]
    return {
        "kind": alg.kind,
        "algorithm": alg.name,
        "quantum_safe": "yes" if alg.quantum_safe else "no",
        "security": alg.security,
        "public_key_bytes": alg.public_size(key),
        "output_bytes": round(statistics.mean(sizes), 1),
        "keygen_us": median_us(alg.keygen, min(iterations, 10) if alg.slow_keygen else iterations),
        "op1_us": median_us(lambda: alg.op1(key, public_key), iterations),
        "op2_us": median_us(lambda: alg.op2(key, public_key, output), iterations),
    }


def write_csv(rows: list[dict], path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        for row in rows:
            writer.writerow({k: round(v, 2) if isinstance(v, float) else v for k, v in row.items()})


def write_markdown(rows: list[dict], path: Path, iterations: int) -> None:
    ecdsa = next(r for r in rows if r["algorithm"] == "ECDSA secp256k1")
    lines = [
        "# Benchmark results",
        "",
        f"{date.today().isoformat()} · Python {platform.python_version()} · cryptography {cryptography.__version__} · "
        f"{platform.system()} {platform.release()} · {platform.processor() or platform.machine()} · "
        f"median of {iterations} runs (RSA key generation: 10)",
        "",
    ]
    for kind, title, out_label in (("kem", "Key establishment", "Ciphertext"), ("signature", "Signatures", "Signature")):
        op1, op2 = OPERATION_NAMES[kind]
        lines += [
            f"## {title}",
            "",
            f"| Algorithm | Quantum-safe | Security | Public key (B) | {out_label} (B) | Keygen (µs) | {op1.capitalize()} (µs) | {op2.capitalize()} (µs) |",
            "|---|---|---|--:|--:|--:|--:|--:|",
        ]
        for r in (r for r in rows if r["kind"] == kind):
            lines.append(
                f"| {r['algorithm']} | {r['quantum_safe']} | {r['security']} | {r['public_key_bytes']:,} | "
                f"{r['output_bytes']:,.0f} | {r['keygen_us']:,.1f} | {r['op1_us']:,.1f} | {r['op2_us']:,.1f} |"
            )
        lines.append("")
    mldsa65 = next(r for r in rows if r["algorithm"] == "ML-DSA-65")
    lines += [
        "## Headline",
        "",
        f"- An ML-DSA-65 signature is **{mldsa65['output_bytes']:,.0f} bytes**, "
        f"**{mldsa65['output_bytes'] / ecdsa['output_bytes']:.0f}x** an ECDSA secp256k1 signature "
        f"({ecdsa['output_bytes']:.0f} bytes DER); its public key is "
        f"**{mldsa65['public_key_bytes'] / ecdsa['public_key_bytes']:.0f}x** larger.",
        f"- ML-DSA-65 verifies in {mldsa65['op2_us']:,.0f} µs vs {ecdsa['op2_us']:,.0f} µs for ECDSA secp256k1.",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


# --- charts ---

INK = "#0b0b0b"
INK_SECONDARY = "#52514e"
INK_MUTED = "#898781"
GRID = "#e1e0d9"
BASELINE = "#c3c2b7"
SURFACE = "#fcfcfb"
POST_QUANTUM = "#2a78d6"
CLASSICAL = "#eb6834"


def _style(plt) -> None:
    plt.rcParams.update({
        "font.family": ["Segoe UI", "DejaVu Sans"],
        "font.size": 10,
        "text.color": INK,
        "axes.labelcolor": INK_SECONDARY,
        "xtick.color": INK_MUTED,
        "ytick.color": INK_SECONDARY,
        "figure.facecolor": SURFACE,
        "axes.facecolor": SURFACE,
    })


def _bar_panel(ax, rows: list[dict], field: str, title: str, *, log: bool, fmt: Callable) -> None:
    names = [r["algorithm"] for r in rows]
    values = [r[field] for r in rows]
    colors = [POST_QUANTUM if r["quantum_safe"] == "yes" else CLASSICAL for r in rows]
    y = range(len(rows))
    ax.barh(y, values, height=0.68, color=colors, zorder=2)
    ax.set_yticks(list(y), names)
    ax.invert_yaxis()
    ax.set_title(title, loc="left", fontsize=11, fontweight="bold", color=INK, pad=8)
    from matplotlib.ticker import FuncFormatter, NullLocator

    if log:
        ax.set_xscale("log")
        ax.xaxis.set_minor_locator(NullLocator())
        ax.xaxis.set_major_formatter(FuncFormatter(_time_tick))
    else:
        ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.grid(axis="x", color=GRID, linewidth=0.8, zorder=0)
    ax.tick_params(axis="both", length=0)
    for side in ("top", "right", "bottom"):
        ax.spines[side].set_visible(False)
    ax.spines["left"].set_color(BASELINE)
    right = max(values) * (6 if log else 1.28)
    ax.set_xlim(right=right)
    for i, v in enumerate(values):
        ax.text(v * (1.12 if log else 1) + (0 if log else right * 0.01), i, fmt(v), va="center", fontsize=9, color=INK_SECONDARY)


def _legend(fig) -> None:
    from matplotlib.patches import Patch

    handles = [Patch(color=POST_QUANTUM, label="Post-quantum (NIST FIPS 203 / 204)"), Patch(color=CLASSICAL, label="Classical (broken by Shor's algorithm)")]
    fig.legend(handles=handles, loc="upper right", ncol=2, frameon=False, fontsize=10, bbox_to_anchor=(0.99, 0.985))


def _bytes(v: float) -> str:
    return f"{v:,.0f} B"


def _time(us: float) -> str:
    if us >= 1000:
        return f"{us / 1000:,.1f} ms"
    return f"{us:,.0f} µs" if us >= 10 else f"{us:,.1f} µs"


def _time_tick(us: float, _position) -> str:
    if us >= 1_000_000:
        return f"{us / 1_000_000:g} s"
    return f"{us / 1000:g} ms" if us >= 1000 else f"{us:g} µs"


def plot_sizes(rows: list[dict], path: Path) -> None:
    import matplotlib.pyplot as plt

    _style(plt)
    kem = [r for r in rows if r["kind"] == "kem"]
    sig = [r for r in rows if r["kind"] == "signature"]
    fig, axes = plt.subplots(2, 2, figsize=(12, 7.2), gridspec_kw={"height_ratios": [len(kem), len(sig)]})
    _bar_panel(axes[0][0], kem, "public_key_bytes", "Key establishment: public key", log=False, fmt=_bytes)
    _bar_panel(axes[0][1], kem, "output_bytes", "Key establishment: ciphertext", log=False, fmt=_bytes)
    _bar_panel(axes[1][0], sig, "public_key_bytes", "Signatures: public key", log=False, fmt=_bytes)
    _bar_panel(axes[1][1], sig, "output_bytes", "Signatures: signature", log=False, fmt=_bytes)
    fig.suptitle("Size in bytes: post-quantum vs classical", x=0.01, ha="left", fontsize=14, fontweight="bold")
    _legend(fig)
    fig.tight_layout(rect=(0, 0, 1, 0.94), h_pad=2.5, w_pad=3)
    fig.savefig(path, dpi=200)
    plt.close(fig)


def plot_speed(rows: list[dict], path: Path) -> None:
    import matplotlib.pyplot as plt

    _style(plt)
    kem = [r for r in rows if r["kind"] == "kem"]
    sig = [r for r in rows if r["kind"] == "signature"]
    fig, axes = plt.subplots(2, 3, figsize=(14, 7.2), gridspec_kw={"height_ratios": [len(kem), len(sig)]})
    for row_axes, group, kind in ((axes[0], kem, "kem"), (axes[1], sig, "signature")):
        op1, op2 = OPERATION_NAMES[kind]
        label = "Key establishment" if kind == "kem" else "Signatures"
        for ax, field, op in zip(row_axes, ("keygen_us", "op1_us", "op2_us"), ("key generation", op1, op2)):
            _bar_panel(ax, group, field, f"{label}: {op}", log=True, fmt=_time)
        for ax in row_axes[1:]:
            ax.set_yticklabels([])
    fig.suptitle("Time per operation (median, log scale; shorter is faster)", x=0.01, ha="left", fontsize=14, fontweight="bold")
    _legend(fig)
    fig.tight_layout(rect=(0, 0, 1, 0.94), h_pad=2.5, w_pad=2)
    fig.savefig(path, dpi=200)
    plt.close(fig)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--iterations", type=int, default=200, help="timed runs per operation (default 200)")
    parser.add_argument("--no-charts", action="store_true", help="skip the matplotlib charts")
    args = parser.parse_args(argv)

    RESULTS.mkdir(exist_ok=True)
    rows = []
    for alg in ALGORITHMS:
        print(f"  measuring {alg.name} ...", flush=True)
        rows.append(measure(alg, args.iterations))

    write_csv(rows, RESULTS / "benchmark.csv")
    write_markdown(rows, RESULTS / "benchmark.md", args.iterations)
    written = ["benchmark.csv", "benchmark.md"]
    if not args.no_charts:
        plot_sizes(rows, RESULTS / "sizes.png")
        plot_speed(rows, RESULTS / "speed.png")
        written += ["sizes.png", "speed.png"]

    print(f"\n{'Algorithm':<18}{'pub key B':>10}{'out B':>8}{'keygen us':>12}{'op1 us':>10}{'op2 us':>10}")
    for r in rows:
        print(f"{r['algorithm']:<18}{r['public_key_bytes']:>10,}{r['output_bytes']:>8,.0f}{r['keygen_us']:>12,.1f}{r['op1_us']:>10,.1f}{r['op2_us']:>10,.1f}")
    print(f"\nWrote {', '.join(written)} to {RESULTS}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
