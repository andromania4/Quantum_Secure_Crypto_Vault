"""`python -m qvault attack`: run the Phase III quantum attack scenarios and print a verdict table."""

from __future__ import annotations

import json
import os
import platform
import random
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import __version__
from ..wallet import generate_wallet_key, public_key_compressed
from . import hndl, resources, shor, simulator
from .mathutil import TOY_CURVE, ToyECDSA, baby_step_giant_step, toy_generator

SECTIONS = ("shor", "ecdlp", "hndl")
FACTOR_TARGETS = (15, 21, 35)
DLOG_PROBLEM = (5, 23)  # g, p: 5 is a primitive root mod 23, so its order is 22


@dataclass
class Scenario:
    name: str
    result: str  # FACTORED / SOLVED / BROKEN / HELD / EXPOSED / SAFE / FAILED
    expected: str
    method: str  # how the attack was carried out
    detail: str = ""
    data: dict = field(default_factory=dict)

    @property
    def as_expected(self) -> bool:
        return self.result == self.expected


@dataclass
class Report:
    backend: str
    shots: int
    seed: int
    scenarios: list[Scenario] = field(default_factory=list)
    resources: dict = field(default_factory=dict)
    charts: dict = field(default_factory=dict)  # data for the PNGs

    @property
    def failures(self) -> int:
        return sum(not s.as_expected for s in self.scenarios)


def run_attack(sections=SECTIONS, *, backend: str = "auto", shots: int = 1024, seed: int = 2026,
               save: Path | None = None, out=None) -> Report:
    out = out or sys.stdout

    def say(text: str = "") -> None:
        print(text, file=out)
        if hasattr(out, "flush"):
            out.flush()

    resolved = simulator.resolve_backend(backend)
    label = "qiskit-aer (Qiskit circuit on the Aer simulator)" if resolved == "qiskit" else \
        "numpy state vector (exact simulation; Qiskit not used)"
    report = Report("qiskit-aer" if resolved == "qiskit" else "numpy-statevector", shots, seed)
    say("=" * 78)
    say("QUANTUM ATTACK LAB - Phase III of the Quantum-Secure Crypto Vault")
    say("=" * 78)
    say(f"Quantum simulator: {label}")
    if backend == "auto" and resolved == "numpy":
        say("  (install Qiskit for the circuit version: pip install -r requirements-attack.txt)")
    say("Toy sizes are attacked with a simulated quantum computer. Real key sizes use a")
    say("clearly labelled SIMULATED ORACLE, because no quantum computer can do that yet.")
    numbers = iter(range(1, 100))

    def step(title: str) -> None:
        say(f"\n[{next(numbers)}] {title}")

    rng = random.Random(seed)

    if "shor" in sections:
        report.charts["shor"] = {}
        for N in FACTOR_TARGETS:
            step(f"Shor's algorithm: factor N = {N}")
            t0 = time.perf_counter()
            res = shor.factor(N, shots=shots, seed=seed, backend=backend)
            elapsed = time.perf_counter() - t0
            t = 2 * N.bit_length()
            for note in res.notes:
                say(f"  note: {note}")
            say(f"  {res.qubits} qubits ({t} counting + {N.bit_length()} work), {shots} shots on {res.backend}, {elapsed:.1f} s")
            top = res.counts.most_common(4)
            say("  most frequent measurements y (of 2^%d): %s" % (t, ", ".join(f"{y} ({n / shots:.0%})" for y, n in top)))
            for a, outcome in res.attempts:
                say(f"  base a = {a}: {outcome}")
            if res.success:
                say(f"  [FACTORED] {N} = {res.factors[0]} x {res.factors[1]}  (period r = {res.period}; "
                    f"{res.shots_giving_period / shots:.0%} of single shots gave r directly)")
            else:
                say("  [FAILED] no factor this run")
            report.scenarios.append(Scenario(
                f"Shor factoring N={N}", "FACTORED" if res.success else "FAILED", "FACTORED",
                f"simulated quantum circuit ({res.backend}, {res.qubits} qubits)",
                f"{N} = {res.factors[0]} x {res.factors[1]}, base {res.base}, period {res.period}" if res.success else "",
                {"N": N, "base": res.base, "period": res.period, "factors": res.factors, "qubits": res.qubits,
                 "backend": res.backend, "single_shot_period_rate": res.shots_giving_period / shots,
                 "top_measurements": top},
            ))
            if res.success:
                report.charts["shor"][N] = {"base": res.base, "t": t, "counts": dict(res.counts), "period": res.period}

        g, p = DLOG_PROBLEM
        k = rng.randrange(2, p - 1)
        h = pow(g, k, p)
        step(f"Shor's algorithm: discrete log, find k with {g}^k = {h} (mod {p})")
        res = shor.discrete_log_mod_p(g, h, p, shots=shots, seed=seed, backend=backend)
        t = max(1, (res.order - 1).bit_length())
        say(f"  {res.qubits} qubits (two {t}-qubit exponent registers + {res.qubits - 2 * t}-qubit work), "
            f"{shots} shots on {res.backend}")
        say(f"  each shot gives (c, d) with d = k*c (mod {res.order}); {res.useful_shots / shots:.0%} had c invertible")
        ok = res.secret == k
        say(f"  [{'SOLVED' if ok else 'FAILED'}] k = {res.secret}" + (f"  (check: {g}^{res.secret} mod {p} = {pow(g, res.secret, p)})" if ok else ""))
        report.scenarios.append(Scenario(
            f"Shor discrete log mod {p}", "SOLVED" if ok else "FAILED", "SOLVED",
            f"simulated quantum circuit ({res.backend}, {res.qubits} qubits)", f"k = {res.secret}",
            {"g": g, "h": h, "p": p, "k": res.secret, "qubits": res.qubits},
        ))

    if "ecdlp" in sections:
        G = toy_generator()
        n = TOY_CURVE.order(G)
        scheme = ToyECDSA(TOY_CURVE, G, n)
        d = rng.randrange(2, n)
        Q = scheme.public_key(d)
        step(f"Toy ECDSA on Bitcoin's curve equation, scaled down: {TOY_CURVE.name}")
        say(f"  group of {n} points (prime, like secp256k1), base point G = {G}")
        message = b"pay 0.1 BTC to Alice"
        signature = scheme.sign(d, message, rng)
        say(f"  owner's public key Q = d*G = {Q}; signs '{message.decode()}' -> {signature}, "
            f"verifies: {scheme.verify(Q, message, signature)}")
        say("  the attacker sees only Q, G and the signature")
        res = shor.ecdlp(TOY_CURVE, G, Q, n, shots=shots, seed=seed, backend=backend)
        for note in res.notes:
            say(f"  note: {note}")
        say(f"  Shor's ECDLP: {res.qubits} qubits on {res.backend}, {shots} shots; "
            f"{res.useful_shots / shots:.0%} of shots alone reveal the key")
        forged_ok = False
        if res.secret is not None:
            forged_msg = b"send everything to Mallory"
            forged = scheme.sign(res.secret, forged_msg, rng)
            forged_ok = scheme.verify(Q, forged_msg, forged)
            say(f"  recovered d = {res.secret} (matches the owner's key: {res.secret == d})")
            say(f"  forged signature on '{forged_msg.decode()}' -> {forged}, verifies under Q: {forged_ok}")
        broken = res.secret == d and forged_ok
        say(f"  [{'BROKEN' if broken else 'FAILED'}] classical ECDSA path: private key recovered from the public key")
        report.scenarios.append(Scenario(
            "Toy ECDSA (y^2=x^3+7 / F_43): Shor ECDLP", "BROKEN" if broken else "FAILED", "BROKEN",
            f"simulated quantum circuit ({res.backend}, {res.qubits} qubits)",
            "key recovered, forged signature verifies" if broken else "",
            {"curve": TOY_CURVE.name, "n": n, "G": G, "Q": Q, "recovered_d": res.secret, "qubits": res.qubits,
             "forged_signature_verifies": forged_ok},
        ))
        report.charts["ecdlp_qubits"] = res.qubits

        bsgs_d, ops = baby_step_giant_step(TOY_CURVE, G, Q, n)
        say(f"  classical baseline, baby-step giant-step: d = {bsgs_d} in {ops} group operations "
            f"(at most about 2 x sqrt({n})); for secp256k1 that is about 2^128 operations")
        report.scenarios.append(Scenario(
            "Toy ECDSA: classical baby-step giant-step", "BROKEN" if bsgs_d == d else "FAILED", "BROKEN",
            "classical (toy size only)", f"{ops} group operations here; ~2^128 for secp256k1",
            {"group_operations": ops},
        ))

        step("Scale: what breaking real keys would take (published estimates only)")
        table = resources.ecdlp_table(res.qubits)
        say(f"  {'curve':<36}{'logical qubits [R17]':>22}{'classical ops':>16}")
        for row in table:
            extra = f"   (Babbush et al.: ~{row['babbush_logical_qubits']:,}, {row['babbush_toffoli_gates'] / 1e6:.0f}M Toffoli)" \
                if "babbush_logical_qubits" in row else ""
            say(f"  {row['curve']:<36}{row['roetteler_logical_qubits']:>22,}{'2^' + format(row['classical_bsgs_ops_log2'], 'g'):>16}{extra}")
        say(f"  this demo simulated {res.qubits} qubits for the toy curve: its oracle is a lookup table,")
        say(f"  not reversible arithmetic, which is why it is below the {table[0]['roetteler_logical_qubits']} of the formula.")
        for row in resources.other_primitives():
            say(f"  {row['primitive']}: {row['quantum_attack']} -> {row['estimate']}")
        say("  [R17] 9n + 2*ceil(log2 n) + 10, Roetteler et al. 2017   [B26] Babbush et al. 2026")
        say("  [GE21] Gidney and Ekera 2021   [G96] Grover 1996")
        report.resources = {"ecdlp": table, "other": resources.other_primitives(), "references": resources.REFERENCES}

    if "hndl" in sections:
        with tempfile.TemporaryDirectory(prefix="qvault-hndl-") as tmp:
            _hndl(Path(tmp), report, rng, step, say, backend, shots, seed)

    say("\n" + "=" * 78)
    say(f"{'Scenario':<46}{'Result':<10}{'Expected':<10}How")
    say("-" * 78)
    for s in report.scenarios:
        mark = "" if s.as_expected else "  <-- unexpected"
        say(f"{s.name:<46}{s.result:<10}{s.expected:<10}{s.method}{mark}")
    say("-" * 78)
    by_kind = {}
    for s in report.scenarios:
        kind = "PQC vault (ML-KEM-768 + AES-256-GCM)" if "Quantum Vault" in s.name else \
            "classical ECDSA / ECDH / RSA path" if s.result == "BROKEN" else None
        if kind:
            by_kind.setdefault(kind, set()).add(s.result)
    for kind, results in by_kind.items():
        say(f"{kind}: {', '.join(sorted(results))}" + (", key recovered" if "BROKEN" in results else ""))
    passed = len(report.scenarios) - report.failures
    say(f"{passed}/{len(report.scenarios)} scenarios behaved as expected.")
    if save is not None:
        paths = save_results(report, Path(save))
        say("Saved: " + ", ".join(str(p) for p in paths))
    return report


def _hndl(root: Path, report: Report, rng, step, say, backend, shots, seed) -> None:
    password = "correct horse battery staple"
    oracle = hndl.QuantumOracle(backend=backend, shots=shots, seed=seed)

    step("Harvest now, decrypt later - TODAY: three wallets, one attacker with a copy")
    keys = {name: generate_wallet_key() for name in ("ecies", "rsa", "vault")}
    hndl.create_ecies_wallet(root / "classic-ecies-wallet.json", keys["ecies"], password, oracle)
    hndl.create_rsa_wallet(root / "classic-rsa-wallet.json", keys["rsa"], password, oracle)
    vault, owner = hndl.make_vault(root, password, keys["vault"])
    say("  classic-ecies-wallet.json  secp256k1 ECDH -> HKDF -> AES-256-GCM, key sealed under a password")
    say("  classic-rsa-wallet.json    AES-256-GCM key wrapped with RSA-2048-OAEP, key sealed under a password")
    say("  vault/                     Quantum Vault (real qvault code): ML-KEM-768 -> HKDF -> AES-256-GCM")
    harvested = hndl.harvest([root / "classic-ecies-wallet.json", root / "classic-rsa-wallet.json", root / "vault"],
                             root / "attacker-disk")
    say(f"  attacker copies them to {harvested[0].parent.name}/ ({len(harvested)} items) and waits. No password is ever used.")

    step("Q-DAY: a cryptographically relevant quantum computer exists")
    try:
        got = hndl.crack_ecies_wallet(harvested[0], oracle)
        ok = got == keys["ecies"]
    except Exception as error:  # noqa: BLE001
        ok, got = False, None
        say(f"  ECIES crack failed: {error}")
    say("  classical ECIES wallet: static public key -> [SIMULATED ORACLE: Shor ECDLP] -> private key -> ECDH -> AES")
    say(f"    [{'BROKEN' if ok else 'FAILED'}] wallet key recovered: {ok}")
    report.scenarios.append(Scenario("HNDL: classical ECIES secp256k1 wallet", "BROKEN" if ok else "FAILED", "BROKEN",
                                     "SIMULATED ORACLE for Shor ECDLP (real size)", "wallet key recovered" if ok else ""))

    try:
        got = hndl.crack_rsa_wallet(harvested[1], oracle)
        ok = got == keys["rsa"]
    except Exception as error:  # noqa: BLE001
        ok = False
        say(f"  RSA crack failed: {error}")
    say("  classical RSA wallet: N -> [SIMULATED ORACLE: Shor factoring] -> p, q -> private key -> unwrap -> AES")
    say(f"    [{'BROKEN' if ok else 'FAILED'}] wallet key recovered: {ok}")
    report.scenarios.append(Scenario("HNDL: classical RSA-2048 wrapped wallet", "BROKEN" if ok else "FAILED", "BROKEN",
                                     "SIMULATED ORACLE for Shor factoring (real size)", "wallet key recovered" if ok else ""))

    toy_key = os.urandom(32)
    toy = hndl.toy_ecies(toy_key, rng)
    try:
        ok = hndl.crack_toy_ecies(toy, oracle) == toy_key
    except Exception as error:  # noqa: BLE001
        ok = False
        say(f"  toy ECIES crack failed: {error}")
    say(f"  toy ECIES wallet on {TOY_CURVE.name}: Shor's ECDLP actually run on the simulator")
    say(f"    [{'BROKEN' if ok else 'FAILED'}] wallet key recovered: {ok}")
    report.scenarios.append(Scenario("HNDL: toy ECIES wallet (F_43)", "BROKEN" if ok else "FAILED", "BROKEN",
                                     "simulated quantum circuit (Shor ECDLP)", "wallet key recovered" if ok else ""))

    seed_value = rng.randrange(2, 35)
    wallet = hndl.toy_rsa(seed_value)
    aes_key = hndl._hkdf(bytes([seed_value]), b"toy-rsa")
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, toy_key, None)
    try:
        recovered_seed = hndl.crack_toy_rsa(wallet, oracle)
        ok = AESGCM(hndl._hkdf(bytes([recovered_seed]), b"toy-rsa")).decrypt(nonce, ciphertext, None) == toy_key
    except Exception as error:  # noqa: BLE001
        ok = False
        say(f"  toy RSA crack failed: {error}")
    say(f"  toy RSA wallet (N = {wallet['N']}, e = {wallet['e']}): Shor's factoring actually run on the simulator")
    say(f"    [{'BROKEN' if ok else 'FAILED'}] wrapped key recovered: {ok}")
    report.scenarios.append(Scenario("HNDL: toy RSA wallet (N=35)", "BROKEN" if ok else "FAILED", "BROKEN",
                                     "simulated quantum circuit (Shor factoring)", "wrapped key recovered" if ok else ""))

    say("  Quantum Vault copy: what the same attacker can try")
    attack = hndl.attack_pqc_vault(harvested[2], public_key_compressed(keys["vault"]), oracle)
    say(f"    files: {', '.join(attack.files)}")
    say(f"    wallet's secp256k1 public key anywhere in the copy: {attack.secp256k1_public_key_found}")
    for what, outcome in attack.attempts:
        say(f"    - {what}: {outcome}")
    control = hndl.owner_can_release(vault, owner, password) == keys["vault"]
    held = attack.recovered is None and not attack.secp256k1_public_key_found and control
    say(f"    control: the owner (ML-DSA-65 key + vault password) still releases the same key: {control}")
    say(f"    [{'HELD' if held else 'BROKEN'}] nothing recovered from the ML-KEM-768 / AES-256-GCM vault")
    report.scenarios.append(Scenario("HNDL: Quantum Vault (ML-KEM-768+AES-256)", "HELD" if held else "BROKEN", "HELD",
                                     "same attacker + oracle; Grover bound for AES",
                                     "no key; AES-256 keeps ~128-bit security under Grover",
                                     {"attempts": attack.attempts, "files": attack.files}))

    step("On-chain exposure (honest limitation): the vault's own wallet after it spends")
    exposure = hndl.onchain_exposure(keys["vault"], oracle)
    say(f"  address {exposure.address}")
    say(f"  before any spend: {exposure.before_spend}")
    say("  the vault signs a payment (built offline, never broadcast); its witness shows the public key:")
    say(f"    {exposure.witness_public_key}  (HASH160 matches the address: {exposure.pubkey_matches_address})")
    say(f"  [SIMULATED ORACLE: Shor ECDLP] on that key -> private key matches: {exposure.recovered_key_matches}")
    say(f"  attacker signs away the {exposure.change_at_risk:,}-sat change left at the same address: "
        f"signature valid: {exposure.theft_spend_signed}")
    exposed = exposure.recovered_key_matches and exposure.theft_spend_signed
    say(f"  [{'EXPOSED' if exposed else 'SAFE'}] coins left at a spent-from address are at risk once Q-day comes.")
    say("  The vault protects the key at rest; Bitcoin itself still verifies ECDSA on-chain.")
    say("  Mitigation: send change to a fresh address; full fix needs post-quantum signatures in Bitcoin.")
    report.scenarios.append(Scenario("On-chain: P2WPKH address before any spend", "SAFE", "SAFE",
                                     "only HASH160(pubkey) public; Grover ~2^80", exposure.before_spend))
    report.scenarios.append(Scenario("On-chain: P2WPKH change after a spend", "EXPOSED" if exposed else "SAFE", "EXPOSED",
                                     "SIMULATED ORACLE (real secp256k1 key)", "public key in witness",
                                     asdict(exposure)))
    report.charts["oracle_log"] = [asdict(c) for c in oracle.log]


# --- saving ---


def save_results(report: Report, directory: Path) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().astimezone().isoformat(timespec="seconds")
    payload = {
        "generated": stamp,
        "qvault_version": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "backend": report.backend,
        "qiskit_version": _qiskit_version(),
        "shots": report.shots,
        "seed": report.seed,
        "passed": len(report.scenarios) - report.failures,
        "total": len(report.scenarios),
        "scenarios": [{**asdict(s), "as_expected": s.as_expected} for s in report.scenarios],
        "resources": report.resources,
        "oracle_log": report.charts.get("oracle_log", []),
    }
    json_path = directory / "attack_results.json"
    json_path.write_text(json.dumps(payload, indent=2, default=_jsonable) + "\n", encoding="utf-8")
    md_path = directory / "attack_results.md"
    md_path.write_text(_markdown(payload), encoding="utf-8")
    paths = [json_path, md_path]
    try:
        paths += _charts(report, directory)
    except Exception as error:  # noqa: BLE001 - charts are a bonus; never fail the run for them
        print(f"(charts skipped: {error})", file=sys.stderr)
    return paths


def _jsonable(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (set, tuple)):
        return list(value)
    return str(value)


def _qiskit_version() -> str | None:
    try:
        import qiskit

        return qiskit.__version__
    except Exception:  # noqa: BLE001
        return None


def _markdown(p: dict) -> str:
    lines = [
        "# Quantum attack lab: results (Phase III)",
        "",
        f"Generated {p['generated']} with qvault {p['qvault_version']}, Python {p['python']}, "
        f"backend `{p['backend']}`" + (f" (Qiskit {p['qiskit_version']})" if p["qiskit_version"] else "")
        + f", {p['shots']} shots, seed {p['seed']}. Command: `python -m qvault attack --save results`.",
        "",
        f"**{p['passed']}/{p['total']} scenarios behaved as expected.**",
        "",
        "| Scenario | Result | Expected | How | Detail |",
        "|---|---|---|---|---|",
    ]
    for s in p["scenarios"]:
        lines.append(f"| {s['name']} | **{s['result']}** | {s['expected']} | {s['method']} | {s['detail']} |")
    if p["resources"]:
        lines += ["", "## Scale-up: published resource estimates", "",
                  "| Curve | Field bits | Logical qubits, 9n+2⌈log2 n⌉+10 [R17] | Classical BSGS ops | Other estimate |",
                  "|---|---|---|---|---|"]
        for r in p["resources"]["ecdlp"]:
            other = f"~{r['babbush_logical_qubits']:,} logical qubits, {r['babbush_toffoli_gates']:,} Toffoli [B26]" \
                if "babbush_logical_qubits" in r else (f"{r['simulated_qubits_this_demo']} qubits simulated here (lookup-table oracle)"
                                                        if "simulated_qubits_this_demo" in r else "")
            lines.append(f"| {r['curve']} | {r['field_bits']} | {r['roetteler_logical_qubits']:,} | "
                         f"2^{r['classical_bsgs_ops_log2']:g} | {other} |")
        lines += ["", "| Primitive | Quantum attack | Estimate | Status |", "|---|---|---|---|"]
        for r in p["resources"]["other"]:
            lines.append(f"| {r['primitive']} | {r['quantum_attack']} | {r['estimate']} | {r['status']} |")
        lines += [""] + [f"- [{k}] {v}" for k, v in p["resources"]["references"].items()]
    lines += [
        "",
        "## What is real and what is simulated",
        "",
        "- **Shor's algorithm (factoring 15, 21, 35; discrete log mod 23; ECDLP on y^2 = x^3 + 7 over F_43)** runs as a "
        "quantum circuit on a classical simulator (Qiskit Aer, or an exact numpy state vector). The classical "
        "post-processing (continued fractions, gcd, modular inverse) is real. The controlled oracles are "
        "permutation matrices built from public values, not gate-level reversible arithmetic.",
        "- **Real key sizes (secp256k1, RSA-2048)** are attacked through a SIMULATED ORACLE: the secret is escrowed "
        "at key generation and handed back only for the matching public key, standing in for Shor's algorithm. "
        "The decryption after that uses real cryptography code and no password.",
        "- **The Quantum Vault** is the real qvault code. Nothing is escrowed for ML-KEM, AES, SHA-256 or scrypt, "
        "because Shor's algorithm does not apply to them; Grover's bound is reported instead. That asymmetry is the "
        "current scientific consensus, not something this demo proves.",
        "- **On-chain**: the spend is built and signed offline and never broadcast.",
        "",
    ]
    return "\n".join(lines)


def _charts(report: Report, directory: Path) -> list[Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    paths = []
    # 1. logical qubits vs field size
    bits = list(range(6, 530, 2))
    fig, ax = plt.subplots(figsize=(8, 4.8), dpi=150)
    ax.plot(bits, [resources.roetteler_logical_qubits(n) for n in bits], color="#002060",
            label="Roetteler et al. 2017: 9n + 2⌈log₂n⌉ + 10")
    for name, field_bits, _ in resources.CURVES:
        q = resources.roetteler_logical_qubits(field_bits)
        ax.scatter([field_bits], [q], color="#002060", zorder=3)
        short = name.split(" (")[0] if not name.startswith("secp") else "secp256k1 / P-256"
        ax.annotate(f"{short}: {q:,}", (field_bits, q), textcoords="offset points", xytext=(6, -12), fontsize=8)
    ax.scatter([256], [resources.BABBUSH_SECP256K1_LOGICAL_QUBITS], color="#F2A900", marker="D", s=50, zorder=4,
               label="Babbush et al. 2026: ~1,200 for secp256k1")
    if report.charts.get("ecdlp_qubits"):
        ax.scatter([TOY_CURVE.p.bit_length()], [report.charts["ecdlp_qubits"]], color="#B42318", marker="*", s=120,
                   zorder=5, label=f"this demo (toy curve): {report.charts['ecdlp_qubits']} simulated qubits")
    ax.set_xlabel("prime field size n (bits)")
    ax.set_ylabel("logical qubits")
    ax.set_title("Logical qubits needed to break elliptic-curve keys with Shor's algorithm")
    ax.grid(alpha=0.3)
    ax.legend(fontsize=8, loc="upper left")
    fig.tight_layout()
    path = directory / "attack_qubits.png"
    fig.savefig(path)
    plt.close(fig)
    paths.append(path)

    # 2. Shor measurement histograms
    shor_data = report.charts.get("shor") or {}
    if shor_data:
        fig, axes = plt.subplots(len(shor_data), 1, figsize=(8, 2.4 * len(shor_data)), dpi=150)
        axes = axes if len(shor_data) > 1 else [axes]
        for ax, (N, info) in zip(axes, shor_data.items()):
            q = 1 << info["t"]
            exact = simulator.order_finding_distribution(info["base"], N, info["t"])
            ys = sorted(info["counts"])
            shots = sum(info["counts"].values())
            ax.bar(ys, [info["counts"][y] / shots for y in ys], width=q / 120, color="#002060", label="measured")
            peaks = [y for y in range(q) if exact[y] > 0.01]
            ax.scatter(peaks, exact[peaks], color="#F2A900", s=12, zorder=3, label="exact probability")
            ax.set_xlim(-q * 0.02, q * 1.02)
            ax.set_title(f"N = {N}, a = {info['base']}: peaks at multiples of 2^{info['t']}/r, r = {info['period']}",
                         fontsize=9)
            ax.set_ylabel("probability", fontsize=8)
            ax.legend(fontsize=7, loc="upper right")
        axes[-1].set_xlabel("counting-register outcome y")
        fig.suptitle(f"Shor period finding ({report.backend}, {report.shots} shots)", fontsize=10)
        fig.tight_layout()
        path = directory / "attack_shor_histogram.png"
        fig.savefig(path)
        plt.close(fig)
        paths.append(path)
    return paths
