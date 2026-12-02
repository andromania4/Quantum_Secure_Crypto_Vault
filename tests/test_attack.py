"""Phase III quantum attack lab: Shor's algorithm, the toy ECDSA break, and harvest-now-decrypt-later."""

import json
import random

import pytest

from qvault.attack import hndl, resources, shor, simulator
from qvault.attack.mathutil import (
    INFINITY,
    TOY_CURVE,
    ToyECDSA,
    baby_step_giant_step,
    multiplicative_order,
    period_candidates,
    toy_generator,
)
from qvault.attack.runner import run_attack
from qvault.cli import main
from qvault.wallet import generate_wallet_key, public_key_compressed

needs_qiskit = pytest.mark.skipif(not simulator.qiskit_available(), reason="Qiskit / Qiskit Aer not installed")
G = toy_generator()
N_POINTS = TOY_CURVE.order(G)


# --- the toy curve ---


def test_toy_curve_has_prime_order_like_secp256k1():
    points = TOY_CURVE.points()
    assert len(points) == N_POINTS == 31
    assert all(TOY_CURVE.contains(p) for p in points)
    assert TOY_CURVE.mul(N_POINTS, G) is INFINITY
    assert TOY_CURVE.add(G, TOY_CURVE.neg(G)) is INFINITY
    assert TOY_CURVE.mul(5, G) == TOY_CURVE.add(TOY_CURVE.mul(2, G), TOY_CURVE.mul(3, G))


def test_toy_ecdsa_signs_and_rejects_a_changed_message():
    scheme, rng = ToyECDSA(TOY_CURVE, G, N_POINTS), random.Random(1)
    Q = scheme.public_key(9)
    sig = scheme.sign(9, b"hello", rng)
    assert scheme.verify(Q, b"hello", sig)
    assert not scheme.verify(scheme.public_key(10), b"hello", sig)


@pytest.mark.parametrize("d", [1, 2, 12, 30])
def test_baby_step_giant_step_finds_the_key(d):
    found, ops = baby_step_giant_step(TOY_CURVE, G, TOY_CURVE.mul(d, G), N_POINTS)
    assert found == d and ops <= 2 * 6


def test_continued_fraction_recovers_the_period():
    assert 4 in period_candidates(64, 256, 15)  # 64/256 = 1/4
    assert period_candidates(0, 256, 15) == []


# --- Shor, on the exact numpy state vector (always available) ---


@pytest.mark.parametrize("N, factors", [(15, (3, 5)), (21, (3, 7)), (35, (5, 7))])
def test_shor_factors_small_numbers(N, factors):
    result = shor.factor(N, shots=256, seed=7, backend="numpy")
    assert result.success and result.factors == factors
    assert result.period == multiplicative_order(result.base, N)
    assert result.qubits == 3 * N.bit_length()


def test_shor_rejects_even_or_tiny_n():
    with pytest.raises(ValueError):
        shor.factor(14, backend="numpy")


def test_order_finding_distribution_peaks_at_multiples_of_q_over_r():
    probs = simulator.order_finding_distribution(7, 15, 8)  # order of 7 mod 15 is 4
    assert probs.sum() == pytest.approx(1)
    assert sorted(probs.argsort()[-4:]) == [0, 64, 128, 192]
    assert probs[[0, 64, 128, 192]].sum() == pytest.approx(1)


def test_shor_discrete_log_mod_p():
    result = shor.discrete_log_mod_p(5, pow(5, 13, 23), 23, shots=256, seed=3, backend="numpy")
    assert result.secret == 13 and result.order == 22


@pytest.mark.parametrize("d", [1, 7, 19, 30])
def test_shor_ecdlp_recovers_the_toy_private_key(d):
    result = shor.ecdlp(TOY_CURVE, G, TOY_CURVE.mul(d, G), N_POINTS, shots=128, seed=d, backend="numpy")
    assert result.secret == d
    assert result.useful_shots > 100  # n is prime, so almost every shot alone gives the key


def test_every_measured_pair_satisfies_d_equals_k_times_c():
    d = 11
    probs = simulator.two_register_distribution(
        lambda a, b: hash(TOY_CURVE.add(TOY_CURVE.mul(a, G), TOY_CURVE.mul(b, TOY_CURVE.mul(d, G)))), N_POINTS)
    support = {(c, e) for c in range(N_POINTS) for e in range(N_POINTS) if probs[c, e] > 1e-9}
    assert support == {(c, d * c % N_POINTS) for c in range(N_POINTS)}


# --- backend selection and fallback ---


def test_auto_backend_falls_back_to_numpy_without_qiskit(monkeypatch):
    monkeypatch.setattr(simulator, "qiskit_available", lambda: False)
    assert simulator.resolve_backend("auto") == "numpy"
    with pytest.raises(RuntimeError, match="Qiskit is not installed"):
        simulator.resolve_backend("qiskit")


def test_a_failing_qiskit_run_falls_back_to_the_state_vector(monkeypatch):
    monkeypatch.setattr(simulator, "resolve_backend", lambda backend: "qiskit")

    def broken(*args):
        raise RuntimeError("simulator crashed")

    monkeypatch.setattr(simulator, "_qiskit_order_finding", broken)
    result = shor.factor(15, shots=128, seed=1, backend="qiskit")
    assert result.success and result.backend == "numpy-statevector"
    assert "simulator crashed" in result.notes[0]


@needs_qiskit
def test_qiskit_circuit_matches_the_exact_distribution():
    run = simulator.order_finding(2, 21, shots=4096, seed=5, backend="qiskit")
    assert run.backend == "qiskit-aer"
    exact = simulator.order_finding_distribution(2, 21, 10)
    for y, n in run.counts.items():
        assert exact[y] > 1e-6  # nothing measured outside the exact support
    assert run.counts[0] / 4096 == pytest.approx(exact[0], abs=0.03)


@needs_qiskit
def test_qiskit_runs_shor_ecdlp():
    result = shor.ecdlp(TOY_CURVE, G, TOY_CURVE.mul(23, G), N_POINTS, shots=128, seed=2, backend="qiskit")
    assert result.backend == "qiskit-aer" and result.secret == 23 and result.qubits == 15


# --- resource estimates come only from the cited formulas ---


def test_roetteler_formula_matches_the_published_table():
    assert resources.roetteler_logical_qubits(256) == 2330
    assert resources.roetteler_logical_qubits(384) == 3484
    assert resources.roetteler_logical_qubits(521) == 4719
    row = next(r for r in resources.ecdlp_table() if r["curve"].startswith("secp256k1"))
    assert row["babbush_logical_qubits"] == 1200 and row["classical_bsgs_ops_log2"] == 128


# --- harvest now, decrypt later ---


@pytest.fixture
def oracle():
    return hndl.QuantumOracle(backend="numpy", shots=128, seed=1)


def test_classical_ecies_wallet_falls_on_q_day(tmp_path, oracle):
    key = generate_wallet_key()
    hndl.create_ecies_wallet(tmp_path / "w.json", key, "pw", oracle)
    assert hndl.crack_ecies_wallet(tmp_path / "w.json", oracle) == key
    assert "SIMULATED ORACLE" in oracle.log[-1].method


def test_classical_rsa_wallet_falls_on_q_day(tmp_path, oracle):
    key = generate_wallet_key()
    hndl.create_rsa_wallet(tmp_path / "w.json", key, "pw", oracle)
    assert hndl.crack_rsa_wallet(tmp_path / "w.json", oracle) == key


def test_oracle_cannot_break_what_it_was_not_given(oracle):
    other = generate_wallet_key()
    with pytest.raises(hndl.NotBreakable):
        oracle.ecdlp_secp256k1(public_key_compressed(other))
    with pytest.raises(hndl.NotBreakable, match="Module-LWE"):
        oracle.attack_lattice("ML-KEM-768")


def test_toy_wallets_are_really_broken_by_simulated_shor(oracle):
    key = bytes(range(32))
    assert hndl.crack_toy_ecies(hndl.toy_ecies(key, random.Random(4)), oracle) == key
    assert hndl.crack_toy_rsa(hndl.toy_rsa(17), oracle) == 17
    assert "Shor" in oracle.log[-1].method


def test_quantum_vault_copy_yields_nothing(tmp_path, oracle):
    key = generate_wallet_key()
    vault, owner = hndl.make_vault(tmp_path, "vault-pw", key)
    copy = hndl.harvest([tmp_path / "vault"], tmp_path / "attacker")[0]
    attack = hndl.attack_pqc_vault(copy, public_key_compressed(key), oracle)
    assert attack.recovered is None
    assert not attack.secp256k1_public_key_found
    assert any("tag check failed" in outcome for _, outcome in attack.attempts)
    assert hndl.owner_can_release(vault, owner, "vault-pw") == key  # the copy really held the key


def test_spending_exposes_the_public_key_on_chain(oracle):
    key = generate_wallet_key()
    exposure = hndl.onchain_exposure(key, oracle)
    assert exposure.witness_public_key == public_key_compressed(key).hex()
    assert exposure.pubkey_matches_address and exposure.recovered_key_matches and exposure.theft_spend_signed
    assert "safe" in exposure.before_spend


# --- the whole lab and the command line ---


def test_full_lab_behaves_as_expected_and_saves_results(tmp_path, capsys):
    report = run_attack(backend="numpy", shots=256, seed=11, save=tmp_path)
    out = capsys.readouterr().out
    assert report.failures == 0
    assert "PQC vault (ML-KEM-768 + AES-256-GCM): HELD" in out
    assert "classical ECDSA / ECDH / RSA path: BROKEN, key recovered" in out
    data = json.loads((tmp_path / "attack_results.json").read_text(encoding="utf-8"))
    assert data["passed"] == data["total"] == 13
    assert (tmp_path / "attack_results.md").read_text(encoding="utf-8").startswith("# Quantum attack lab")
    assert (tmp_path / "attack_qubits.png").stat().st_size > 10_000
    assert (tmp_path / "attack_shor_histogram.png").stat().st_size > 10_000


def test_cli_attack_section(capsys):
    assert main(["attack", "shor", "--backend", "numpy", "--shots", "128"]) == 0
    out = capsys.readouterr().out
    assert "[FACTORED] 35 = 5 x 7" in out and "HNDL" not in out


def test_cli_attack_without_qiskit_is_a_clean_error(monkeypatch, capsys):
    monkeypatch.setattr(simulator, "qiskit_available", lambda: False)
    assert main(["attack", "ecdlp", "--backend", "qiskit"]) == 1
    assert "Qiskit is not installed" in capsys.readouterr().err
