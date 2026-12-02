"""Simulated quantum period finding: the quantum core of Shor's algorithm.

Two problems, two backends:

* Order finding (factoring): find r with a^r = 1 (mod N). A t-qubit counting
  register in uniform superposition controls U^(2^j) on a work register, where
  U|x> = |a*x mod N>; an inverse QFT and a measurement give y with y/2^t ~ s/r.
* Hidden period over Z_r x Z_r (discrete logs, including the elliptic-curve
  ECDLP): two registers a, b in uniform superposition over Z_r compute
  f(a, b) = a*G + b*Q into a work register; a Fourier transform over Z_r on both
  registers gives (c, d) with d = k*c (mod r), where Q = k*G. (Shor 1997, sec. 6;
  Proos and Zalka 2003 for elliptic curves.)

Backends:
  "qiskit"  builds the circuit in Qiskit and runs it on the Aer simulator.
  "numpy"   computes the exact output distribution of the same circuit as a
            state vector with numpy FFTs, then samples it. Used when Qiskit is
            not installed. Both give the same distribution (the tests check this).

The oracles (U^(2^j), "add 2^j*G") are built as permutation matrices from
classical group operations on the public values only: no secret and no period
is used to build them. A real quantum computer would need reversible arithmetic
circuits for them, which is what drives the qubit counts in resources.py.
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable

import numpy as np

BACKENDS = ("auto", "qiskit", "numpy")


def qiskit_available() -> bool:
    try:
        import qiskit  # noqa: F401
        import qiskit_aer  # noqa: F401
    except Exception:  # noqa: BLE001 - any import problem means "use the fallback"
        return False
    return True


def resolve_backend(backend: str) -> str:
    if backend not in BACKENDS:
        raise ValueError(f"backend must be one of {BACKENDS}")
    if backend == "auto":
        return "qiskit" if qiskit_available() else "numpy"
    if backend == "qiskit" and not qiskit_available():
        raise RuntimeError("Qiskit is not installed: pip install -r requirements-attack.txt (or use --backend numpy)")
    return backend


@dataclass
class Run:
    """One simulated quantum run: what was measured, and on what."""

    backend: str
    qubits: int
    shots: int
    counts: Counter = field(default_factory=Counter)  # outcome -> times measured
    note: str = ""


# --- order finding (factoring) ---


def order_finding_distribution(a: int, N: int, t: int) -> np.ndarray:
    """Exact probability of each counting-register outcome y in [0, 2^t)."""
    q = 1 << t
    values = np.array([pow(a, x, N) for x in range(q)])
    probs = np.zeros(q)
    for v in np.unique(values):
        indicator = (values == v).astype(complex)
        probs += np.abs(np.fft.fft(indicator) / q) ** 2
    return probs / probs.sum()


def order_finding(a: int, N: int, *, shots: int, seed: int, backend: str = "auto") -> Run:
    n = N.bit_length()
    t = 2 * n  # Shor's choice: q = 2^t >= N^2, enough precision for the continued fraction
    backend = resolve_backend(backend)
    if backend == "qiskit":
        try:
            counts = _qiskit_order_finding(a, N, t, shots, seed)
            return Run("qiskit-aer", t + n, shots, counts)
        except Exception as error:  # noqa: BLE001 - keep the demo running on any Qiskit/Aer problem
            note = f"Qiskit run failed ({type(error).__name__}: {error}); used the numpy state vector"
            return Run("numpy-statevector", t + n, shots, _sample(order_finding_distribution(a, N, t), shots, seed), note)
    return Run("numpy-statevector", t + n, shots, _sample(order_finding_distribution(a, N, t), shots, seed))


def _qiskit_order_finding(a: int, N: int, t: int, shots: int, seed: int) -> Counter:
    from qiskit import QuantumCircuit

    n = N.bit_length()
    qc = QuantumCircuit(t + n, t)
    count, work = list(range(t)), list(range(t, t + n))
    qc.h(count)
    qc.x(work[0])  # work register starts in |1>
    for j in range(t):
        m = pow(a, 1 << j, N)
        qc.append(_controlled_permutation(lambda x, m=m: (m * x) % N if x < N else x, n, f"x{m} mod {N}"), [count[j], *work])
    _inverse_qft(qc, count)
    qc.measure(count, list(range(t)))
    raw = _run_aer(qc, shots, seed)
    return Counter({int(key.replace(" ", ""), 2): value for key, value in raw.items()})


# --- hidden period over Z_r x Z_r (discrete log) ---


def two_register_distribution(f: Callable[[int, int], int], r: int) -> np.ndarray:
    """Exact probability of each outcome (c, d), as an r x r array, for f(a, b) on Z_r x Z_r."""
    table = np.array([[f(a, b) for b in range(r)] for a in range(r)])
    probs = np.zeros((r, r))
    for v in np.unique(table):
        indicator = (table == v).astype(complex)
        probs += np.abs(np.fft.fft2(indicator) / (r * r)) ** 2
    return probs / probs.sum()


def hidden_period(
    f: Callable[[int, int], int],
    r: int,
    *,
    start: int,
    step_g: Callable[[int, int], int],
    step_h: Callable[[int, int], int],
    work_values: int,
    shots: int,
    seed: int,
    backend: str = "auto",
) -> Run:
    """Run the two-register period finding.

    f(a, b)        group element id of a*G + b*Q (used by the numpy backend)
    start          id of the identity element, where the work register starts
    step_g(j, x)   id of x + 2^j * G   (the oracle controlled by a's j-th qubit)
    step_h(j, x)   id of x + 2^j * Q   (controlled by b's j-th qubit)
    work_values    number of possible ids (sets the work register's size)
    """
    t = max(1, math.ceil(math.log2(r)))
    w = max(1, math.ceil(math.log2(work_values)))
    qubits = 2 * t + w
    backend = resolve_backend(backend)
    if backend == "qiskit":
        try:
            counts = _qiskit_hidden_period(r, t, w, start, step_g, step_h, shots, seed)
            return Run("qiskit-aer", qubits, shots, counts)
        except Exception as error:  # noqa: BLE001
            note = f"Qiskit run failed ({type(error).__name__}: {error}); used the numpy state vector"
            return Run("numpy-statevector", qubits, shots, _sample_2d(two_register_distribution(f, r), shots, seed), note)
    return Run("numpy-statevector", qubits, shots, _sample_2d(two_register_distribution(f, r), shots, seed))


def _qiskit_hidden_period(r, t, w, start, step_g, step_h, shots, seed) -> Counter:
    from qiskit import QuantumCircuit
    from qiskit.circuit.library import UnitaryGate

    qc = QuantumCircuit(2 * t + w, 2 * t)
    A, B, W = list(range(t)), list(range(t, 2 * t)), list(range(2 * t, 2 * t + w))
    uniform = np.zeros(1 << t)
    uniform[:r] = 1 / math.sqrt(r)
    qc.initialize(np.kron(uniform, uniform), A + B)  # uniform over Z_r on a and on b (b is the high half)
    for bit in range(w):
        if start >> bit & 1:
            qc.x(W[bit])
    size = 1 << w
    for j in range(t):
        qc.append(_controlled_permutation(lambda x, j=j: step_g(j, x) if x < size else x, w, f"+2^{j}G"), [A[j], *W])
        qc.append(_controlled_permutation(lambda x, j=j: step_h(j, x) if x < size else x, w, f"+2^{j}Q"), [B[j], *W])
    dft = np.eye(1 << t, dtype=complex)
    k = np.arange(r)
    dft[:r, :r] = np.exp(2j * np.pi * np.outer(k, k) / r) / math.sqrt(r)  # Fourier transform over Z_r
    qc.append(UnitaryGate(dft, label=f"QFT_Z{r}"), A)
    qc.append(UnitaryGate(dft, label=f"QFT_Z{r}"), B)
    qc.measure(A + B, list(range(2 * t)))
    raw = _run_aer(qc, shots, seed)
    mask = (1 << t) - 1
    counts = Counter()
    for key, value in raw.items():
        outcome = int(key.replace(" ", ""), 2)
        counts[(outcome & mask, outcome >> t)] += value
    return counts


# --- circuit pieces ---


def _controlled_permutation(func, n: int, label: str):
    """UnitaryGate on (control, n work qubits): |1>|x> -> |1>|func(x)>, |0>|x> unchanged.

    Qiskit is little-endian, so basis index = control + 2 * x.
    """
    from qiskit.circuit.library import UnitaryGate

    size = 1 << n
    image = [func(x) for x in range(size)]
    if sorted(image) != list(range(size)):
        raise ValueError(f"{label} is not a permutation")
    matrix = np.zeros((2 * size, 2 * size))
    for x in range(size):
        matrix[2 * x, 2 * x] = 1
        matrix[1 + 2 * image[x], 1 + 2 * x] = 1
    return UnitaryGate(matrix, label=f"c-{label}")


def _inverse_qft(qc, qubits):
    n = len(qubits)
    for i in range(n // 2):
        qc.swap(qubits[i], qubits[n - 1 - i])
    for j in range(n):
        for m in range(j):
            qc.cp(-math.pi / (1 << (j - m)), qubits[m], qubits[j])
        qc.h(qubits[j])


def _run_aer(qc, shots: int, seed: int) -> dict:
    from qiskit import transpile
    from qiskit_aer import AerSimulator

    simulator = AerSimulator(method="statevector", seed_simulator=seed)
    return simulator.run(transpile(qc, simulator), shots=shots).result().get_counts()


def _sample(probs: np.ndarray, shots: int, seed: int) -> Counter:
    rng = np.random.default_rng(seed)
    return Counter(int(y) for y in rng.choice(len(probs), size=shots, p=probs))


def _sample_2d(probs: np.ndarray, shots: int, seed: int) -> Counter:
    r = probs.shape[0]
    flat = _sample(probs.reshape(-1), shots, seed)
    return Counter({divmod(index, r): value for index, value in flat.items()})
