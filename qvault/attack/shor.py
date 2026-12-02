"""Shor's algorithm on toy sizes: factoring, discrete logs mod p, and the elliptic-curve ECDLP.

The quantum step (period finding) is simulated in simulator.py; everything
around it (choosing a base, continued fractions, gcds, modular inverses) is the
classical post-processing from Shor's paper, run for real.
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field

from . import simulator
from .mathutil import INFINITY, Curve, modinv, period_candidates


@dataclass
class FactorResult:
    N: int
    factors: tuple[int, int] | None
    base: int | None
    period: int | None
    backend: str
    qubits: int
    shots: int
    shots_giving_period: int  # shots whose continued fraction alone gave the true period
    counts: Counter = field(default_factory=Counter)
    attempts: list = field(default_factory=list)  # (base, outcome) for each base tried
    notes: list = field(default_factory=list)

    @property
    def success(self) -> bool:
        return self.factors is not None


def factor(N: int, *, shots: int = 1024, seed: int = 2026, backend: str = "auto", max_bases: int = 8) -> FactorResult:
    """Factor an odd composite N (not a prime power) with Shor's algorithm.

    Bases a = 2, 3, 4, ... are tried in order. A base sharing a factor with N would
    factor it classically by luck; it is skipped so that every factor shown comes from
    the quantum period. For each base the period r of a^x mod N is read from the
    measurements; if r is even and a^(r/2) != -1 (mod N), gcd(a^(r/2) +- 1, N) are factors.
    """
    if N < 15 or N % 2 == 0:
        raise ValueError("N must be an odd composite of at least 15")
    result = FactorResult(N, None, None, None, "", 0, shots, 0)
    tried = 0
    for a in range(2, N):
        if tried >= max_bases:
            break
        if math.gcd(a, N) != 1:
            continue  # would be a classical lucky gcd; skip it to keep the demo honest
        tried += 1
        run = simulator.order_finding(a, N, shots=shots, seed=seed + a, backend=backend)
        if run.note:
            result.notes.append(run.note)
        t = 2 * N.bit_length()
        period = _period_from_counts(run.counts, 1 << t, a, N)
        result.backend, result.qubits, result.counts, result.base, result.period = run.backend, run.qubits, run.counts, a, period
        if period is None:
            result.attempts.append((a, "no period found in the measurements"))
            continue
        result.shots_giving_period = sum(
            n for y, n in run.counts.items() if (c := period_candidates(y, 1 << t, N)) and c[0] == period
        )
        if period % 2:
            result.attempts.append((a, f"period {period} is odd; next base"))
            continue
        half = pow(a, period // 2, N)
        if half == N - 1:
            result.attempts.append((a, f"a^(r/2) = -1 mod {N}; next base"))
            continue
        p, q = math.gcd(half - 1, N), math.gcd(half + 1, N)
        if 1 < p < N and p * (N // p) == N:
            result.factors = tuple(sorted((p, N // p)))
            result.attempts.append((a, f"period {period}: gcd({a}^{period // 2} - 1, {N}) = {p}, gcd(+1) = {q}"))
            return result
        result.attempts.append((a, f"period {period} gave only trivial factors"))
    return result


def _period_from_counts(counts: Counter, q: int, a: int, N: int) -> int | None:
    """Smallest r that some measurement's continued fraction suggests and that checks out: a^r = 1 mod N."""
    found = None
    for y in counts:
        for r in period_candidates(y, q, N):
            if pow(a, r, N) == 1:
                found = r if found is None else min(found, r)
                break
    return found


# --- discrete logarithms ---


@dataclass
class DlogResult:
    problem: str
    order: int  # r, the order of the base G (public)
    secret: int | None  # the recovered k with Q = k*G
    backend: str
    qubits: int
    shots: int
    useful_shots: int  # shots with c invertible mod r, each of which alone gives k
    counts: Counter = field(default_factory=Counter)
    notes: list = field(default_factory=list)

    @property
    def success(self) -> bool:
        return self.secret is not None


def _solve_from_pairs(counts: Counter, r: int, check) -> tuple[int | None, int]:
    """Each measured (c, d) satisfies d = k*c (mod r); when gcd(c, r) = 1, k = d * c^-1 (mod r)."""
    votes, useful = Counter(), 0
    for (c, d), n in counts.items():
        if math.gcd(c, r) == 1:
            useful += n
            votes[d * modinv(c, r) % r] += n
    for k, _ in votes.most_common():
        if check(k):
            return k, useful
    return None, useful


def discrete_log_mod_p(g: int, h: int, p: int, *, shots: int = 1024, seed: int = 2026, backend: str = "auto") -> DlogResult:
    """Find k with g^k = h (mod p) by Shor's two-register algorithm (the order of g is public)."""
    r = 1
    x = g % p
    while x != 1:  # the order of g; for a primitive root it is p - 1, which is public
        x, r = x * g % p, r + 1
    run = simulator.hidden_period(
        lambda a, b: pow(g, a, p) * pow(h, b, p) % p,
        r,
        start=1,
        step_g=lambda j, x: x * pow(g, 1 << j, p) % p if 0 < x < p else x,
        step_h=lambda j, x: x * pow(h, 1 << j, p) % p if 0 < x < p else x,
        work_values=p,
        shots=shots,
        seed=seed,
        backend=backend,
    )
    k, useful = _solve_from_pairs(run.counts, r, lambda k: pow(g, k, p) == h % p)
    return DlogResult(f"{g}^k = {h} (mod {p})", r, k, run.backend, run.qubits, shots, useful, run.counts,
                      [run.note] if run.note else [])


def ecdlp(curve: Curve, G, Q, n: int, *, shots: int = 1024, seed: int = 2026, backend: str = "auto") -> DlogResult:
    """Find the private key k with Q = k*G on a toy curve, by Shor's algorithm for elliptic curves.

    The work register holds a curve point (as its index in the list of points). The oracles
    "add 2^j * G" and "add 2^j * Q" use only point addition and the public points G and Q.
    """
    points = curve.points()
    index = {point: i for i, point in enumerate(points)}
    multiples_g = [curve.mul(1 << j, G) for j in range(n.bit_length() + 1)]
    multiples_q = [curve.mul(1 << j, Q) for j in range(n.bit_length() + 1)]
    run = simulator.hidden_period(
        lambda a, b: index[curve.add(curve.mul(a, G), curve.mul(b, Q))],
        n,
        start=index[INFINITY],
        step_g=lambda j, x: index[curve.add(points[x], multiples_g[j])] if x < len(points) else x,
        step_h=lambda j, x: index[curve.add(points[x], multiples_q[j])] if x < len(points) else x,
        work_values=len(points),
        shots=shots,
        seed=seed,
        backend=backend,
    )
    k, useful = _solve_from_pairs(run.counts, n, lambda k: curve.mul(k, G) == Q)
    return DlogResult(f"Q = k*G on {curve.name}", n, k, run.backend, run.qubits, shots, useful, run.counts,
                      [run.note] if run.note else [])
