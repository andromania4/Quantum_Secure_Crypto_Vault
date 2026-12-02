"""Number theory and a toy elliptic curve for the attack lab.

Everything here is classical and exact. The toy curve uses the same equation
as Bitcoin's secp256k1, y^2 = x^3 + 7, but over a tiny prime field, so a
simulated quantum computer can actually run Shor's algorithm against it.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from fractions import Fraction


def modinv(a: int, m: int) -> int:
    return pow(a, -1, m)


def multiplicative_order(a: int, n: int) -> int:
    """Brute-force order of a mod n. Used only to check answers, never by the quantum path."""
    if math.gcd(a, n) != 1:
        raise ValueError("a and n must be coprime")
    x, r = a % n, 1
    while x != 1:
        x, r = (x * a) % n, r + 1
    return r


def period_candidates(y: int, q: int, limit: int) -> list[int]:
    """Continued-fraction step of Shor's algorithm: y/q ~ s/r, so the denominator is r or a divisor of it.

    Returns the denominator and its small multiples (up to `limit`), the standard way of recovering r
    when s and r share a factor.
    """
    if y == 0:
        return []
    r0 = Fraction(y, q).limit_denominator(limit).denominator
    return [k * r0 for k in range(1, limit // r0 + 1)] if r0 > 1 else []


def is_prime(n: int) -> bool:
    return n > 1 and all(n % d for d in range(2, math.isqrt(n) + 1))


# --- toy elliptic curve ---

INFINITY = None  # the point at infinity (the group's identity)


@dataclass(frozen=True)
class Curve:
    """Short Weierstrass curve y^2 = x^3 + a*x + b over F_p, with points as (x, y) tuples or INFINITY."""

    p: int
    a: int
    b: int
    name: str = ""

    def contains(self, point) -> bool:
        if point is INFINITY:
            return True
        x, y = point
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def points(self) -> list:
        """Every point, INFINITY first. Fine for a toy field; impossible for a real one."""
        roots: dict[int, list[int]] = {}
        for y in range(self.p):
            roots.setdefault(y * y % self.p, []).append(y)
        out = [INFINITY]
        for x in range(self.p):
            for y in roots.get((x * x * x + self.a * x + self.b) % self.p, []):
                out.append((x, y))
        return out

    def neg(self, point):
        return INFINITY if point is INFINITY else (point[0], (-point[1]) % self.p)

    def add(self, P, Q):
        if P is INFINITY:
            return Q
        if Q is INFINITY:
            return P
        (x1, y1), (x2, y2) = P, Q
        p = self.p
        if x1 == x2 and (y1 + y2) % p == 0:
            return INFINITY
        if P == Q:
            lam = (3 * x1 * x1 + self.a) * modinv(2 * y1, p) % p
        else:
            lam = (y2 - y1) * modinv(x2 - x1, p) % p
        x3 = (lam * lam - x1 - x2) % p
        return (x3, (lam * (x1 - x3) - y1) % p)

    def mul(self, k: int, P):
        result, addend = INFINITY, P
        if k < 0:
            k, addend = -k, self.neg(P)
        while k:
            if k & 1:
                result = self.add(result, addend)
            addend = self.add(addend, addend)
            k >>= 1
        return result

    def order(self, P) -> int:
        """Order of P by walking the group. Toy fields only."""
        k, Q = 1, P
        while Q is not INFINITY:
            Q, k = self.add(Q, P), k + 1
        return k


# The toy curve used throughout: secp256k1's equation over F_43. It has 31 points
# (a prime), so every point except infinity generates the whole group, as on secp256k1.
TOY_CURVE = Curve(43, 0, 7, "y^2 = x^3 + 7 over F_43")


def toy_generator(curve: Curve = TOY_CURVE):
    """The first affine point (smallest x, then y): a fixed, public base point G."""
    return curve.points()[1]


def hash_to_int(message: bytes, n: int) -> int:
    return int.from_bytes(hashlib.sha256(message).digest(), "big") % n


def baby_step_giant_step(curve: Curve, G, Q, n: int) -> tuple[int, int]:
    """Classical ECDLP baseline: find d with d*G = Q in about 2*sqrt(n) group operations.

    Returns (d, group operations used). Its cost grows as sqrt(n), so for secp256k1
    (n ~ 2^256) it needs about 2^128 operations: secure classically.
    """
    m = math.isqrt(n - 1) + 1
    table, point, ops = {}, INFINITY, 0
    for j in range(m):
        table.setdefault(point, j)
        point, ops = curve.add(point, G), ops + 1
    step = curve.neg(curve.mul(m, G))
    gamma = Q
    for i in range(m):
        if gamma in table:
            return (i * m + table[gamma]) % n, ops
        gamma, ops = curve.add(gamma, step), ops + 1
    raise ValueError("Q is not a multiple of G")


# --- toy ECDSA over the toy curve ---


@dataclass(frozen=True)
class ToyECDSA:
    curve: Curve
    G: tuple
    n: int

    def public_key(self, d: int):
        return self.curve.mul(d, self.G)

    def sign(self, d: int, message: bytes, rng) -> tuple[int, int]:
        z = hash_to_int(message, self.n)
        while True:
            k = rng.randrange(1, self.n)
            R = self.curve.mul(k, self.G)
            r = R[0] % self.n
            s = modinv(k, self.n) * (z + r * d) % self.n
            if r and s:
                return r, s

    def verify(self, Q, message: bytes, signature: tuple[int, int]) -> bool:
        r, s = signature
        if not (0 < r < self.n and 0 < s < self.n):
            return False
        z = hash_to_int(message, self.n)
        w = modinv(s, self.n)
        X = self.curve.add(self.curve.mul(z * w % self.n, self.G), self.curve.mul(r * w % self.n, Q))
        return X is not INFINITY and X[0] % self.n == r
