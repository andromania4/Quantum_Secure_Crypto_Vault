"""How far the toy demo is from a real attack: published resource estimates only.

Every number here is either computed from a formula in a cited paper or quoted
from that paper. Nothing is extrapolated.

[R17] M. Roetteler, M. Naehrig, K. M. Svore, K. Lauter, "Quantum resource estimates
      for computing elliptic curve discrete logarithms", ASIACRYPT 2017: an ECDLP over an
      n-bit prime field needs at most 9n + 2*ceil(log2 n) + 10 logical qubits.
[B26] R. Babbush et al., "Securing elliptic curve cryptocurrencies against quantum
      vulnerabilities: Resource estimates and mitigations", PRX Quantum 7, 031001 (2026):
      about 1,200 logical qubits and 90 million Toffoli gates for secp256k1.
[GE21] C. Gidney, M. Ekera, "How to factor 2048 bit RSA integers in 8 hours using
      20 million noisy qubits", Quantum 5, 433 (2021).
[G96] L. K. Grover, STOC 1996: searching 2^k possibilities takes about 2^(k/2) steps.
"""

from __future__ import annotations

import math

from .mathutil import TOY_CURVE

REFERENCES = {
    "R17": "Roetteler, Naehrig, Svore, Lauter, ASIACRYPT 2017 (LNCS 10625)",
    "B26": "Babbush et al., PRX Quantum 7, 031001 (2026)",
    "GE21": "Gidney and Ekera, Quantum 5, 433 (2021)",
    "G96": "Grover, STOC 1996",
}

BABBUSH_SECP256K1_LOGICAL_QUBITS = 1_200  # "about 1,200" [B26]
BABBUSH_SECP256K1_TOFFOLI = 90_000_000  # "90 million" [B26]
GIDNEY_EKERA_RSA2048_NOISY_QUBITS = 20_000_000  # [GE21]
GIDNEY_EKERA_RSA2048_HOURS = 8  # [GE21]


def roetteler_logical_qubits(n: int) -> int:
    """Upper bound on logical qubits for an ECDLP over an n-bit prime field [R17]."""
    return 9 * n + 2 * math.ceil(math.log2(n)) + 10


CURVES = [
    # (name, field size in bits, group order in bits)
    (f"toy curve ({TOY_CURVE.name})", TOY_CURVE.p.bit_length(), 5),
    ("NIST P-192", 192, 192),
    ("NIST P-224", 224, 224),
    ("secp256k1 (Bitcoin) / NIST P-256", 256, 256),
    ("NIST P-384", 384, 384),
    ("NIST P-521", 521, 521),
]


def ecdlp_table(simulated_qubits: int | None = None) -> list[dict]:
    rows = []
    for name, field_bits, order_bits in CURVES:
        row = {
            "curve": name,
            "field_bits": field_bits,
            "roetteler_logical_qubits": roetteler_logical_qubits(field_bits),
            "classical_bsgs_ops_log2": order_bits / 2,  # baby-step giant-step: about sqrt(order) group operations
        }
        if name.startswith("toy") and simulated_qubits:
            row["simulated_qubits_this_demo"] = simulated_qubits
        if name.startswith("secp256k1"):
            row["babbush_logical_qubits"] = BABBUSH_SECP256K1_LOGICAL_QUBITS
            row["babbush_toffoli_gates"] = BABBUSH_SECP256K1_TOFFOLI
        rows.append(row)
    return rows


def other_primitives() -> list[dict]:
    return [
        {"primitive": "RSA-2048 (factoring)", "quantum_attack": "Shor",
         "estimate": f"{GIDNEY_EKERA_RSA2048_NOISY_QUBITS:,} noisy physical qubits, about {GIDNEY_EKERA_RSA2048_HOURS} hours [GE21]",
         "status": "broken by a large enough quantum computer"},
        {"primitive": "AES-256-GCM (wallet key encryption)", "quantum_attack": "Grover key search",
         "estimate": "about 2^128 sequential AES evaluations (256/2) [G96]", "status": "holds"},
        {"primitive": "SHA-256 fingerprint / HASH160 address", "quantum_attack": "Grover preimage search",
         "estimate": "about 2^128 (SHA-256) / 2^80 (160-bit HASH160) evaluations [G96]", "status": "holds"},
        {"primitive": "ML-KEM-768 (FIPS 203)", "quantum_attack": "none known that is efficient; Shor does not apply",
         "estimate": "NIST security category 3 (FIPS 203)", "status": "holds"},
        {"primitive": "ML-DSA-65 (FIPS 204)", "quantum_attack": "none known that is efficient; Shor does not apply",
         "estimate": "NIST security category 3 (FIPS 204)", "status": "holds"},
    ]
