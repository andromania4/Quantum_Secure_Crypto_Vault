# Quantum attack lab: results (Phase III)

Generated 2026-12-01T22:48:28+05:30 with qvault 0.4.0, Python 3.12.16, backend `qiskit-aer` (Qiskit 2.6.2), 1024 shots, seed 2026. Command: `python -m qvault attack --save results`.

**13/13 scenarios behaved as expected.**

| Scenario | Result | Expected | How | Detail |
|---|---|---|---|---|
| Shor factoring N=15 | **FACTORED** | FACTORED | simulated quantum circuit (qiskit-aer, 12 qubits) | 15 = 3 x 5, base 2, period 4 |
| Shor factoring N=21 | **FACTORED** | FACTORED | simulated quantum circuit (qiskit-aer, 15 qubits) | 21 = 3 x 7, base 2, period 6 |
| Shor factoring N=35 | **FACTORED** | FACTORED | simulated quantum circuit (qiskit-aer, 18 qubits) | 35 = 5 x 7, base 2, period 12 |
| Shor discrete log mod 23 | **SOLVED** | SOLVED | simulated quantum circuit (qiskit-aer, 15 qubits) | k = 5 |
| Toy ECDSA (y^2=x^3+7 / F_43): Shor ECDLP | **BROKEN** | BROKEN | simulated quantum circuit (qiskit-aer, 15 qubits) | key recovered, forged signature verifies |
| Toy ECDSA: classical baby-step giant-step | **BROKEN** | BROKEN | classical (toy size only) | 8 group operations here; ~2^128 for secp256k1 |
| HNDL: classical ECIES secp256k1 wallet | **BROKEN** | BROKEN | SIMULATED ORACLE for Shor ECDLP (real size) | wallet key recovered |
| HNDL: classical RSA-2048 wrapped wallet | **BROKEN** | BROKEN | SIMULATED ORACLE for Shor factoring (real size) | wallet key recovered |
| HNDL: toy ECIES wallet (F_43) | **BROKEN** | BROKEN | simulated quantum circuit (Shor ECDLP) | wallet key recovered |
| HNDL: toy RSA wallet (N=35) | **BROKEN** | BROKEN | simulated quantum circuit (Shor factoring) | wrapped key recovered |
| HNDL: Quantum Vault (ML-KEM-768+AES-256) | **HELD** | HELD | same attacker + oracle; Grover bound for AES | no key; AES-256 keeps ~128-bit security under Grover |
| On-chain: P2WPKH address before any spend | **SAFE** | SAFE | only HASH160(pubkey) public; Grover ~2^80 | safe: the address is HASH160(public key); Shor needs the key itself, Grover preimage ~2^80 |
| On-chain: P2WPKH change after a spend | **EXPOSED** | EXPOSED | SIMULATED ORACLE (real secp256k1 key) | public key in witness |

## Scale-up: published resource estimates

| Curve | Field bits | Logical qubits, 9n+2⌈log2 n⌉+10 [R17] | Classical BSGS ops | Other estimate |
|---|---|---|---|---|
| toy curve (y^2 = x^3 + 7 over F_43) | 6 | 70 | 2^2.5 | 15 qubits simulated here (lookup-table oracle) |
| NIST P-192 | 192 | 1,754 | 2^96 |  |
| NIST P-224 | 224 | 2,042 | 2^112 |  |
| secp256k1 (Bitcoin) / NIST P-256 | 256 | 2,330 | 2^128 | ~1,200 logical qubits, 90,000,000 Toffoli [B26] |
| NIST P-384 | 384 | 3,484 | 2^192 |  |
| NIST P-521 | 521 | 4,719 | 2^260.5 |  |

| Primitive | Quantum attack | Estimate | Status |
|---|---|---|---|
| RSA-2048 (factoring) | Shor | 20,000,000 noisy physical qubits, about 8 hours [GE21] | broken by a large enough quantum computer |
| AES-256-GCM (wallet key encryption) | Grover key search | about 2^128 sequential AES evaluations (256/2) [G96] | holds |
| SHA-256 fingerprint / HASH160 address | Grover preimage search | about 2^128 (SHA-256) / 2^80 (160-bit HASH160) evaluations [G96] | holds |
| ML-KEM-768 (FIPS 203) | none known that is efficient; Shor does not apply | NIST security category 3 (FIPS 203) | holds |
| ML-DSA-65 (FIPS 204) | none known that is efficient; Shor does not apply | NIST security category 3 (FIPS 204) | holds |

- [R17] Roetteler, Naehrig, Svore, Lauter, ASIACRYPT 2017 (LNCS 10625)
- [B26] Babbush et al., PRX Quantum 7, 031001 (2026)
- [GE21] Gidney and Ekera, Quantum 5, 433 (2021)
- [G96] Grover, STOC 1996

## What is real and what is simulated

- **Shor's algorithm (factoring 15, 21, 35; discrete log mod 23; ECDLP on y^2 = x^3 + 7 over F_43)** runs as a quantum circuit on a classical simulator (Qiskit Aer, or an exact numpy state vector). The classical post-processing (continued fractions, gcd, modular inverse) is real. The controlled oracles are permutation matrices built from public values, not gate-level reversible arithmetic.
- **Real key sizes (secp256k1, RSA-2048)** are attacked through a SIMULATED ORACLE: the secret is escrowed at key generation and handed back only for the matching public key, standing in for Shor's algorithm. The decryption after that uses real cryptography code and no password.
- **The Quantum Vault** is the real qvault code. Nothing is escrowed for ML-KEM, AES, SHA-256 or scrypt, because Shor's algorithm does not apply to them; Grover's bound is reported instead. That asymmetry is the current scientific consensus, not something this demo proves.
- **On-chain**: the spend is built and signed offline and never broadcast.
