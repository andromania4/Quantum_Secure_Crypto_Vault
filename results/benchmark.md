# Benchmark results

2026-10-26 · Python 3.12.0 · cryptography 50.0.2 · Windows 11 · AMD64 Family 25 Model 117 Stepping 2, AuthenticAMD · median of 200 runs (RSA key generation: 10)

## Key establishment

| Algorithm | Quantum-safe | Security | Public key (B) | Ciphertext (B) | Keygen (µs) | Encapsulate (µs) | Decapsulate (µs) |
|---|---|---|--:|--:|--:|--:|--:|
| ML-KEM-768 | yes | NIST level 3 | 1,184 | 1,088 | 127.5 | 33.9 | 51.0 |
| ML-KEM-1024 | yes | NIST level 5 | 1,568 | 1,568 | 177.3 | 45.8 | 67.9 |
| X25519 | no | 128-bit classical | 32 | 32 | 26.5 | 55.1 | 27.4 |
| ECDH secp256k1 | no | 128-bit classical | 33 | 33 | 293.0 | 580.2 | 314.5 |
| RSA-2048 OAEP | no | 112-bit classical | 294 | 256 | 25,046.8 | 18.1 | 192.9 |
| RSA-3072 OAEP | no | 128-bit classical | 422 | 384 | 86,996.8 | 32.7 | 546.3 |

## Signatures

| Algorithm | Quantum-safe | Security | Public key (B) | Signature (B) | Keygen (µs) | Sign (µs) | Verify (µs) |
|---|---|---|--:|--:|--:|--:|--:|
| ML-DSA-44 | yes | NIST level 2 | 1,312 | 2,420 | 81.3 | 348.1 | 89.7 |
| ML-DSA-65 | yes | NIST level 3 | 1,952 | 3,309 | 139.0 | 506.2 | 137.8 |
| ML-DSA-87 | yes | NIST level 5 | 2,592 | 4,627 | 202.4 | 733.6 | 226.3 |
| ECDSA secp256k1 | no | 128-bit classical | 33 | 71 | 306.8 | 317.4 | 342.5 |
| Ed25519 | no | 128-bit classical | 32 | 64 | 41.1 | 41.5 | 114.3 |
| RSA-2048 PSS | no | 112-bit classical | 294 | 256 | 35,341.1 | 259.7 | 28.4 |
| RSA-3072 PSS | no | 128-bit classical | 422 | 384 | 166,001.0 | 596.8 | 35.2 |

## Headline

- An ML-DSA-65 signature is **3,309 bytes**, **47x** an ECDSA secp256k1 signature (71 bytes DER); its public key is **59x** larger.
- ML-DSA-65 verifies in 138 µs vs 342 µs for ECDSA secp256k1.
