"""Quantum-Secure Crypto Vault.

Stores cryptocurrency private keys at rest under ML-KEM-768 (FIPS 203) +
HKDF + AES-256-GCM, and uses them only against an ML-DSA-65 (FIPS 204)
signed, single-use request: either to release a key, or to sign and send
one authorised Bitcoin test-network payment without the key leaving the vault.
"""

__version__ = "0.4.0"
