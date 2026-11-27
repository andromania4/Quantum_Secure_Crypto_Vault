"""secp256k1 wallet keys: the classical (quantum-vulnerable) keys the vault protects."""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def generate_wallet_key() -> bytes:
    """A new 32-byte secp256k1 private key, as Bitcoin and Ethereum wallets use."""
    key = ec.generate_private_key(ec.SECP256K1())
    return key.private_numbers().private_value.to_bytes(32, "big")


def public_key_compressed(private_key: bytes) -> bytes:
    scalar = int.from_bytes(private_key, "big")
    if len(private_key) != 32 or not 1 <= scalar < SECP256K1_ORDER:
        raise ValueError("not a valid secp256k1 private key (expected 32 bytes in range)")
    key = ec.derive_private_key(scalar, ec.SECP256K1())
    return key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)


def fingerprint(private_key: bytes) -> str:
    """SHA-256 of the wallet's compressed public key.

    The vault stores this instead of the public key itself: a harvested
    secp256k1 public key is exactly what Shor's algorithm needs, while a hash
    of it only faces Grover's much weaker speed-up.
    """
    return hashlib.sha256(public_key_compressed(private_key)).hexdigest()
