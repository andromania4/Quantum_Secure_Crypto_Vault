"""Storage path: protecting wallet private keys at rest.

Every wallet key gets its own AES-256 key, made from a fresh ML-KEM-768
encapsulation against the vault's public key:

    ML-KEM-768 encapsulate(vault public key) -> shared secret, KEM ciphertext
    HKDF-SHA256(shared secret, wallet id)    -> AES-256 key
    AES-256-GCM(AES key, wallet key)         -> ciphertext + authentication tag

Storing a key needs only the public key. Getting one back needs the ML-KEM
private key, which is kept sealed under the vault password
(scrypt -> AES-256-GCM), so a copied vault directory is useless on its own.

ML-KEM is a key-encapsulation mechanism, not a cipher, so it never touches the
wallet key directly. AES-256-GCM does, and Grover's algorithm only cuts
AES-256 to an effective 128 bits.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .errors import IntegrityError, WrongPassword
from .util import b64d, b64e

FORMAT = "qvault/v1"

# scrypt cost. 2**17 (about 128 MB of memory per guess) is OWASP's minimum
# for password storage. The tests and the demo pass a lower value to run fast.
DEFAULT_SCRYPT_N = 2**17


def associated_data(*parts: str) -> bytes:
    """AES-GCM associated data: binds a ciphertext to its slot, so it can't be moved."""
    return "|".join((FORMAT, *parts)).encode("utf-8")


# --- password sealing (protects the ML-KEM and ML-DSA private seeds) ---


def seal_with_password(secret: bytes, password: str, *, label: str, scrypt_n: int = DEFAULT_SCRYPT_N) -> dict:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _password_key(password, salt, scrypt_n, 8, 1)
    ciphertext = AESGCM(key).encrypt(nonce, secret, associated_data(label))
    return {
        "kdf": "scrypt",
        "n": scrypt_n,
        "r": 8,
        "p": 1,
        "salt": b64e(salt),
        "nonce": b64e(nonce),
        "ciphertext": b64e(ciphertext),
    }


def open_with_password(sealed: dict, password: str, *, label: str) -> bytes:
    key = _password_key(password, b64d(sealed["salt"]), sealed["n"], sealed["r"], sealed["p"])
    try:
        return AESGCM(key).decrypt(b64d(sealed["nonce"]), b64d(sealed["ciphertext"]), associated_data(label))
    except InvalidTag:
        raise WrongPassword("wrong password (or the sealed key was modified)") from None


def _password_key(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(password.encode("utf-8"))


# --- wallet entries ---


def encrypt_entry(vault_public_key: MLKEM768PublicKey, wallet_id: str, secret: bytes) -> dict:
    shared_secret, kem_ciphertext = vault_public_key.encapsulate()
    nonce = os.urandom(12)
    aes = AESGCM(_entry_key(shared_secret, wallet_id))
    ciphertext = aes.encrypt(nonce, secret, associated_data("entry", wallet_id))
    return {
        "kem": "ML-KEM-768",
        "kem_ciphertext": b64e(kem_ciphertext),
        "nonce": b64e(nonce),
        "ciphertext": b64e(ciphertext),
    }


def decrypt_entry(vault_private_key: MLKEM768PrivateKey, wallet_id: str, entry: dict) -> bytes:
    """Raises IntegrityError if any part of the entry was changed."""
    try:
        # ML-KEM uses implicit rejection: a tampered KEM ciphertext doesn't
        # fail here, it just produces the wrong shared secret, and the AES-GCM
        # tag check below catches it.
        shared_secret = vault_private_key.decapsulate(b64d(entry["kem_ciphertext"]))
        aes = AESGCM(_entry_key(shared_secret, wallet_id))
        return aes.decrypt(b64d(entry["nonce"]), b64d(entry["ciphertext"]), associated_data("entry", wallet_id))
    except (InvalidTag, KeyError, TypeError, ValueError):
        raise IntegrityError(f"entry for '{wallet_id}' failed its integrity check") from None


def _entry_key(shared_secret: bytes, wallet_id: str) -> bytes:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=associated_data("entry-key", wallet_id))
    return hkdf.derive(shared_secret)
