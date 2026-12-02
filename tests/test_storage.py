"""Storage path: ML-KEM-768 + HKDF + AES-256-GCM, and password sealing."""

import os

import pytest
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

from qvault.errors import IntegrityError, WrongPassword
from qvault.storage import decrypt_entry, encrypt_entry, open_with_password, seal_with_password
from qvault.util import b64d, b64e

from .conftest import FAST_SCRYPT_N


@pytest.fixture
def kem_key():
    return MLKEM768PrivateKey.generate()


def _flip_bit(entry, field):
    data = bytearray(b64d(entry[field]))
    data[0] ^= 0x01
    return {**entry, field: b64e(bytes(data))}


def test_entry_round_trip(kem_key):
    secret = os.urandom(32)
    entry = encrypt_entry(kem_key.public_key(), "w1", secret)
    assert decrypt_entry(kem_key, "w1", entry) == secret


def test_every_entry_uses_a_fresh_encapsulation(kem_key):
    secret = os.urandom(32)
    a = encrypt_entry(kem_key.public_key(), "w1", secret)
    b = encrypt_entry(kem_key.public_key(), "w1", secret)
    assert a["kem_ciphertext"] != b["kem_ciphertext"]
    assert a["ciphertext"] != b["ciphertext"]


def test_entry_sizes(kem_key):
    entry = encrypt_entry(kem_key.public_key(), "w1", os.urandom(32))
    assert len(b64d(entry["kem_ciphertext"])) == 1088  # FIPS 203, ML-KEM-768
    assert len(b64d(entry["ciphertext"])) == 32 + 16  # key + GCM tag


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "kem_ciphertext"])
def test_tampered_entry_is_rejected(kem_key, field):
    entry = encrypt_entry(kem_key.public_key(), "w1", os.urandom(32))
    with pytest.raises(IntegrityError):
        decrypt_entry(kem_key, "w1", _flip_bit(entry, field))


def test_entry_cannot_be_moved_to_another_wallet_id(kem_key):
    entry = encrypt_entry(kem_key.public_key(), "w1", os.urandom(32))
    with pytest.raises(IntegrityError):
        decrypt_entry(kem_key, "w2", entry)


def test_another_vault_key_cannot_decrypt(kem_key):
    entry = encrypt_entry(kem_key.public_key(), "w1", os.urandom(32))
    with pytest.raises(IntegrityError):
        decrypt_entry(MLKEM768PrivateKey.generate(), "w1", entry)


def test_corrupt_base64_is_an_integrity_error(kem_key):
    entry = encrypt_entry(kem_key.public_key(), "w1", os.urandom(32))
    with pytest.raises(IntegrityError):
        decrypt_entry(kem_key, "w1", {**entry, "ciphertext": "not base64!"})


def test_password_seal_round_trip():
    sealed = seal_with_password(b"seed", "pw", label="kem-seed", scrypt_n=FAST_SCRYPT_N)
    assert open_with_password(sealed, "pw", label="kem-seed") == b"seed"


def test_wrong_password_is_rejected():
    sealed = seal_with_password(b"seed", "pw", label="kem-seed", scrypt_n=FAST_SCRYPT_N)
    with pytest.raises(WrongPassword):
        open_with_password(sealed, "not-pw", label="kem-seed")


def test_sealed_secret_is_bound_to_its_label():
    sealed = seal_with_password(b"seed", "pw", label="kem-seed", scrypt_n=FAST_SCRYPT_N)
    with pytest.raises(WrongPassword):
        open_with_password(sealed, "pw", label="client-seed")
