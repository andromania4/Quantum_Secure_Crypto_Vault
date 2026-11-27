"""Access path: ML-DSA-65 signed requests, freshness and replay protection."""

import time

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from qvault.access import (
    DEFAULT_MAX_AGE,
    NonceStore,
    canonical,
    client_id,
    load_client_key,
    make_request,
    save_client_key,
    verify_request,
)
from qvault.errors import AccessDenied, WrongPassword
from qvault.util import b64e, read_json

from .conftest import FAST_SCRYPT_N


@pytest.fixture
def owner_key():
    return MLDSA65PrivateKey.generate()


@pytest.fixture
def clients(owner_key):
    return {client_id(owner_key.public_key()): owner_key.public_key()}


@pytest.fixture
def nonces(tmp_path):
    return NonceStore(tmp_path / "nonces.json")


def _denied(reason, request, clients, nonces, **kwargs):
    with pytest.raises(AccessDenied) as caught:
        verify_request(request, clients, nonces, **kwargs)
    assert caught.value.reason == reason


def test_valid_request_is_accepted(owner_key, clients, nonces):
    payload = verify_request(make_request(owner_key, "btc-main"), clients, nonces)
    assert payload["wallet_id"] == "btc-main"


def test_replayed_request_is_rejected(owner_key, clients, nonces):
    request = make_request(owner_key, "btc-main")
    verify_request(request, clients, nonces)
    _denied("replay", request, clients, nonces)


@pytest.mark.parametrize("field, value", [("wallet_id", "btc-cold"), ("nonce", "00" * 16), ("timestamp", 0)])
def test_any_edit_to_a_signed_request_is_rejected(owner_key, clients, nonces, field, value):
    request = make_request(owner_key, "btc-main")
    request["payload"][field] = value
    _denied("bad_signature", request, clients, nonces)


def test_attacker_cannot_claim_a_registered_client_id(owner_key, clients, nonces):
    request = make_request(MLDSA65PrivateKey.generate(), "btc-main")
    request["client_id"] = client_id(owner_key.public_key())
    _denied("bad_signature", request, clients, nonces)


def test_unregistered_client_is_rejected(clients, nonces):
    _denied("unknown_client", make_request(MLDSA65PrivateKey.generate(), "btc-main"), clients, nonces)


def test_signature_without_the_vault_context_is_rejected(owner_key, clients, nonces):
    request = make_request(owner_key, "btc-main")
    request["signature"] = b64e(owner_key.sign(canonical(request["payload"])))  # no FIPS 204 context string
    _denied("bad_signature", request, clients, nonces)


def test_old_request_expires(owner_key, clients, nonces):
    request = make_request(owner_key, "btc-main", now=1_000_000)
    _denied("expired", request, clients, nonces, now=1_000_000 + DEFAULT_MAX_AGE + 1)


def test_request_from_the_future_is_rejected(owner_key, clients, nonces):
    request = make_request(owner_key, "btc-main", now=time.time() + 3600)
    _denied("from_future", request, clients, nonces)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: {},
        lambda r: [],
        lambda r: {**r, "signature": "%%% not base64"},
        lambda r: {k: v for k, v in r.items() if k != "signature"},
        lambda r: {**r, "client_id": ["not", "a", "string"]},
        lambda r: {**r, "payload": {**r["payload"], "action": "delete"}},
        lambda r: {**r, "payload": {**r["payload"], "timestamp": "yesterday"}},
    ],
)
def test_malformed_requests_are_rejected(owner_key, clients, nonces, mutate):
    _denied("malformed", mutate(make_request(owner_key, "btc-main")), clients, nonces)


def test_rejected_requests_never_reach_the_nonce_store(clients, nonces):
    _denied("unknown_client", make_request(MLDSA65PrivateKey.generate(), "btc-main"), clients, nonces)
    assert not nonces.path.exists()


def test_nonce_store_forgets_nonces_once_they_would_expire(owner_key, clients, nonces):
    first = make_request(owner_key, "btc-main", now=1_000_000)
    verify_request(first, clients, nonces, now=1_000_000)
    later = make_request(owner_key, "btc-main", now=1_000_000 + DEFAULT_MAX_AGE + 1)
    verify_request(later, clients, nonces, now=1_000_000 + DEFAULT_MAX_AGE + 1)
    assert set(read_json(nonces.path)) == {later["payload"]["nonce"]}


def test_client_key_file_round_trip(tmp_path, owner_key):
    key_path, pub_path = save_client_key(tmp_path, "phone", owner_key, "pw", scrypt_n=FAST_SCRYPT_N)
    loaded = load_client_key(key_path, "pw")
    assert loaded.public_key().public_bytes_raw() == owner_key.public_key().public_bytes_raw()
    assert read_json(pub_path)["client_id"] == client_id(owner_key.public_key())


def test_client_key_file_needs_its_password(tmp_path, owner_key):
    key_path, _ = save_client_key(tmp_path, "phone", owner_key, "pw", scrypt_n=FAST_SCRYPT_N)
    with pytest.raises(WrongPassword):
        load_client_key(key_path, "wrong")
