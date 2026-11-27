"""The vault end to end: store, release, audit, and what lands on disk."""

import base64

import pytest

from qvault.access import make_request
from qvault.audit import AuditLog
from qvault.errors import AccessDenied, VaultError
from qvault.util import b64d, b64e, read_json, write_json
from qvault.vault import Vault
from qvault.wallet import public_key_compressed


def _release_denied(vault, request, password, reason):
    with pytest.raises(AccessDenied) as caught:
        vault.release(request, password)
    assert caught.value.reason == reason


def test_store_then_release_returns_the_original_key(vault, owner, wallet_key, password):
    assert vault.release(make_request(owner, "btc-main"), password) == wallet_key


def test_vault_survives_reopening(vault, owner, wallet_key, password):
    reopened = Vault.open(vault.path)
    assert reopened.release(make_request(owner, "btc-main"), password) == wallet_key


def test_replay_is_caught_even_after_reopening(vault, owner, wallet_key, password):
    request = make_request(owner, "btc-main")
    vault.release(request, password)
    _release_denied(Vault.open(vault.path), request, password, "replay")


def test_wrong_password_is_denied(vault, owner, wallet_key):
    _release_denied(vault, make_request(owner, "btc-main"), "wrong", "bad_password")


def test_unknown_wallet_is_denied(vault, owner, password):
    _release_denied(vault, make_request(owner, "no-such-wallet"), password, "unknown_wallet")


def test_tampered_entry_on_disk_is_denied(vault, owner, wallet_key, password):
    entries = read_json(vault.path / "entries.json")
    data = bytearray(b64d(entries["btc-main"]["ciphertext"]))
    data[-1] ^= 0x80
    entries["btc-main"]["ciphertext"] = b64e(bytes(data))
    write_json(vault.path / "entries.json", entries)
    _release_denied(vault, make_request(owner, "btc-main"), password, "integrity")


def test_harvested_vault_files_hold_no_wallet_key_material(vault, wallet_key):
    """A harvested vault must not contain the wallet's private OR public key in any encoding."""
    public_key = public_key_compressed(wallet_key)
    on_disk = b"".join(p.read_bytes() for p in vault.path.iterdir())
    for secret in (wallet_key, public_key):
        assert secret not in on_disk
        assert secret.hex().encode() not in on_disk
        assert base64.b64encode(secret) not in on_disk


def test_duplicate_wallet_id_is_refused(vault, wallet_key):
    with pytest.raises(VaultError):
        vault.store("btc-main", wallet_key)


@pytest.mark.parametrize("wallet_id", ["", "has space", "../escape", "x" * 65])
def test_invalid_wallet_ids_are_refused(vault, wallet_key, wallet_id):
    with pytest.raises(VaultError):
        vault.store(wallet_id, wallet_key)


@pytest.mark.parametrize("bad_key", [bytes(32), b"\xff" * 32, bytes(31)])
def test_invalid_secp256k1_keys_are_refused(vault, bad_key):
    with pytest.raises(ValueError):
        vault.store("bad", bad_key)


def test_registering_a_malformed_public_key_fails(vault):
    with pytest.raises(ValueError):
        vault.register_client(b"too short", "broken")


def test_creating_over_an_existing_vault_fails(vault, password):
    with pytest.raises(VaultError):
        Vault.create(vault.path, password)


def test_audit_log_records_every_attempt(vault, owner, wallet_key, password):
    vault.release(make_request(owner, "btc-main"), password)
    with pytest.raises(AccessDenied):
        vault.release(make_request(owner, "btc-main"), "wrong")
    events = [(r["event"], r.get("reason")) for r in vault.audit.records()]
    assert events == [
        ("vault_created", None),
        ("client_registered", None),
        ("stored", None),
        ("released", None),
        ("denied", "bad_password"),
    ]
    assert vault.audit.verify() is None


def test_audit_log_never_contains_the_key(vault, owner, wallet_key, password):
    vault.release(make_request(owner, "btc-main"), password)
    log = (vault.path / "audit.log").read_text(encoding="utf-8")
    assert wallet_key.hex() not in log
    assert b64e(wallet_key) not in log


def test_editing_the_audit_log_breaks_the_chain(vault, owner, wallet_key, password):
    with pytest.raises(AccessDenied):
        vault.release(make_request(owner, "btc-main"), "wrong")
    vault.release(make_request(owner, "btc-main"), password)
    path = vault.path / "audit.log"
    path.write_text(path.read_text(encoding="utf-8").replace('"denied"', '"released"'), encoding="utf-8")
    assert AuditLog(path).verify() is not None


def test_deleting_an_audit_line_breaks_the_chain(vault, owner, wallet_key, password):
    path = vault.path / "audit.log"
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    path.write_text("".join(lines[:1] + lines[2:]), encoding="utf-8")
    assert AuditLog(path).verify() == 2
