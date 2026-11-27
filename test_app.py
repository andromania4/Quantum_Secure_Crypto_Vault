"""The desktop wallet's backend: the same vault rules, driven the way the window drives them."""

import json

import pytest

from qvault.app import NoOwnerKey, WalletBackend, load_settings, save_settings
from qvault.bitcoin import BitcoinError, address_for_key
from qvault.errors import AccessDenied, VaultError, WrongPassword

from .conftest import FAKE_TXID, FAST_SCRYPT_N

TO_ADDRESS = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"
WALLET_KEY = "11" * 32


@pytest.fixture
def backend(tmp_path, fake_chain):
    backend = WalletBackend.create(tmp_path / "wallet", "vault-pw", "key-pw", scrypt_n=FAST_SCRYPT_N, chain_for=fake_chain)
    backend.import_wallet("main", WALLET_KEY)
    return backend


def test_create_makes_a_vault_that_trusts_its_owner_key(tmp_path, backend):
    assert backend.key_path == tmp_path / "wallet" / "clients" / "owner.key"
    assert list(backend.vault.client_names().values()) == ["owner"]


@pytest.mark.parametrize("where", ["wallet", "wallet/vault"])
def test_open_finds_the_vault_and_its_owner_key(tmp_path, backend, where):
    reopened = WalletBackend.open(tmp_path / where)
    assert reopened.vault.path == backend.vault.path
    assert reopened.key_path == backend.key_path


def test_open_without_an_owner_key_asks_for_one(tmp_path, backend):
    backend.key_path.unlink()
    with pytest.raises(NoOwnerKey):
        WalletBackend.open(tmp_path / "wallet")


def test_an_unregistered_key_is_refused(tmp_path, backend):
    other = WalletBackend.create(tmp_path / "other", "a", "b", scrypt_n=FAST_SCRYPT_N)
    with pytest.raises(VaultError, match="not registered"):
        backend.use_key(other.key_path)


def test_create_refuses_a_folder_that_already_has_a_vault(tmp_path, backend):
    with pytest.raises(VaultError, match="already exists"):
        WalletBackend.create(tmp_path / "wallet", "x", "y", scrypt_n=FAST_SCRYPT_N)


def test_wallets_and_addresses(backend):
    address = backend.new_wallet("savings")
    assert address.startswith("tb1q")
    assert backend.wallets() == [("main", address_for_key(bytes.fromhex(WALLET_KEY))), ("savings", address)]


@pytest.mark.parametrize("bad_key", ["xyz", "11" * 31, "00" * 32])
def test_import_rejects_bad_keys(backend, bad_key):
    with pytest.raises(VaultError, match="64 hexadecimal"):
        backend.import_wallet("bad", bad_key)


def test_balance_and_history_come_from_the_chain(backend):
    balance = backend.balance("main")
    assert (balance.confirmed, balance.unconfirmed, balance.total, balance.coins) == (60_000, 40_000, 100_000, 2)
    assert [tx.amount for tx in backend.history("main")] == [-25_300, 60_000]
    assert backend.fee_rate() == 3


def test_payment_needs_both_passwords_and_is_audited(backend, fake_chain):
    steps = []
    spend, chain = backend.prepare_send("main", TO_ADDRESS, 25_000, 2, "key-pw", "vault-pw", progress=steps.append)
    assert steps == [0]
    assert (spend.to_address, spend.amount) == (TO_ADDRESS, 25_000)
    assert backend.broadcast(spend, chain) == FAKE_TXID
    assert fake_chain.sent == [spend.tx.serialize().hex()]
    records, broken = backend.audit()
    assert [r["event"] for r in records[-2:]] == ["signed_tx", "broadcast"] and broken is None


def test_wrong_owner_key_password_stops_before_the_vault(backend):
    with pytest.raises(WrongPassword, match="owner key"):
        backend.prepare_send("main", TO_ADDRESS, 25_000, 2, "wrong", "vault-pw")
    assert backend.audit()[0][-1]["event"] == "stored"  # the vault never saw a request


def test_wrong_vault_password_is_denied_and_audited(backend):
    with pytest.raises(AccessDenied) as denied:
        backend.prepare_send("main", TO_ADDRESS, 25_000, 2, "key-pw", "wrong")
    assert denied.value.reason == "bad_password"
    assert backend.audit()[0][-1]["reason"] == "bad_password"


def test_mainnet_address_is_refused_before_signing(backend):
    with pytest.raises(BitcoinError, match="mainnet"):
        backend.prepare_send("main", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 25_000, 2, "key-pw", "vault-pw")


def test_reveal_key_uses_the_release_path(backend):
    assert backend.reveal_key("main", "key-pw", "vault-pw") == WALLET_KEY
    assert backend.audit()[0][-1]["event"] == "released"


def test_settings_round_trip(tmp_path):
    path = tmp_path / "settings" / "gui.json"
    assert load_settings(path) == {}
    save_settings({"network": "signet"}, path)
    assert load_settings(path) == {"network": "signet"}
    path.write_text("not json")
    assert load_settings(path) == {}
    path.write_text(json.dumps([1, 2]))
    assert load_settings(path) == {}
