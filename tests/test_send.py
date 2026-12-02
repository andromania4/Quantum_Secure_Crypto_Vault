"""Signed payments: the vault signs exactly what the owner authorised, and never hands out the key."""

import pytest

from qvault.access import make_request
from qvault.bitcoin import BitcoinError, address_for_key, address_to_script
from qvault.cli import main
from qvault.errors import AccessDenied
from qvault.util import b64e

from .conftest import FAKE_TXID

TO_ADDRESS = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"
PAYMENT = {"to": TO_ADDRESS, "amount": 25_000, "fee_rate": 2, "network": "testnet4"}


def send_request(owner, **changes):
    return make_request(owner, "btc-main", send={**PAYMENT, **changes})


def test_vault_signs_exactly_the_authorised_payment(vault, owner, wallet_key, password, fake_chain):
    spend, chain = vault.prepare_send(send_request(owner), password, chain_for=fake_chain)
    assert chain.network == "testnet4"
    assert fake_chain.asked_for == [address_for_key(wallet_key)]
    assert spend.to_address == TO_ADDRESS and spend.amount == 25_000
    assert spend.tx.outputs[0].value == 25_000
    assert spend.tx.outputs[0].script == address_to_script(TO_ADDRESS)
    assert spend.amount + spend.fee + spend.change == 100_000
    assert vault.audit.records()[-1]["event"] == "signed_tx"


@pytest.mark.parametrize(
    "field, value",
    [("to", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"), ("amount", 99_000), ("fee_rate", 400), ("network", "signet")],
)
def test_changing_any_payment_detail_breaks_the_signature(vault, owner, wallet_key, password, fake_chain, field, value):
    request = send_request(owner)
    request["payload"][field] = value
    with pytest.raises(AccessDenied) as denied:
        vault.prepare_send(request, password, chain_for=fake_chain)
    assert denied.value.reason == "bad_signature"
    assert fake_chain.asked_for == []  # nothing was decrypted or looked up


def test_payment_request_cannot_release_the_key(vault, owner, wallet_key, password):
    with pytest.raises(AccessDenied) as denied:
        vault.release(send_request(owner), password)
    assert denied.value.reason == "wrong_action"


def test_release_request_cannot_make_a_payment(vault, owner, wallet_key, password, fake_chain):
    with pytest.raises(AccessDenied) as denied:
        vault.prepare_send(make_request(owner, "btc-main"), password, chain_for=fake_chain)
    assert denied.value.reason == "wrong_action"


def test_payment_request_cannot_be_replayed(vault, owner, wallet_key, password, fake_chain):
    request = send_request(owner)
    vault.prepare_send(request, password, chain_for=fake_chain)
    with pytest.raises(AccessDenied) as denied:
        vault.prepare_send(request, password, chain_for=fake_chain)
    assert denied.value.reason == "replay"


@pytest.mark.parametrize(
    "changes",
    [{"network": "mainnet"}, {"amount": -5}, {"amount": True}, {"amount": "half"}, {"fee_rate": 0}, {"fee_rate": 501},
     {"fee_rate": 2.5}, {"to": 42}],
)
def test_malformed_payment_requests_are_refused(vault, owner, wallet_key, password, fake_chain, changes):
    with pytest.raises(AccessDenied) as denied:
        vault.prepare_send(send_request(owner, **changes), password, chain_for=fake_chain)
    assert denied.value.reason == "malformed"


def test_key_appears_in_neither_the_transaction_nor_the_log(vault, owner, wallet_key, password, fake_chain):
    spend, chain = vault.prepare_send(send_request(owner), password, chain_for=fake_chain)
    vault.broadcast(spend, chain)
    raw = spend.tx.serialize()
    assert wallet_key not in raw
    log = (vault.path / "audit.log").read_text()
    assert wallet_key.hex() not in log and b64e(wallet_key) not in log


def test_broadcast_sends_the_signed_transaction_and_is_audited(vault, owner, wallet_key, password, fake_chain):
    spend, chain = vault.prepare_send(send_request(owner), password, chain_for=fake_chain)
    assert vault.broadcast(spend, chain) == FAKE_TXID
    assert fake_chain.sent == [spend.tx.serialize().hex()]
    assert vault.audit.records()[-1]["event"] == "broadcast"
    assert vault.audit.verify() is None


def test_empty_wallet_is_a_clean_audited_error(vault, owner, wallet_key, password, fake_chain):
    fake_chain.coins = []
    with pytest.raises(BitcoinError, match="no coins"):
        vault.prepare_send(send_request(owner), password, chain_for=fake_chain)
    assert vault.audit.records()[-1]["event"] == "send_failed"


# --- the command-line flow ---


@pytest.fixture
def cli_vault(tmp_path, monkeypatch, fake_chain):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("QVAULT_PASSWORD", "vault-pw")
    monkeypatch.setenv("QVAULT_CLIENT_PASSWORD", "client-pw")
    monkeypatch.setattr("qvault.cli.Esplora", fake_chain)
    assert main(["init", "--scrypt-n", "4096"]) == 0
    assert main(["client-keygen", "--name", "phone", "--scrypt-n", "4096"]) == 0
    assert main(["register", "--pub", "clients/phone.pub"]) == 0
    assert main(["store", "--wallet-id", "btc-test", "--generate"]) == 0
    return tmp_path


def test_command_line_payment_flow(cli_vault, fake_chain, capsys):
    capsys.readouterr()
    assert main(["address", "--wallet-id", "btc-test"]) == 0
    assert capsys.readouterr().out.startswith("tb1q")

    assert main(["balance", "--wallet-id", "btc-test"]) == 0
    out = capsys.readouterr().out
    assert "confirmed  : 60,000 sats" in out and "unconfirmed: 40,000 sats" in out

    request = ["request", "--key", "clients/phone.key", "--wallet-id", "btc-test", "--send-to", TO_ADDRESS]
    assert main(request + ["--amount", "5000"]) == 0  # fee rate comes from the network
    assert "fee 3 sat/vB" in capsys.readouterr().out
    assert main(["send", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "[SIGNED]" in out and f"[SENT] {FAKE_TXID}" in out
    assert len(fake_chain.sent) == 1

    assert main(["send", "--yes"]) == 2  # same request.json again
    assert "replay" in capsys.readouterr().err


def test_send_asks_before_broadcasting(cli_vault, fake_chain, monkeypatch, capsys):
    assert main(["request", "--key", "clients/phone.key", "--wallet-id", "btc-test",
                 "--send-to", TO_ADDRESS, "--amount", "all", "--fee-rate", "2"]) == 0
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    assert main(["send"]) == 0
    assert "Not sent" in capsys.readouterr().out
    assert fake_chain.sent == []


def test_request_refuses_mainnet_addresses(cli_vault, capsys):
    assert main(["request", "--key", "clients/phone.key", "--wallet-id", "btc-test",
                 "--send-to", "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", "--amount", "5000"]) == 1
    assert "mainnet" in capsys.readouterr().err
