import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from qvault.bitcoin import TxSummary, Utxo
from qvault.vault import Vault
from qvault.wallet import generate_wallet_key

FAST_SCRYPT_N = 2**12  # keeps the suite fast; the real default is 2**17
FAKE_TXID = "f" * 64


@pytest.fixture
def password():
    return "correct horse battery staple"


@pytest.fixture
def vault(tmp_path, password):
    return Vault.create(tmp_path / "vault", password, scrypt_n=FAST_SCRYPT_N)


@pytest.fixture
def owner(vault):
    """A registered client signing key."""
    key = MLDSA65PrivateKey.generate()
    vault.register_client(key.public_key().public_bytes_raw(), "owner-phone")
    return key


@pytest.fixture
def wallet_key(vault):
    """A secp256k1 key stored in the vault as 'btc-main'."""
    key = generate_wallet_key()
    vault.store("btc-main", key)
    return key


@pytest.fixture
def fake_chain():
    """Stands in for the Esplora API: fixed coins, and broadcasts recorded instead of sent."""

    class FakeChain:
        coins = [Utxo("aa" * 32, 0, 60_000), Utxo("bb" * 32, 1, 40_000, confirmed=False)]
        transactions = [TxSummary("dd" * 32, -25_300, 300, False, None), TxSummary("cc" * 32, 60_000, 141, True, 1_761_480_000)]
        sent = []
        asked_for = []

        def __init__(self, network="testnet4"):
            self.network = network

        def utxos(self, address):
            self.asked_for.append(address)
            return list(self.coins)

        def history(self, address):
            return list(self.transactions)

        def fee_rate(self):
            return 3

        def broadcast(self, raw_hex):
            self.sent.append(raw_hex)
            return FAKE_TXID

        def tx_url(self, txid):
            return f"https://explorer.test/tx/{txid}"

        def address_url(self, address):
            return f"https://explorer.test/address/{address}"

    return FakeChain
