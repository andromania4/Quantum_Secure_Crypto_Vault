"""Bitcoin primitives, checked against the official test vectors (BIP143, BIP173, BIP350)."""

import hashlib
import json
import os

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature

from qvault import bitcoin as btc
from qvault.wallet import SECP256K1_ORDER, fingerprint, generate_wallet_key, public_key_compressed

KEY_ONE = (1).to_bytes(32, "big")  # private key 1: its public key is the curve's generator point
HASH160_OF_KEY_ONE = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")
TO_ADDRESS = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"  # BIP173 P2WSH vector


def rev(hex_text):
    return bytes.fromhex(hex_text)[::-1].hex()


# --- hashes ---


@pytest.mark.parametrize(
    "message, digest",
    [
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
    ],
)
def test_pure_python_ripemd160_matches_published_vectors(message, digest):
    assert btc._ripemd160(message).hex() == digest


def test_pure_python_ripemd160_matches_hashlib_across_block_boundaries():
    try:
        hashlib.new("ripemd160")
    except ValueError:
        pytest.skip("this Python's OpenSSL has no RIPEMD-160 to compare against")
    for length in [0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 1000]:
        data = os.urandom(length)
        assert btc._ripemd160(data) == hashlib.new("ripemd160", data).digest()


def test_hash160_of_the_generator_point():
    assert btc.hash160(public_key_compressed(KEY_ONE)) == HASH160_OF_KEY_ONE


# --- signing: BIP143 native P2WPKH example, byte for byte ---


def test_bip143_native_p2wpkh_vector():
    tx = btc.Transaction(
        [
            btc.TxIn(rev("fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f"), 0, 625_000_000, sequence=0xFFFFFFEE),
            btc.TxIn(rev("ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a"), 1, 600_000_000, sequence=0xFFFFFFFF),
        ],
        [
            btc.TxOut(112_340_000, bytes.fromhex("76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac")),
            btc.TxOut(223_450_000, bytes.fromhex("76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac")),
        ],
        version=1,
        locktime=0x11,
    )
    assert tx.serialize().hex() == (
        "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d1"
        "82d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99"
        "f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000"
    )

    key = bytes.fromhex("619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9")
    pubkey = public_key_compressed(key)
    assert pubkey.hex() == "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357"
    script_code = b"\x19\x76\xa9\x14" + btc.hash160(pubkey) + b"\x88\xac"
    sighash = tx.sighash_v0(1, script_code, 600_000_000)
    assert sighash.hex() == "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"

    signature = btc.sign_digest(key, sighash) + b"\x01"
    assert signature.hex() == (
        "304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a"
        "0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee01"
    )

    # input 0 is a legacy P2PK input; its signature is copied from the vector
    tx.inputs[0].script_sig = bytes.fromhex(
        "4830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be"
        "022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01"
    )
    tx.inputs[1].witness = [signature, pubkey]
    assert tx.serialize().hex() == (
        "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000494830450221008b9d1dc2"
        "6ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4"
        "ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff"
        "02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4d"
        "be6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a"
        "0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e7acafcdb"
        "3566bb0ad253f62fc70f07aeee635711000000"
    )


def test_signatures_are_low_s_and_valid():
    for _ in range(25):
        key, digest = generate_wallet_key(), os.urandom(32)
        der = btc.sign_digest(key, digest)
        assert decode_dss_signature(der)[1] <= SECP256K1_ORDER // 2
        public = ec.derive_private_key(int.from_bytes(key, "big"), ec.SECP256K1()).public_key()
        public.verify(der, digest, ec.ECDSA(Prehashed(hashes.SHA256())))


# --- addresses ---


@pytest.mark.parametrize(
    "hrp, address, script",
    [
        ("bc", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
        ("tb", TO_ADDRESS, "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"),
        ("bc", "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
         "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6"),
        ("bc", "BC1SW50QGDZ25J", "6002751e"),
        ("bc", "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "5210751e76e8199196d454941c45d1b3a323"),
        ("tb", "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
         "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"),
        ("tb", "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
         "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"),
        ("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
         "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
    ],
)
def test_bip350_valid_addresses(hrp, address, script):
    version, program = btc.decode_segwit_address(hrp, address)
    assert bytes([0x50 + version if version else 0, len(program)]).hex() + program.hex() == script
    assert btc.encode_segwit_address(hrp, version, program) == address.lower()


@pytest.mark.parametrize(
    "hrp, address",
    [
        ("tb", "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut"),  # wrong prefix
        ("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd"),  # bech32 for v1
        ("tb", "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf"),
        ("bc", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh"),  # bech32m for v0
        ("tb", "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47"),
        ("bc", "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4"),  # bad character
        ("bc", "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R"),  # witness version 17
        ("bc", "bc1pw5dgrnzv"),  # 1-byte program
        ("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav"),  # 41 bytes
        ("bc", "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P"),  # 16-byte v0 program
        ("tb", "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq"),  # mixed case
        ("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf"),  # padding
        ("tb", "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j"),
        ("bc", "bc1gmk9yu"),  # empty data
    ],
)
def test_bip350_invalid_addresses(hrp, address):
    assert btc.decode_segwit_address(hrp, address) is None


def test_wallet_address_of_private_key_one():
    assert btc.address_for_key(KEY_ONE) == "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"


def test_address_from_stored_fingerprint_matches_the_key():
    key = generate_wallet_key()
    assert btc.address_for_fingerprint(fingerprint(key)) == btc.address_for_key(key)


@pytest.mark.parametrize(
    "address, script",
    [
        (TO_ADDRESS, "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"),
        ("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
        ("mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r", "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"),
        (btc.base58check_encode(bytes([0xC4]) + HASH160_OF_KEY_ONE), "a914751e76e8199196d454941c45d1b3a323f1433bd687"),
        ("tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
         "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"),
    ],
)
def test_test_network_addresses_of_every_type(address, script):
    assert btc.address_to_script(address).hex() == script


@pytest.mark.parametrize(
    "address",
    [
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
        btc.base58check_encode(bytes([0x05]) + HASH160_OF_KEY_ONE),
    ],
)
def test_mainnet_addresses_are_refused(address):
    with pytest.raises(btc.BitcoinError, match="mainnet"):
        btc.address_to_script(address)


@pytest.mark.parametrize("address", [TO_ADDRESS[:-1] + "8", "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8s", "not-an-address"])
def test_typos_in_addresses_are_caught(address):
    with pytest.raises(btc.BitcoinError):
        btc.address_to_script(address)


# --- building and signing a payment ---

COINS = [btc.Utxo("aa" * 32, 0, 60_000), btc.Utxo("bb" * 32, 1, 40_000)]


def assert_correctly_signed(spend, key, coins):
    pubkey = public_key_compressed(key)
    public = ec.derive_private_key(int.from_bytes(key, "big"), ec.SECP256K1()).public_key()
    script_code = b"\x19\x76\xa9\x14" + btc.hash160(pubkey) + b"\x88\xac"
    assert [(i.txid, i.vout) for i in spend.tx.inputs] == [(c.txid, c.vout) for c in coins]
    for index, txin in enumerate(spend.tx.inputs):
        signature, witness_pubkey = txin.witness
        assert signature[-1] == btc.SIGHASH_ALL and witness_pubkey == pubkey
        digest = spend.tx.sighash_v0(index, script_code, txin.value)
        public.verify(signature[:-1], digest, ec.ECDSA(Prehashed(hashes.SHA256())))


def test_payment_with_change():
    key = generate_wallet_key()
    spend = btc.build_spend(key, COINS, TO_ADDRESS, 25_000, 2)
    assert [o.value for o in spend.tx.outputs] == [25_000, spend.change]
    assert spend.tx.outputs[0].script == btc.address_to_script(TO_ADDRESS)
    assert spend.tx.outputs[1].script == btc.p2wpkh_script(btc.hash160(public_key_compressed(key)))
    assert 25_000 + spend.fee + spend.change == 100_000
    assert spend.tx.vsize() * 2 <= spend.fee <= spend.tx.vsize() * 2 + 4  # paid for the real size, not much more
    assert spend.from_address == btc.address_for_key(key)
    assert_correctly_signed(spend, key, COINS)


def test_change_below_the_dust_limit_goes_to_the_fee():
    key = generate_wallet_key()
    spend = btc.build_spend(key, COINS, TO_ADDRESS, 99_500, 1)
    assert [o.value for o in spend.tx.outputs] == [99_500]
    assert spend.change == 0 and spend.fee == 500
    assert_correctly_signed(spend, key, COINS)


def test_sending_everything():
    key = generate_wallet_key()
    spend = btc.build_spend(key, COINS, TO_ADDRESS, "all", 2)
    assert len(spend.tx.outputs) == 1 and spend.change == 0
    assert spend.amount + spend.fee == 100_000
    assert_correctly_signed(spend, key, COINS)


@pytest.mark.parametrize(
    "coins, amount, fee_rate, message",
    [
        ([], 10_000, 2, "no coins"),
        (COINS, 99_900, 2, "not enough coins"),
        (COINS, 100, 2, "at least"),
        ([btc.Utxo("aa" * 32, 0, 600)], "all", 5, "too small"),
        (COINS, 10_000, 0, "fee rate"),
        (COINS, 10_000, btc.MAX_FEE_RATE + 1, "fee rate"),
    ],
)
def test_impossible_payments_are_refused(coins, amount, fee_rate, message):
    with pytest.raises(btc.BitcoinError, match=message):
        btc.build_spend(generate_wallet_key(), coins, TO_ADDRESS, amount, fee_rate)


def test_unknown_network_is_refused():
    with pytest.raises(btc.BitcoinError, match="unknown network"):
        btc.Esplora("mainnet")


# --- history (the shape mempool.space's /address/{address}/txs returns) ---

OWN = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
BLOCK_TIME = 1_761_480_000


def esplora_tx(inputs, outputs, *, fee=141, confirmed=True):
    status = {"confirmed": True, "block_height": 1, "block_hash": "00" * 32, "block_time": BLOCK_TIME}
    return {
        "txid": "ab" * 32,
        "fee": fee,
        "status": status if confirmed else {"confirmed": False},
        "vin": [{"prevout": None if spent is None else {"scriptpubkey_address": spent[0], "value": spent[1]}}
                for spent in inputs],
        "vout": [{"scriptpubkey_address": address, "value": value} for address, value in outputs],
    }


def test_history_counts_coins_received():
    summary = btc.summarize(esplora_tx([(TO_ADDRESS, 100_141)], [(OWN, 60_000), (TO_ADDRESS, 40_000)]), OWN)
    assert (summary.amount, summary.fee, summary.confirmed, summary.block_time) == (60_000, 141, True, BLOCK_TIME)


def test_history_counts_a_payment_net_of_change_and_fee():
    tx = esplora_tx([(OWN, 100_000)], [(TO_ADDRESS, 25_000), (OWN, 74_700)], fee=300, confirmed=False)
    summary = btc.summarize(tx, OWN)
    assert (summary.amount, summary.confirmed, summary.block_time) == (-25_300, False, None)


def test_history_handles_coinbase_inputs():
    assert btc.summarize(esplora_tx([None], [(OWN, 5_000_000_000)], fee=0), OWN).amount == 5_000_000_000


def test_history_reads_the_api(monkeypatch):
    chain = btc.Esplora("testnet4")
    asked = []
    monkeypatch.setattr(chain, "_call", lambda path, data=None: asked.append(path) or json.dumps([esplora_tx([None], [(OWN, 1)])]))
    assert [tx.amount for tx in chain.history(OWN)] == [1]
    assert asked == [f"/address/{OWN}/txs"]
