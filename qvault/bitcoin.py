"""Bitcoin test networks: addresses, signing and broadcasting.

With this module the vault does more than hand a key back. It signs the one
transaction that the owner authorised with ML-DSA-65 and sends it to a real
Bitcoin test network. The wallet key stays in memory: it is never printed or
saved.

Only test networks are supported (testnet4, signet and testnet3). Their coins
have no value. Mainnet addresses are refused on purpose: this is a prototype,
not a wallet for real money.

Standards followed:
  BIP173, BIP350    bech32 and bech32m addresses (tb1q..., tb1p...)
  BIP143            signing segwit version 0 inputs (P2WPKH)
  RFC 6979, BIP146  deterministic ECDSA nonces and low-S signatures
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature, encode_dss_signature

from .errors import VaultError
from .wallet import SECP256K1_ORDER, public_key_compressed

# Public Esplora API and block explorer for each test network
NETWORKS = {
    "testnet4": "https://mempool.space/testnet4",
    "signet": "https://mempool.space/signet",
    "testnet3": "https://mempool.space/testnet",
}
DEFAULT_NETWORK = "testnet4"
HRP = "tb"  # bech32 prefix shared by every test network
P2PKH_VERSION, P2SH_VERSION = 0x6F, 0xC4  # base58 prefixes: m.../n... and 2...
MAINNET_VERSIONS = (0x00, 0x05)  # base58 prefixes: 1... and 3...
SIGHASH_ALL = 1
DUST_LIMIT = 546  # smallest output (sats) that nodes relay for every output type
MAX_FEE_RATE = 500  # sat/vB; anything higher is almost certainly a typo
MAINNET_REFUSED = "this is a mainnet address; the prototype only works on Bitcoin test networks, whose coins have no value"


class BitcoinError(VaultError):
    """An address, transaction or network request was rejected."""


# --- hashes ---


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256d(data: bytes) -> bytes:
    return sha256(sha256(data))


def ripemd160(data: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", data).digest()
    except ValueError:  # OpenSSL 3 builds often leave RIPEMD-160 out
        return _ripemd160(data)


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


# RIPEMD-160 constants: message word order, rotations and round constants
# for the left and right lines.
_R_LEFT = (
    list(range(16))
    + [7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8]
    + [3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12]
    + [1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2]
    + [4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
)
_R_RIGHT = (
    [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12]
    + [6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2]
    + [15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13]
    + [8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14]
    + [12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
)
_S_LEFT = (
    [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8]
    + [7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12]
    + [11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5]
    + [11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12]
    + [9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
)
_S_RIGHT = (
    [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6]
    + [9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11]
    + [9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5]
    + [15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8]
    + [8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
)
_K_LEFT = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_K_RIGHT = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)
_MASK = 0xFFFFFFFF


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _MASK


def _f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _ripemd160(data: bytes) -> bytes:
    """Pure-Python RIPEMD-160, used only when hashlib does not provide it."""
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    message = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + (8 * len(data)).to_bytes(8, "little")
    for offset in range(0, len(message), 64):
        x = [int.from_bytes(message[offset + 4 * i : offset + 4 * i + 4], "little") for i in range(16)]
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            t = (_rol((al + _f(j, bl, cl, dl) + x[_R_LEFT[j]] + _K_LEFT[j // 16]) & _MASK, _S_LEFT[j]) + el) & _MASK
            al, el, dl, cl, bl = el, dl, _rol(cl, 10), bl, t
            t = (_rol((ar + _f(79 - j, br, cr, dr) + x[_R_RIGHT[j]] + _K_RIGHT[j // 16]) & _MASK, _S_RIGHT[j]) + er) & _MASK
            ar, er, dr, cr, br = er, dr, _rol(cr, 10), br, t
        h = [
            (h[1] + cl + dr) & _MASK,
            (h[2] + dl + er) & _MASK,
            (h[3] + el + ar) & _MASK,
            (h[4] + al + br) & _MASK,
            (h[0] + bl + cr) & _MASK,
        ]
    return b"".join(v.to_bytes(4, "little") for v in h)


# --- addresses: bech32 / bech32m (BIP173, BIP350) ---

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32, _BECH32M = 1, 0x2BC830A3  # checksum constants


def _polymod(values: list[int]) -> int:
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = (checksum & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            checksum ^= generator[i] if (top >> i) & 1 else 0
    return checksum


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convert_bits(data, from_bits: int, to_bits: int, pad: bool) -> list[int] | None:
    acc, bits, out = 0, 0, []
    max_value, max_acc = (1 << to_bits) - 1, (1 << (from_bits + to_bits - 1)) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            return None
        acc = ((acc << from_bits) | value) & max_acc
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            out.append((acc >> bits) & max_value)
    if pad:
        if bits:
            out.append((acc << (to_bits - bits)) & max_value)
    elif bits >= from_bits or (acc << (to_bits - bits)) & max_value:
        return None
    return out


def encode_segwit_address(hrp: str, version: int, program: bytes) -> str:
    data = [version] + _convert_bits(program, 8, 5, True)
    constant = _BECH32 if version == 0 else _BECH32M
    polymod = _polymod(_hrp_expand(hrp) + data + [0] * 6) ^ constant
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in data + checksum)


def decode_segwit_address(hrp: str, address: str) -> tuple[int, bytes] | None:
    """(witness version, program) for a valid address with this prefix, else None."""
    if any(not 33 <= ord(c) <= 126 for c in address) or (address.lower() != address and address.upper() != address):
        return None
    address = address.lower()
    split = address.rfind("1")
    if split < 1 or split + 7 > len(address) or len(address) > 90 or address[:split] != hrp:
        return None
    if any(c not in _CHARSET for c in address[split + 1 :]):
        return None
    data = [_CHARSET.find(c) for c in address[split + 1 :]]
    constant = _polymod(_hrp_expand(hrp) + data)
    data = data[:-6]
    program = _convert_bits(data[1:], 5, 8, False)
    if program is None or not 2 <= len(program) <= 40 or data[0] > 16:
        return None
    if data[0] == 0 and len(program) not in (20, 32):
        return None
    if constant != (_BECH32 if data[0] == 0 else _BECH32M):
        return None
    return data[0], bytes(program)


# --- addresses: base58check (legacy P2PKH and P2SH) ---

_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58check_encode(payload: bytes) -> str:
    raw = payload + sha256d(payload)[:4]
    number, text = int.from_bytes(raw, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        text = _BASE58[digit] + text
    return "1" * (len(raw) - len(raw.lstrip(b"\x00"))) + text


def base58check_decode(text: str) -> bytes:
    number = 0
    for char in text:
        digit = _BASE58.find(char)
        if digit < 0:
            raise BitcoinError(f"'{text}' is not a valid address")
        number = number * 58 + digit
    raw = b"\x00" * (len(text) - len(text.lstrip("1"))) + number.to_bytes((number.bit_length() + 7) // 8, "big")
    payload, checksum = raw[:-4], raw[-4:]
    if len(raw) < 5 or sha256d(payload)[:4] != checksum:
        raise BitcoinError(f"'{text}' has a wrong checksum (is there a typo?)")
    return payload


# --- addresses: what the vault uses ---


def p2wpkh_script(pubkey_hash: bytes) -> bytes:
    return b"\x00\x14" + pubkey_hash


def wallet_address(pubkey_hash: bytes) -> str:
    """The native segwit (P2WPKH) test-network address of a vault wallet."""
    return encode_segwit_address(HRP, 0, pubkey_hash)


def address_for_key(private_key: bytes) -> str:
    return wallet_address(hash160(public_key_compressed(private_key)))


def address_for_fingerprint(fingerprint_hex: str) -> str:
    """The wallet address, from the fingerprint the vault stores.

    The fingerprint is SHA-256(public key), and the address commits to
    RIPEMD-160 of exactly that, so the address can be shown without the
    public key ever being written to disk.
    """
    return wallet_address(ripemd160(bytes.fromhex(fingerprint_hex)))


def address_to_script(address: str) -> bytes:
    """The scriptPubKey that pays a test-network address. Mainnet addresses are refused."""
    lower = address.lower()
    if lower.startswith("bc1"):
        raise BitcoinError(MAINNET_REFUSED)
    if lower.startswith(HRP + "1"):
        decoded = decode_segwit_address(HRP, address)
        if decoded is None:
            raise BitcoinError(f"'{address}' is not a valid bech32 address (is there a typo?)")
        version, program = decoded
        return bytes([0x50 + version if version else 0, len(program)]) + program
    payload = base58check_decode(address)
    if len(payload) != 21:
        raise BitcoinError(f"'{address}' is not a valid address")
    if payload[0] == P2PKH_VERSION:
        return b"\x76\xa9\x14" + payload[1:] + b"\x88\xac"
    if payload[0] == P2SH_VERSION:
        return b"\xa9\x14" + payload[1:] + b"\x87"
    if payload[0] in MAINNET_VERSIONS:
        raise BitcoinError(MAINNET_REFUSED)
    raise BitcoinError(f"'{address}' is not a Bitcoin test-network address")


# --- transactions ---


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


@dataclass
class TxIn:
    txid: str  # hex, as explorers show it
    vout: int
    value: int  # sats; segwit signatures commit to it (BIP143)
    sequence: int = 0xFFFFFFFD  # final, but signals replace-by-fee
    script_sig: bytes = b""
    witness: list[bytes] = field(default_factory=list)

    def outpoint(self) -> bytes:
        return bytes.fromhex(self.txid)[::-1] + self.vout.to_bytes(4, "little")


@dataclass
class TxOut:
    value: int
    script: bytes

    def serialize(self) -> bytes:
        return self.value.to_bytes(8, "little") + _varint(len(self.script)) + self.script


@dataclass
class Transaction:
    inputs: list[TxIn]
    outputs: list[TxOut]
    version: int = 2
    locktime: int = 0

    def serialize(self, *, witness: bool = True) -> bytes:
        segwit = witness and any(txin.witness for txin in self.inputs)
        out = self.version.to_bytes(4, "little") + (b"\x00\x01" if segwit else b"")
        out += _varint(len(self.inputs))
        for txin in self.inputs:
            out += txin.outpoint() + _varint(len(txin.script_sig)) + txin.script_sig + txin.sequence.to_bytes(4, "little")
        out += _varint(len(self.outputs)) + b"".join(txout.serialize() for txout in self.outputs)
        if segwit:
            for txin in self.inputs:
                out += _varint(len(txin.witness)) + b"".join(_varint(len(item)) + item for item in txin.witness)
        return out + self.locktime.to_bytes(4, "little")

    def txid(self) -> str:
        return sha256d(self.serialize(witness=False))[::-1].hex()

    def vsize(self) -> int:
        weight = 3 * len(self.serialize(witness=False)) + len(self.serialize())
        return (weight + 3) // 4

    def sighash_v0(self, index: int, script_code: bytes, value: int) -> bytes:
        """BIP143 signature hash for segwit version 0 input `index`, SIGHASH_ALL."""
        txin = self.inputs[index]
        preimage = (
            self.version.to_bytes(4, "little")
            + sha256d(b"".join(i.outpoint() for i in self.inputs))
            + sha256d(b"".join(i.sequence.to_bytes(4, "little") for i in self.inputs))
            + txin.outpoint()
            + script_code
            + value.to_bytes(8, "little")
            + txin.sequence.to_bytes(4, "little")
            + sha256d(b"".join(o.serialize() for o in self.outputs))
            + self.locktime.to_bytes(4, "little")
            + SIGHASH_ALL.to_bytes(4, "little")
        )
        return sha256d(preimage)


def sign_digest(private_key: bytes, digest: bytes) -> bytes:
    """DER ECDSA signature over a 32-byte digest: RFC 6979 nonce, low S (BIP146)."""
    key = ec.derive_private_key(int.from_bytes(private_key, "big"), ec.SECP256K1())
    der = key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()), deterministic_signing=True))
    r, s = decode_dss_signature(der)
    return encode_dss_signature(r, min(s, SECP256K1_ORDER - s))


@dataclass(frozen=True)
class Utxo:
    txid: str
    vout: int
    value: int
    confirmed: bool = True


@dataclass(frozen=True)
class TxSummary:
    """One transaction, as it affects one address."""

    txid: str
    amount: int  # net sats for the address: positive = received, negative = sent (fee included)
    fee: int
    confirmed: bool
    block_time: int | None  # unix time of the block, None while unconfirmed


def summarize(tx: dict, address: str) -> TxSummary:
    """Net effect of an Esplora transaction record on `address`."""
    received = sum(out["value"] for out in tx["vout"] if out.get("scriptpubkey_address") == address)
    spent = sum(
        txin["prevout"]["value"]
        for txin in tx["vin"]
        if (txin.get("prevout") or {}).get("scriptpubkey_address") == address  # coinbase inputs have no prevout
    )
    status = tx["status"]
    return TxSummary(tx["txid"], received - spent, tx.get("fee", 0), status["confirmed"], status.get("block_time"))


@dataclass
class Spend:
    """A signed payment, ready to broadcast."""

    tx: Transaction
    from_address: str
    to_address: str
    amount: int
    fee: int
    change: int


def build_spend(private_key: bytes, utxos: list[Utxo], to_address: str, amount: int | str, fee_rate: int) -> Spend:
    """Spend every coin of the wallet: `amount` sats (or "all") to `to_address`, change back to the wallet."""
    if not utxos:
        raise BitcoinError("the wallet has no coins on this network yet; send it some from a faucet first")
    if not 1 <= fee_rate <= MAX_FEE_RATE:
        raise BitcoinError(f"fee rate must be 1-{MAX_FEE_RATE} sat/vB")
    pubkey = public_key_compressed(private_key)
    pubkey_hash = hash160(pubkey)
    own_script, to_script = p2wpkh_script(pubkey_hash), address_to_script(to_address)
    total = sum(utxo.value for utxo in utxos)
    inputs = [TxIn(utxo.txid, utxo.vout, utxo.value) for utxo in utxos]

    def fee_for(outputs: list[TxOut]) -> int:
        # size with the largest possible signature (72 bytes) and the 33-byte public key
        draft = Transaction([dataclasses.replace(i, witness=[bytes(72), bytes(33)]) for i in inputs], outputs)
        return math.ceil(draft.vsize() * fee_rate)

    if amount == "all":
        fee, change = fee_for([TxOut(0, to_script)]), 0
        amount = total - fee
        if amount < DUST_LIMIT:
            raise BitcoinError(f"the balance ({total} sats) is too small to pay the {fee}-sat fee")
        outputs = [TxOut(amount, to_script)]
    else:
        if amount < DUST_LIMIT:
            raise BitcoinError(f"amount must be at least {DUST_LIMIT} sats")
        fee = fee_for([TxOut(amount, to_script), TxOut(0, own_script)])
        change = total - amount - fee
        if change >= DUST_LIMIT:
            outputs = [TxOut(amount, to_script), TxOut(change, own_script)]
        else:
            # no change output; anything left below the dust limit goes to the fee
            fee = fee_for([TxOut(amount, to_script)])
            if total - amount < fee:
                raise BitcoinError(f"not enough coins: the wallet has {total} sats, this needs {amount} + {fee} fee")
            fee, change = total - amount, 0
            outputs = [TxOut(amount, to_script)]

    tx = Transaction(inputs, outputs)
    script_code = b"\x19\x76\xa9\x14" + pubkey_hash + b"\x88\xac"  # BIP143 scriptCode for P2WPKH
    for index, txin in enumerate(tx.inputs):
        signature = sign_digest(private_key, tx.sighash_v0(index, script_code, txin.value))
        txin.witness = [signature + bytes([SIGHASH_ALL]), pubkey]
    return Spend(tx, wallet_address(pubkey_hash), to_address, amount, fee, change)


# --- network ---


class Esplora:
    """Minimal client for the Esplora REST API that mempool.space runs for each test network."""

    def __init__(self, network: str = DEFAULT_NETWORK, *, timeout: float = 30):
        if network not in NETWORKS:
            raise BitcoinError(f"unknown network '{network}' (choose from {', '.join(NETWORKS)})")
        self.network = network
        self.site = NETWORKS[network]
        self.timeout = timeout

    def utxos(self, address: str) -> list[Utxo]:
        coins = json.loads(self._call(f"/address/{address}/utxo"))
        return [Utxo(c["txid"], c["vout"], c["value"], c["status"]["confirmed"]) for c in coins]

    def history(self, address: str) -> list[TxSummary]:
        """Recent transactions touching the address, newest first (unconfirmed ones on top)."""
        return [summarize(tx, address) for tx in json.loads(self._call(f"/address/{address}/txs"))]

    def fee_rate(self) -> int:
        """Recommended sat/vB for confirmation within about half an hour."""
        return max(1, math.ceil(json.loads(self._call("/v1/fees/recommended"))["halfHourFee"]))

    def broadcast(self, raw_hex: str) -> str:
        """Send a signed transaction to the network. Returns its txid."""
        return self._call("/tx", data=raw_hex.encode("ascii")).strip()

    def tx_url(self, txid: str) -> str:
        return f"{self.site}/tx/{txid}"

    def address_url(self, address: str) -> str:
        return f"{self.site}/address/{address}"

    def _call(self, path: str, data: bytes | None = None) -> str:
        request = urllib.request.Request(
            f"{self.site}/api{path}", data=data, headers={"User-Agent": "qvault", "Content-Type": "text/plain"}
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.read().decode("utf-8")
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace").strip()
            raise BitcoinError(f"{self.network} refused the request ({error.code}): {detail[:300]}") from None
        except (urllib.error.URLError, TimeoutError) as error:
            raise BitcoinError(f"could not reach {self.site}: {getattr(error, 'reason', error)}") from None
