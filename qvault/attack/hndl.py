"""Harvest now, decrypt later (HNDL): an attacker copies wallets today and waits for Q-day.

Three wallets protect the same kind of secret, a 32-byte secp256k1 wallet key:

1. classical ECIES   secp256k1 ECDH -> HKDF-SHA256 -> AES-256-GCM, decryption key sealed under a password
2. classical RSA     AES-256-GCM key wrapped with RSA-2048-OAEP, RSA key sealed under a password
3. Quantum Vault     the real qvault code: ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM

The attacker copies all three today. On Q-day it gets a quantum oracle that does
exactly what Shor's algorithm does: discrete logs (ECDLP) and factoring.

* For the toy curve and toy RSA modulus the oracle really runs Shor's algorithm (simulated).
* For real key sizes no quantum computer can do that yet, so the oracle is a
  SIMULATION: when a classical key is generated, its secret is escrowed with the
  oracle, and the oracle hands it back only when given the matching public key.
  That stands in for "Shor computes the private key from the public key", and the
  attacker then decrypts with ordinary cryptography code.
* Nothing is escrowed for ML-KEM, AES, SHA-256 or scrypt. Shor's algorithm finds
  periods of group functions (factoring, discrete logs); the lattice problem behind
  ML-KEM (Module-LWE) has no such structure, and for symmetric primitives the best
  known quantum attack is Grover's square-root search.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ..access import make_request
from ..bitcoin import SIGHASH_ALL, Utxo, address_for_key, build_spend, decode_segwit_address, hash160, HRP
from ..errors import IntegrityError, WrongPassword
from ..storage import decrypt_entry, open_with_password, seal_with_password
from ..util import b64d, b64e, read_json, write_json
from ..vault import Vault
from ..wallet import public_key_compressed
from . import shor
from .mathutil import TOY_CURVE, toy_generator

DEMO_SCRYPT_N = 2**14  # same as `qvault demo`: fast, and irrelevant to the quantum question
COMMON_PASSWORDS = ["123456", "password", "qwerty", "bitcoin", "letmein", "iloveyou", "admin", "welcome",
                    "monkey", "password1"]


class NotBreakable(Exception):
    """The quantum oracle has no attack on this primitive."""


@dataclass
class OracleCall:
    target: str
    method: str  # "Shor (simulated quantum circuit)" or "SIMULATED ORACLE (escrow)"
    outcome: str


class QuantumOracle:
    """A cryptographically relevant quantum computer, as far as this simulation needs one."""

    def __init__(self, *, backend: str = "auto", shots: int = 512, seed: int = 2026):
        self._ec_escrow: dict[bytes, int] = {}
        self._rsa_escrow: dict[int, tuple[int, int]] = {}
        self.backend, self.shots, self.seed = backend, shots, seed
        self.log: list[OracleCall] = []

    # Key generation hooks: the simulation's stand-in for "Shor could compute this later".
    def escrow_ec(self, public_bytes: bytes, scalar: int) -> None:
        self._ec_escrow[public_bytes] = scalar

    def escrow_rsa(self, n: int, p: int, q: int) -> None:
        self._rsa_escrow[n] = (p, q)

    def ecdlp_secp256k1(self, public_bytes: bytes) -> int:
        """Private scalar for a secp256k1 public key. SIMULATED ORACLE: no machine can do this today."""
        scalar = self._ec_escrow.get(public_bytes)
        if scalar is None:
            self.log.append(OracleCall("secp256k1 public key", "SIMULATED ORACLE", "unknown key"))
            raise NotBreakable("no public key of this form was harvested")
        recomputed = ec.derive_private_key(scalar, ec.SECP256K1()).public_key()
        assert recomputed.public_bytes(Encoding.X962, PublicFormat.CompressedPoint) == public_bytes or \
            recomputed.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint) == public_bytes
        self.log.append(OracleCall("secp256k1 public key", "SIMULATED ORACLE (stands in for Shor's ECDLP)", "private key"))
        return scalar

    def factor_rsa(self, n: int) -> tuple[int, int]:
        if n < 64:  # toy modulus: really run Shor's factoring (simulated circuit)
            result = shor.factor(n, shots=self.shots, seed=self.seed, backend=self.backend)
            if not result.success:
                raise NotBreakable(f"Shor's algorithm did not factor {n} this run")
            self.log.append(OracleCall(f"RSA modulus N={n}", f"Shor (simulated quantum circuit, {result.backend})",
                                       f"{result.factors[0]} x {result.factors[1]}"))
            return result.factors
        pq = self._rsa_escrow.get(n)
        if pq is None:
            raise NotBreakable("unknown modulus")
        assert pq[0] * pq[1] == n
        self.log.append(OracleCall(f"RSA-{n.bit_length()} modulus", "SIMULATED ORACLE (stands in for Shor's factoring)",
                                   "p and q"))
        return pq

    def ecdlp_toy(self, Q) -> int:
        G = toy_generator()
        n = TOY_CURVE.order(G)
        result = shor.ecdlp(TOY_CURVE, G, Q, n, shots=self.shots, seed=self.seed, backend=self.backend)
        if not result.success:
            raise NotBreakable("Shor's algorithm did not find the key this run")
        self.log.append(OracleCall(f"toy-curve public key {Q}", f"Shor (simulated quantum circuit, {result.backend})",
                                   f"k = {result.secret}"))
        return result.secret

    def attack_lattice(self, what: str) -> None:
        self.log.append(OracleCall(what, "none", "no attack: Shor's algorithm does not apply to Module-LWE"))
        raise NotBreakable(
            f"{what}: ML-KEM rests on Module-LWE, a lattice problem with no hidden group period for Shor's "
            "algorithm to find; no efficient quantum attack is known (FIPS 203, NIST category 3)"
        )

    def attack_symmetric(self, what: str, bits: int) -> None:
        self.log.append(OracleCall(what, "Grover (bound only)", f"about 2^{bits // 2} evaluations"))
        raise NotBreakable(f"{what}: Grover's search needs about 2^{bits // 2} evaluations; out of reach")


# --- the classical baselines ---


def _hkdf(secret: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(secret)


def create_ecies_wallet(path: Path, wallet_key: bytes, password: str, oracle: QuantumOracle) -> dict:
    static = ec.generate_private_key(ec.SECP256K1())
    ephemeral = ec.generate_private_key(ec.SECP256K1())
    static_pub = static.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    eph_pub = ephemeral.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    key = _hkdf(ephemeral.exchange(ec.ECDH(), static.public_key()), b"classic-ecies/v1")
    nonce = os.urandom(12)
    data = {
        "scheme": "ECIES: secp256k1 ECDH -> HKDF-SHA256 -> AES-256-GCM",
        "static_public_key": static_pub.hex(),
        "ephemeral_public_key": eph_pub.hex(),
        "nonce": b64e(nonce),
        "ciphertext": b64e(AESGCM(key).encrypt(nonce, wallet_key, b"classic-ecies/v1")),
        "sealed_static_private_key": seal_with_password(
            static.private_numbers().private_value.to_bytes(32, "big"), password, label="classic-ecies", scrypt_n=DEMO_SCRYPT_N),
    }
    oracle.escrow_ec(static_pub, static.private_numbers().private_value)
    oracle.escrow_ec(eph_pub, ephemeral.private_numbers().private_value)
    write_json(path, data)
    return data


def create_rsa_wallet(path: Path, wallet_key: bytes, password: str, oracle: QuantumOracle) -> dict:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.private_numbers()
    aes_key, nonce = AESGCM.generate_key(256), os.urandom(12)
    wrapped = private.public_key().encrypt(aes_key, _oaep())
    pem = private.private_bytes(Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    data = {
        "scheme": "AES-256-GCM key wrapped with RSA-2048-OAEP",
        "rsa_n": format(numbers.public_numbers.n, "x"),
        "rsa_e": numbers.public_numbers.e,
        "wrapped_key": b64e(wrapped),
        "nonce": b64e(nonce),
        "ciphertext": b64e(AESGCM(aes_key).encrypt(nonce, wallet_key, b"classic-rsa/v1")),
        "sealed_rsa_private_key": seal_with_password(pem, password, label="classic-rsa", scrypt_n=DEMO_SCRYPT_N),
    }
    oracle.escrow_rsa(numbers.public_numbers.n, numbers.p, numbers.q)
    write_json(path, data)
    return data


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def crack_ecies_wallet(path: Path, oracle: QuantumOracle) -> bytes:
    """Q-day: recover the static private key from its public key, redo ECDH, decrypt. No password used."""
    data = read_json(path)
    scalar = oracle.ecdlp_secp256k1(bytes.fromhex(data["static_public_key"]))
    static = ec.derive_private_key(scalar, ec.SECP256K1())
    eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes.fromhex(data["ephemeral_public_key"]))
    key = _hkdf(static.exchange(ec.ECDH(), eph_pub), b"classic-ecies/v1")
    return AESGCM(key).decrypt(b64d(data["nonce"]), b64d(data["ciphertext"]), b"classic-ecies/v1")


def crack_rsa_wallet(path: Path, oracle: QuantumOracle) -> bytes:
    """Q-day: factor N, rebuild the RSA private key from p and q alone, unwrap, decrypt."""
    data = read_json(path)
    n, e = int(data["rsa_n"], 16), data["rsa_e"]
    p, q = oracle.factor_rsa(n)
    d = pow(e, -1, (p - 1) * (q - 1))
    private = rsa.RSAPrivateNumbers(
        p, q, d, rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q), rsa.RSAPublicNumbers(e, n)
    ).private_key()
    aes_key = private.decrypt(b64d(data["wrapped_key"]), _oaep())
    return AESGCM(aes_key).decrypt(b64d(data["nonce"]), b64d(data["ciphertext"]), b"classic-rsa/v1")


# --- toy wallets the oracle really breaks with simulated Shor ---


def toy_ecies(wallet_key: bytes, rng) -> dict:
    """ECIES on the toy curve: what the secp256k1 wallet looks like at a size Shor can be simulated on."""
    G = toy_generator()
    n = TOY_CURVE.order(G)
    d, e = rng.randrange(1, n), rng.randrange(1, n)
    Q, E = TOY_CURVE.mul(d, G), TOY_CURVE.mul(e, G)
    shared = TOY_CURVE.mul(e, Q)
    key, nonce = _hkdf(repr(shared).encode(), b"toy-ecies"), os.urandom(12)
    return {"static_public": Q, "ephemeral_public": E, "nonce": nonce,
            "ciphertext": AESGCM(key).encrypt(nonce, wallet_key, b"toy-ecies"), "_d": d}


def crack_toy_ecies(wallet: dict, oracle: QuantumOracle) -> bytes:
    d = oracle.ecdlp_toy(wallet["static_public"])
    shared = TOY_CURVE.mul(d, wallet["ephemeral_public"])
    key = _hkdf(repr(shared).encode(), b"toy-ecies")
    return AESGCM(key).decrypt(wallet["nonce"], wallet["ciphertext"], b"toy-ecies")


def toy_rsa(secret: int, N: int = 35, e: int = 5) -> dict:
    """Textbook RSA with a toy modulus wrapping a small seed; the AES key is HKDF(seed)."""
    return {"N": N, "e": e, "c": pow(secret, e, N)}


def crack_toy_rsa(wallet: dict, oracle: QuantumOracle) -> int:
    p, q = oracle.factor_rsa(wallet["N"])
    d = pow(wallet["e"], -1, (p - 1) * (q - 1))
    return pow(wallet["c"], d, wallet["N"])


# --- the post-quantum vault under the same attacker ---


@dataclass
class VaultAttack:
    files: list[str]
    secp256k1_public_key_found: bool
    attempts: list[tuple[str, str]] = field(default_factory=list)  # (what was tried, outcome)
    recovered: bytes | None = None


def attack_pqc_vault(copy: Path, wallet_public_key: bytes, oracle: QuantumOracle) -> VaultAttack:
    """Everything a Q-day attacker can try against a harvested copy of a Quantum Vault directory."""
    files = sorted(p.name for p in copy.iterdir() if p.is_file())
    blob = b"".join(p.read_bytes() for p in copy.iterdir() if p.is_file())
    pub_forms = [wallet_public_key, wallet_public_key.hex().encode(), b64e(wallet_public_key).encode()]
    result = VaultAttack(files, any(form in blob for form in pub_forms))
    config, entries = read_json(copy / "vault.json"), read_json(copy / "entries.json")

    # 1. Shor on the wallet's secp256k1 public key: the vault never stored it.
    if result.secp256k1_public_key_found:
        result.attempts.append(("Shor on the stored secp256k1 public key", "public key present (unexpected)"))
    else:
        result.attempts.append(("Shor on the wallet's secp256k1 public key",
                                "not possible: only SHA-256(public key) is stored; Grover preimage ~2^128"))
    # 2. Shor on the ML-KEM-768 public key / KEM ciphertexts.
    try:
        oracle.attack_lattice("ML-KEM-768 public key and KEM ciphertexts")
    except NotBreakable as why:
        result.attempts.append(("quantum attack on ML-KEM-768", str(why)))
    # 3. Grover on the AES-256-GCM entry key.
    try:
        oracle.attack_symmetric("AES-256-GCM entry key", 256)
    except NotBreakable as why:
        result.attempts.append(("Grover on AES-256-GCM", str(why)))
    # 4. A guessed ML-KEM key: decapsulation succeeds (implicit rejection) but AES-GCM rejects the result.
    wrong_kem = MLKEM768PrivateKey.generate()
    for wallet_id, entry in entries.items():
        try:
            result.recovered = decrypt_entry(wrong_kem, wallet_id, entry)
            result.attempts.append(("decrypt with a guessed ML-KEM key", "DECRYPTED (unexpected)"))
        except IntegrityError:
            result.attempts.append((f"decrypt '{wallet_id}' with a guessed ML-KEM key", "AES-GCM tag check failed"))
    # 5. Classical dictionary attack on the password-sealed ML-KEM seed (quantum doesn't help with scrypt much).
    sealed = config["sealed_kem_seed"]
    for guess in COMMON_PASSWORDS:
        try:
            open_with_password(sealed, guess, label="kem-seed")
            result.attempts.append(("dictionary attack on the sealed ML-KEM seed", f"password found: {guess}"))
            break
        except WrongPassword:
            continue
    else:
        result.attempts.append((f"dictionary attack on the sealed seed ({len(COMMON_PASSWORDS)} common passwords, scrypt)",
                                "no match"))
    return result


# --- on-chain exposure ---


@dataclass
class ChainExposure:
    address: str
    before_spend: str
    witness_public_key: str
    pubkey_matches_address: bool
    recovered_key_matches: bool
    theft_spend_signed: bool
    change_at_risk: int


def onchain_exposure(wallet_key: bytes, oracle: QuantumOracle) -> ChainExposure:
    """A vault wallet spends once (offline, nothing broadcast); its public key is now in the witness."""
    address = address_for_key(wallet_key)
    try:
        oracle.ecdlp_secp256k1(b"")  # the attacker only has the address: a hash, not a public key
        before = "unexpected"
    except NotBreakable:
        before = "safe: the address is HASH160(public key); Shor needs the key itself, Grover preimage ~2^80"
    attacker_address = address_for_key((2).to_bytes(32, "big"))
    spend = build_spend(wallet_key, [Utxo("ab" * 32, 0, 60_000)], attacker_address, 10_000, 2)
    witness_pub = spend.tx.inputs[0].witness[1]
    _, program = decode_segwit_address(HRP, address)
    oracle.escrow_ec(public_key_compressed(wallet_key), int.from_bytes(wallet_key, "big"))
    scalar = oracle.ecdlp_secp256k1(witness_pub)
    stolen = scalar.to_bytes(32, "big")
    # With the stolen key, sign away the change still sitting at the same address (built, never broadcast).
    theft = build_spend(stolen, [Utxo(spend.tx.txid(), 1, spend.change)], attacker_address, "all", 2)
    der = theft.tx.inputs[0].witness[0][:-1]
    script_code = b"\x19\x76\xa9\x14" + hash160(witness_pub) + b"\x88\xac"
    digest = theft.tx.sighash_v0(0, script_code, spend.change)
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), witness_pub)
    try:
        public.verify(der, digest, ec.ECDSA(Prehashed(hashes.SHA256())))
        signed = True
    except Exception:  # noqa: BLE001
        signed = False
    assert theft.tx.inputs[0].witness[0][-1] == SIGHASH_ALL
    return ChainExposure(address, before, witness_pub.hex(), hash160(witness_pub) == program,
                         stolen == wallet_key, signed, spend.change)


# --- the harvest itself ---


def harvest(sources: list[Path], dest: Path) -> list[Path]:
    """The attacker's copy, taken today."""
    dest.mkdir(parents=True, exist_ok=True)
    copies = []
    for src in sources:
        target = dest / src.name
        if src.is_dir():
            shutil.copytree(src, target)
        else:
            shutil.copy2(src, target)
        copies.append(target)
    return copies


def make_vault(root: Path, password: str, wallet_key: bytes) -> tuple[Vault, MLDSA65PrivateKey]:
    vault = Vault.create(root / "vault", password, scrypt_n=DEMO_SCRYPT_N)
    owner = MLDSA65PrivateKey.generate()
    vault.register_client(owner.public_key().public_bytes_raw(), "owner-phone")
    vault.store("btc-main", wallet_key)
    return vault, owner


def owner_can_release(vault: Vault, owner: MLDSA65PrivateKey, password: str) -> bytes:
    return vault.release(make_request(owner, "btc-main"), password)
