"""The vault: joins the storage path and the access path.

On disk a vault is a directory:

    vault.json    ML-KEM-768 public key, password-sealed ML-KEM seed, registered clients
    entries.json  one encrypted record per wallet key (no plaintext public keys)
    nonces.json   nonces of recently accepted requests (replay protection)
    audit.log     hash-chained record of every store, release and send attempt
"""

from __future__ import annotations

import re
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey

from .access import DEFAULT_MAX_AGE, NonceStore, client_id, verify_request
from .audit import AuditLog
from .bitcoin import BitcoinError, Esplora, Spend, address_for_fingerprint, address_for_key, build_spend
from .errors import AccessDenied, IntegrityError, VaultError, WrongPassword
from .storage import DEFAULT_SCRYPT_N, FORMAT, decrypt_entry, encrypt_entry, open_with_password, seal_with_password
from .util import b64d, b64e, read_json, write_json
from .wallet import fingerprint

WALLET_ID = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class Vault:
    def __init__(self, path: Path, config: dict):
        self.path = path
        self._config = config
        self.audit = AuditLog(path / "audit.log")
        self.nonces = NonceStore(path / "nonces.json")

    @classmethod
    def create(
        cls, path: Path | str, password: str, *, scrypt_n: int = DEFAULT_SCRYPT_N, max_request_age: int = DEFAULT_MAX_AGE
    ) -> Vault:
        path = Path(path)
        if (path / "vault.json").exists():
            raise VaultError(f"a vault already exists at {path}")
        path.mkdir(parents=True, exist_ok=True)
        kem_key = MLKEM768PrivateKey.generate()
        config = {
            "format": FORMAT,
            "kem": "ML-KEM-768",
            "kem_public_key": b64e(kem_key.public_key().public_bytes_raw()),
            "sealed_kem_seed": seal_with_password(kem_key.private_bytes_raw(), password, label="kem-seed", scrypt_n=scrypt_n),
            "max_request_age": max_request_age,
            "clients": {},
        }
        write_json(path / "vault.json", config)
        write_json(path / "entries.json", {})
        vault = cls(path, config)
        vault.audit.append("vault_created", kem="ML-KEM-768")
        return vault

    @classmethod
    def open(cls, path: Path | str) -> Vault:
        path = Path(path)
        if not (path / "vault.json").exists():
            raise VaultError(f"no vault found at {path} (run 'init' first)")
        return cls(path, read_json(path / "vault.json"))

    # --- clients ---

    def register_client(self, public_key_bytes: bytes, name: str) -> str:
        cid = client_id(MLDSA65PublicKey.from_public_bytes(public_key_bytes))
        self._config["clients"][cid] = {"name": name, "public_key": b64e(public_key_bytes)}
        write_json(self.path / "vault.json", self._config)
        self.audit.append("client_registered", client_id=cid, name=name)
        return cid

    def clients(self) -> dict[str, MLDSA65PublicKey]:
        return {
            cid: MLDSA65PublicKey.from_public_bytes(b64d(info["public_key"]))
            for cid, info in self._config["clients"].items()
        }

    def client_names(self) -> dict[str, str]:
        return {cid: info["name"] for cid, info in self._config["clients"].items()}

    # --- storage path ---

    def store(self, wallet_id: str, private_key: bytes) -> str:
        """Encrypt a wallet key into the vault. Needs no password. Returns its fingerprint."""
        if not WALLET_ID.match(wallet_id):
            raise VaultError("wallet id must be 1-64 characters: letters, digits, '.', '_' or '-'")
        fp = fingerprint(private_key)
        entries = self._entries()
        if wallet_id in entries:
            raise VaultError(f"wallet '{wallet_id}' is already stored")
        public_key = MLKEM768PublicKey.from_public_bytes(b64d(self._config["kem_public_key"]))
        entries[wallet_id] = {**encrypt_entry(public_key, wallet_id, private_key), "fingerprint": fp}
        write_json(self.path / "entries.json", entries)
        self.audit.append("stored", wallet_id=wallet_id, fingerprint=fp)
        return fp

    def wallets(self) -> dict[str, str]:
        return {wallet_id: entry["fingerprint"] for wallet_id, entry in self._entries().items()}

    def address(self, wallet_id: str) -> str:
        """The wallet's Bitcoin test-network address, derived from its stored fingerprint."""
        entry = self._entries().get(wallet_id)
        if entry is None:
            raise VaultError(f"no wallet '{wallet_id}' in this vault")
        return address_for_fingerprint(entry["fingerprint"])

    # --- access path ---

    def release(self, request: dict, password: str, *, now: float | None = None) -> bytes:
        """Verify a signed release request and only then decrypt. Every attempt is audited."""
        cid, wallet_id = _claimed_ids(request)
        secret = self._authorised_secret(request, password, "release", now)
        self.audit.append("released", client_id=cid, wallet_id=wallet_id)
        return secret

    def prepare_send(
        self, request: dict, password: str, *, chain_for=Esplora, now: float | None = None
    ) -> tuple[Spend, Esplora]:
        """Verify a signed send request, then sign exactly the payment it authorises.

        The wallet key is decrypted only inside this method and never leaves it:
        the caller gets a signed transaction, not the key. `chain_for(network)`
        returns the client for the network the owner signed for.
        """
        cid, wallet_id = _claimed_ids(request)
        secret = self._authorised_secret(request, password, "send", now)
        payload = request["payload"]
        chain = chain_for(payload["network"])
        try:
            utxos = chain.utxos(address_for_key(secret))
            spend = build_spend(secret, utxos, payload["to"], payload["amount"], payload["fee_rate"])
        except BitcoinError as error:
            self.audit.append("send_failed", client_id=cid, wallet_id=wallet_id, reason=str(error))
            raise
        self.audit.append(
            "signed_tx", client_id=cid, wallet_id=wallet_id, network=chain.network,
            txid=spend.tx.txid(), to=spend.to_address, amount=spend.amount, fee=spend.fee,
        )
        return spend, chain

    def broadcast(self, spend: Spend, chain: Esplora) -> str:
        """Send a transaction signed by prepare_send to its network. Returns the txid."""
        try:
            txid = chain.broadcast(spend.tx.serialize().hex())
        except BitcoinError as error:
            self.audit.append("broadcast_failed", network=chain.network, txid=spend.tx.txid(), reason=str(error))
            raise
        self.audit.append("broadcast", network=chain.network, txid=txid)
        return txid

    def _authorised_secret(self, request: dict, password: str, action: str, now: float | None) -> bytes:
        """Checks 1-5 of the access path, the action, then decryption. Denials are audited."""
        cid, wallet_id = _claimed_ids(request)
        try:
            payload = verify_request(request, self.clients(), self.nonces, now=now, max_age=self._config["max_request_age"])
            if payload["action"] != action:
                raise AccessDenied("wrong_action", f"this request authorises '{payload['action']}', not '{action}'")
            entry = self._entries().get(wallet_id)
            if entry is None:
                raise AccessDenied("unknown_wallet", f"no wallet '{wallet_id}' in this vault")
            return self._decrypt(wallet_id, entry, password)
        except AccessDenied as denied:
            self.audit.append("denied", client_id=cid, wallet_id=wallet_id, reason=denied.reason)
            raise

    def _decrypt(self, wallet_id: str, entry: dict, password: str) -> bytes:
        try:
            seed = open_with_password(self._config["sealed_kem_seed"], password, label="kem-seed")
        except WrongPassword:
            raise AccessDenied("bad_password", "vault password is wrong") from None
        try:
            secret = decrypt_entry(MLKEM768PrivateKey.from_seed_bytes(seed), wallet_id, entry)
            if fingerprint(secret) != entry["fingerprint"]:
                raise IntegrityError("released key does not match its stored fingerprint")
        except (IntegrityError, ValueError) as error:
            raise AccessDenied("integrity", str(error)) from None
        return secret

    def _entries(self) -> dict:
        return read_json(self.path / "entries.json")


def _claimed_ids(request) -> tuple[str | None, str | None]:
    """Client and wallet ids as the request states them, for the audit log (not yet verified)."""
    payload = request.get("payload") if isinstance(request, dict) else None
    cid = request.get("client_id") if isinstance(request, dict) else None
    wallet_id = payload.get("wallet_id") if isinstance(payload, dict) else None
    return (cid if isinstance(cid, str) else None, wallet_id if isinstance(wallet_id, str) else None)
