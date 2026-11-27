"""Wallet backend for the desktop app: everything the window does, without any GUI code.

On one computer the app plays both roles from the design: it holds the
owner's ML-DSA-65 signing key (normally on the owner's phone) and the vault.
A payment still needs both factors: the owner-key password to sign the
request, and the vault password to unlock the wallet key.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from .access import load_client_key, make_request, save_client_key
from .bitcoin import DEFAULT_NETWORK, Esplora, Spend, TxSummary, address_for_fingerprint, address_to_script
from .errors import VaultError, WrongPassword
from .storage import DEFAULT_SCRYPT_N
from .util import read_json, write_json
from .vault import Vault
from .wallet import generate_wallet_key

SETTINGS_PATH = Path.home() / ".qvault" / "gui.json"

# Free test coins. Each faucet asks the person to solve a CAPTCHA.
FAUCETS = {
    "testnet4": [
        ("mempool.space", "https://mempool.space/testnet4/faucet"),
        ("faucet.testnet4.dev", "https://faucet.testnet4.dev/"),
        ("coinfaucet.eu", "https://coinfaucet.eu/en/btc-testnet4/"),
    ],
    "signet": [("signetfaucet.com", "https://signetfaucet.com/")],
    "testnet3": [("coinfaucet.eu", "https://coinfaucet.eu/en/btc-testnet/")],
}


class NoOwnerKey(VaultError):
    """The vault opened, but no registered owner key was found next to it."""


@dataclass(frozen=True)
class Balance:
    confirmed: int
    unconfirmed: int
    coins: int

    @property
    def total(self) -> int:
        return self.confirmed + self.unconfirmed


class WalletBackend:
    def __init__(self, vault: Vault, key_path: Path, *, network: str = DEFAULT_NETWORK, chain_for=Esplora):
        self.vault = vault
        self.key_path = Path(key_path)
        self.network = network
        self.chain_for = chain_for

    # --- setup ---

    @classmethod
    def create(
        cls, folder, vault_password: str, key_password: str, *, owner_name: str = "owner",
        scrypt_n: int = DEFAULT_SCRYPT_N, **options,
    ) -> WalletBackend:
        """A new vault in folder/vault, plus an owner signing key in folder/clients that the vault trusts."""
        folder = Path(folder)
        for existing in (folder / "vault" / "vault.json", folder / "clients" / f"{owner_name}.key"):
            if existing.exists():  # checked first, so a failure never leaves half a vault behind
                raise VaultError(f"{existing} already exists; choose an empty folder")
        vault = Vault.create(folder / "vault", vault_password, scrypt_n=scrypt_n)
        key = MLDSA65PrivateKey.generate()
        key_path, _ = save_client_key(folder / "clients", owner_name, key, key_password, scrypt_n=scrypt_n)
        vault.register_client(key.public_key().public_bytes_raw(), owner_name)
        return cls(vault, key_path, **options)

    @classmethod
    def open(cls, vault_dir, key_path=None, **options) -> WalletBackend:
        """Open a vault directory (the one holding vault.json) or the folder that contains it."""
        vault_dir = Path(vault_dir)
        if not (vault_dir / "vault.json").exists() and (vault_dir / "vault" / "vault.json").exists():
            vault_dir = vault_dir / "vault"
        vault = Vault.open(vault_dir)
        if key_path is None:
            key_path = find_owner_key(vault)
            if key_path is None:
                raise NoOwnerKey("no owner key for this vault was found in its 'clients' folder; choose the .key file")
        backend = cls(vault, key_path, **options)
        backend.use_key(key_path)
        return backend

    def use_key(self, key_path) -> None:
        """Switch to another owner key file. It must belong to a client this vault has registered."""
        key_path = Path(key_path)
        info = read_json(key_path)
        if info.get("client_id") not in self.vault.client_names():
            raise VaultError(f"{key_path.name} is not registered with this vault")
        self.key_path = key_path

    def chain(self):
        return self.chain_for(self.network)

    # --- wallets ---

    def wallets(self) -> list[tuple[str, str]]:
        """(wallet id, test-network address) for every stored wallet."""
        return [(wallet_id, address_for_fingerprint(fp)) for wallet_id, fp in self.vault.wallets().items()]

    def new_wallet(self, wallet_id: str) -> str:
        self.vault.store(wallet_id, generate_wallet_key())
        return self.vault.address(wallet_id)

    def import_wallet(self, wallet_id: str, private_key_hex: str) -> str:
        try:
            key = bytes.fromhex(private_key_hex.strip())
            self.vault.store(wallet_id, key)
        except ValueError:
            raise VaultError("the private key must be 64 hexadecimal characters (a valid secp256k1 key)") from None
        return self.vault.address(wallet_id)

    def balance(self, wallet_id: str) -> Balance:
        coins = self.chain().utxos(self.vault.address(wallet_id))
        return Balance(
            sum(c.value for c in coins if c.confirmed), sum(c.value for c in coins if not c.confirmed), len(coins)
        )

    def history(self, wallet_id: str) -> list[TxSummary]:
        return self.chain().history(self.vault.address(wallet_id))

    def fee_rate(self) -> int:
        return self.chain().fee_rate()

    # --- payments and release (both need both passwords) ---

    def prepare_send(
        self, wallet_id: str, to: str, amount: int | str, fee_rate: int, key_password: str, vault_password: str,
        *, progress=None,
    ) -> tuple[Spend, Esplora]:
        """Sign a payment request as the owner, then have the vault check it and sign the transaction.

        `progress(step)` is called after step 0 (the owner's ML-DSA-65 signature).
        """
        address_to_script(to)
        request = make_request(
            self._signing_key(key_password), wallet_id,
            send={"to": to, "amount": amount, "fee_rate": fee_rate, "network": self.network},
        )
        if progress:
            progress(0)
        return self.vault.prepare_send(request, vault_password, chain_for=self.chain_for)

    def broadcast(self, spend: Spend, chain) -> str:
        return self.vault.broadcast(spend, chain)

    def reveal_key(self, wallet_id: str, key_password: str, vault_password: str) -> str:
        """The access path from Phase II: a signed release request returns the raw private key (hex)."""
        request = make_request(self._signing_key(key_password), wallet_id)
        return self.vault.release(request, vault_password).hex()

    def audit(self) -> tuple[list[dict], int | None]:
        """(audit records, first broken line or None)."""
        broken = self.vault.audit.verify()
        try:
            records = self.vault.audit.records()
        except ValueError:
            records = []
        return records, broken

    def _signing_key(self, password: str) -> MLDSA65PrivateKey:
        try:
            return load_client_key(self.key_path, password)
        except WrongPassword:
            raise WrongPassword("wrong owner key password") from None


def find_owner_key(vault: Vault) -> Path | None:
    """The first .key file in the vault's sibling 'clients' folder that the vault has registered."""
    folder = vault.path.parent / "clients"
    registered = vault.client_names()
    for path in sorted(folder.glob("*.key")) if folder.is_dir() else []:
        try:
            if read_json(path).get("client_id") in registered:
                return path
        except (OSError, ValueError):
            continue
    return None


def load_settings(path: Path | None = None) -> dict:
    try:
        settings = read_json(path or SETTINGS_PATH)
    except (OSError, ValueError):
        return {}
    return settings if isinstance(settings, dict) else {}


def save_settings(settings: dict, path: Path | None = None) -> None:
    path = path or SETTINGS_PATH
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        write_json(path, settings)
    except OSError:
        pass  # remembering the last vault is a convenience, never a reason to fail
