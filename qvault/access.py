"""Access path: signed, single-use release requests.

The wallet owner's device (the "client") holds an ML-DSA-65 signing key. To
get a wallet key out of the vault it signs a small request:

    {"action": "release", "wallet_id": ..., "timestamp": ..., "nonce": ...}

To make a payment instead, it signs the payment itself, and the vault signs
that exact Bitcoin transaction without ever showing the key:

    {"action": "send", "wallet_id": ..., "to": ..., "amount": ..., "fee_rate": ...,
     "network": ..., "timestamp": ..., "nonce": ...}

Before any decryption is attempted, the vault checks, in this order:

  1. the request is well-formed,
  2. it names a client key the vault has registered,
  3. the ML-DSA signature is valid over the exact request bytes,
  4. the timestamp is recent (no older than max_age, not from the future),
  5. the nonce has not been used before (replay protection).

Only correctly signed requests ever reach the nonce store, so an attacker
can't fill it with junk. A nonce only has to be remembered for max_age
seconds: after that, check 4 already rejects the request.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from .bitcoin import MAX_FEE_RATE, NETWORKS
from .errors import AccessDenied, VaultError
from .storage import DEFAULT_SCRYPT_N, FORMAT, open_with_password, seal_with_password
from .util import b64d, b64e, read_json, write_json

# FIPS 204 context string: a signature made for a vault request can't be
# passed off as a signature over anything else.
SIGNATURE_CONTEXT = b"qvault/v1/release-request"

DEFAULT_MAX_AGE = 120  # seconds a signed request stays valid
MAX_CLOCK_SKEW = 30  # seconds a timestamp may be ahead of the vault's clock
SEND_FIELDS = ("to", "amount", "fee_rate", "network")


def client_id(public_key: MLDSA65PublicKey) -> str:
    return hashlib.sha256(public_key.public_bytes_raw()).hexdigest()[:16]


def canonical(payload: dict) -> bytes:
    """The exact bytes that get signed: key order and spacing are fixed."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


# --- client side ---


def save_client_key(
    directory: Path, name: str, key: MLDSA65PrivateKey, password: str, *, scrypt_n: int = DEFAULT_SCRYPT_N
) -> tuple[Path, Path]:
    """Write NAME.key (password-sealed private seed) and NAME.pub (public key)."""
    directory.mkdir(parents=True, exist_ok=True)
    key_path = directory / f"{name}.key"
    pub_path = directory / f"{name}.pub"
    if key_path.exists():
        raise VaultError(f"{key_path} already exists")
    cid = client_id(key.public_key())
    sealed = seal_with_password(key.private_bytes_raw(), password, label="client-seed", scrypt_n=scrypt_n)
    write_json(key_path, {"format": FORMAT, "type": "ML-DSA-65 private key", "name": name, "client_id": cid, "sealed_seed": sealed})
    public_key = b64e(key.public_key().public_bytes_raw())
    write_json(pub_path, {"format": FORMAT, "type": "ML-DSA-65 public key", "name": name, "client_id": cid, "public_key": public_key})
    return key_path, pub_path


def load_client_key(path: Path, password: str) -> MLDSA65PrivateKey:
    seed = open_with_password(read_json(path)["sealed_seed"], password, label="client-seed")
    return MLDSA65PrivateKey.from_seed_bytes(seed)


def make_request(
    signing_key: MLDSA65PrivateKey, wallet_id: str, *, now: float | None = None, send: dict | None = None
) -> dict:
    """A signed request to release the key, or, with `send`, to make exactly one payment.

    `send` holds "to" (address), "amount" (sats, or "all"), "fee_rate" (sat/vB)
    and "network"; all of it is covered by the signature.
    """
    payload = {
        "action": "send" if send else "release",
        "wallet_id": wallet_id,
        "timestamp": int(time.time() if now is None else now),
        "nonce": os.urandom(16).hex(),
    }
    if send:
        payload.update({field: send[field] for field in SEND_FIELDS})
    signature = signing_key.sign(canonical(payload), SIGNATURE_CONTEXT)
    return {"client_id": client_id(signing_key.public_key()), "payload": payload, "signature": b64e(signature)}


# --- vault side ---


class NonceStore:
    """Nonces of accepted requests, kept only while they could still pass the age check."""

    def __init__(self, path: Path):
        self.path = path

    def check_and_add(self, nonce: str, timestamp: int, *, now: float, max_age: int) -> None:
        seen = read_json(self.path) if self.path.exists() else {}
        seen = {n: ts for n, ts in seen.items() if now - ts <= max_age}
        if nonce in seen:
            raise AccessDenied("replay", "this request has already been used")
        seen[nonce] = timestamp
        write_json(self.path, seen)


def verify_request(
    request: dict,
    clients: dict[str, MLDSA65PublicKey],
    nonces: NonceStore,
    *,
    now: float | None = None,
    max_age: int = DEFAULT_MAX_AGE,
) -> dict:
    """Run checks 1-5 above. Returns the verified payload or raises AccessDenied."""
    now = time.time() if now is None else now
    try:
        cid = request["client_id"]
        payload = request["payload"]
        signature = b64d(request["signature"])
        if not (
            isinstance(cid, str)
            and payload["action"] in ("release", "send")
            and isinstance(payload["wallet_id"], str)
            and isinstance(payload["timestamp"], int)
            and isinstance(payload["nonce"], str)
            and (payload["action"] == "release" or _valid_send(payload))
        ):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise AccessDenied("malformed", "request is missing fields or has the wrong format") from None

    public_key = clients.get(cid)
    if public_key is None:
        raise AccessDenied("unknown_client", f"client {cid} is not registered with this vault")

    try:
        public_key.verify(signature, canonical(payload), SIGNATURE_CONTEXT)
    except InvalidSignature:
        raise AccessDenied("bad_signature", "ML-DSA signature does not match the request") from None

    age = now - payload["timestamp"]
    if age > max_age:
        raise AccessDenied("expired", f"request is {int(age)} s old (limit {max_age} s)")
    if -age > MAX_CLOCK_SKEW:
        raise AccessDenied("from_future", f"request timestamp is {int(-age)} s ahead of the vault clock")

    nonces.check_and_add(payload["nonce"], payload["timestamp"], now=now, max_age=max_age)
    return payload


def _valid_send(payload: dict) -> bool:
    amount, fee_rate = payload["amount"], payload["fee_rate"]
    return (
        isinstance(payload["to"], str)
        and (amount == "all" or (type(amount) is int and amount > 0))
        and type(fee_rate) is int
        and 1 <= fee_rate <= MAX_FEE_RATE
        and payload["network"] in NETWORKS
    )
