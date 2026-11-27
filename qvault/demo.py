"""Scripted end-to-end demonstration for the evaluation: `python -m qvault demo`.

Runs the whole storage and access path, then every attack the vault is meant
to stop, and checks that each one is refused for the right reason.
"""

from __future__ import annotations

import shutil
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from .access import make_request
from .audit import AuditLog
from .errors import AccessDenied
from .util import b64d, b64e, read_json, write_json
from .vault import Vault
from .wallet import generate_wallet_key, public_key_compressed

VAULT_PASSWORD = "demo-vault-password"
DEMO_SCRYPT_N = 2**14  # lower than the real default so the demo runs instantly


def run_demo(directory: Path | None = None) -> int:
    """Run every scenario. Returns how many did not behave as expected (0 = all good)."""
    if directory is None:
        with tempfile.TemporaryDirectory(prefix="qvault-demo-") as tmp:
            return _run(Path(tmp))
    return _run(directory)


def _run(root: Path) -> int:
    vault_dir = root / "vault"
    results = []
    numbers = iter(range(1, 100))

    def _step(title: str) -> None:
        print(f"\n[{next(numbers)}] {title}")

    _step("Create the vault: ML-KEM-768 key pair, private seed sealed with scrypt + AES-256-GCM")
    vault = Vault.create(vault_dir, VAULT_PASSWORD, scrypt_n=DEMO_SCRYPT_N)
    print(f"  vault directory: {vault_dir}")

    _step("The owner's phone makes an ML-DSA-65 signing key; the vault registers its public key")
    owner = MLDSA65PrivateKey.generate()
    print(f"  client id: {vault.register_client(owner.public_key().public_bytes_raw(), 'owner-phone')}")

    _step("Store a secp256k1 wallet key (uses only the vault's public key, no password)")
    wallet_key = generate_wallet_key()
    fp = vault.store("btc-main", wallet_key)
    print(f"  wallet public key : {public_key_compressed(wallet_key).hex()}")
    print(f"  stored fingerprint: {fp[:32]}...")

    _step("What an attacker who copies ('harvests') the vault directory gets")
    entry = read_json(vault_dir / "entries.json")["btc-main"]
    print(f"  ML-KEM-768 ciphertext: {len(b64d(entry['kem_ciphertext']))} bytes")
    print(f"  AES-256-GCM ciphertext: {len(b64d(entry['ciphertext']))} bytes (32-byte key + 16-byte tag)")
    print("  secp256k1 public key: not on disk, only its SHA-256 fingerprint,")
    print("  so there is nothing for Shor's algorithm to work on.")

    _step("Owner sends a valid signed release request")
    request = make_request(owner, "btc-main")
    released = vault.release(request, VAULT_PASSWORD)
    ok = released == wallet_key
    print(f"  [{'RELEASED' if ok else 'FAIL'}] released key matches the original: {ok}")
    results.append(ok)

    _step("Attacker replays the same request")
    results.append(_expect_denied("replay", lambda: vault.release(request, VAULT_PASSWORD)))

    _step("Attacker edits the request's nonce to get past replay protection")
    forged = {**request, "payload": {**request["payload"], "nonce": "00" * 16}}
    results.append(_expect_denied("bad_signature", lambda: vault.release(forged, VAULT_PASSWORD)))

    _step("Attacker signs a request with their own, unregistered ML-DSA key")
    intruder = make_request(MLDSA65PrivateKey.generate(), "btc-main")
    results.append(_expect_denied("unknown_client", lambda: vault.release(intruder, VAULT_PASSWORD)))

    _step("A genuine request captured 10 minutes ago is used now")
    stale = make_request(owner, "btc-main", now=time.time() - 600)
    results.append(_expect_denied("expired", lambda: vault.release(stale, VAULT_PASSWORD)))

    _step("Genuine request, but the wrong vault password")
    results.append(_expect_denied("bad_password", lambda: vault.release(make_request(owner, "btc-main"), "guess")))

    _step("Attacker flips one bit of the stored ciphertext")
    entries_path = vault_dir / "entries.json"
    original = read_json(entries_path)
    tampered = bytearray(b64d(original["btc-main"]["ciphertext"]))
    tampered[0] ^= 0x01
    write_json(entries_path, {"btc-main": {**original["btc-main"], "ciphertext": b64e(bytes(tampered))}})
    results.append(_expect_denied("integrity", lambda: vault.release(make_request(owner, "btc-main"), VAULT_PASSWORD)))
    write_json(entries_path, original)

    _step("Audit log: every attempt above was recorded, hash-chained")
    for record in vault.audit.records():
        detail = record.get("reason") or record.get("wallet_id") or record.get("name") or record.get("kem") or ""
        print(f"  {record['event']:<18} {detail}")
    intact = vault.audit.verify() is None
    print(f"  [{'OK' if intact else 'FAIL'}] hash chain intact: {intact}")
    results.append(intact)

    _step("Someone edits the log to hide a denial (on a copy)")
    copy = vault_dir / "audit-tampered.log"
    shutil.copy(vault_dir / "audit.log", copy)
    text = copy.read_text(encoding="utf-8")
    copy.write_text(text.replace('"event": "denied"', '"event": "released"', 1), encoding="utf-8")
    broken = AuditLog(copy).verify()
    print(f"  [{'DETECTED' if broken else 'FAIL'}] chain broken at line {broken}")
    results.append(broken is not None)

    passed = sum(results)
    print(f"\n{passed}/{len(results)} scenarios behaved as expected.")
    return len(results) - passed


def _expect_denied(reason: str, action) -> bool:
    try:
        action()
    except AccessDenied as denied:
        ok = denied.reason == reason
        print(f"  [DENIED] {denied}" + ("" if ok else f"  <-- expected '{reason}'"))
        return ok
    print("  [FAIL] the request was accepted")
    return False
