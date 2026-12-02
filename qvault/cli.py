"""Command-line interface. Run `python -m qvault --help`.

Passwords are asked for interactively. For scripted runs they can come from
the QVAULT_PASSWORD (vault) and QVAULT_CLIENT_PASSWORD (client key)
environment variables instead.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from .access import load_client_key, make_request, save_client_key
from .bitcoin import DEFAULT_NETWORK, NETWORKS, Esplora, address_for_fingerprint, address_to_script
from .demo import run_demo
from .errors import AccessDenied, VaultError
from .storage import DEFAULT_SCRYPT_N
from .util import b64d, read_json, write_json
from .vault import Vault
from .wallet import generate_wallet_key, public_key_compressed

VAULT_PASSWORD_ENV = "QVAULT_PASSWORD"
CLIENT_PASSWORD_ENV = "QVAULT_CLIENT_PASSWORD"


def cmd_init(args) -> None:
    password = _password(VAULT_PASSWORD_ENV, "New vault password: ", confirm=True)
    vault = Vault.create(args.vault, password, scrypt_n=args.scrypt_n)
    print(f"[OK] created vault at {vault.path} (ML-KEM-768)")


def cmd_client_keygen(args) -> None:
    password = _password(CLIENT_PASSWORD_ENV, "New password for the client key: ", confirm=True)
    key = MLDSA65PrivateKey.generate()
    key_path, pub_path = save_client_key(Path(args.out_dir), args.name, key, password, scrypt_n=args.scrypt_n)
    print("[OK] ML-DSA-65 key pair written")
    print(f"  private (sealed): {key_path}")
    print(f"  public          : {pub_path}")


def cmd_register(args) -> None:
    pub = read_json(Path(args.pub))
    cid = Vault.open(args.vault).register_client(b64d(pub["public_key"]), pub["name"])
    print(f"[OK] registered client '{pub['name']}' ({cid})")


def cmd_store(args) -> None:
    if args.generate:
        key = generate_wallet_key()
    else:
        key = bytes.fromhex(getpass.getpass("Wallet private key (64 hex characters): ").strip())
    fp = Vault.open(args.vault).store(args.wallet_id, key)
    print(f"[OK] stored '{args.wallet_id}' (fingerprint {fp[:16]}...)")
    if args.generate:
        print(f"  wallet public key: {public_key_compressed(key).hex()}")
    print(f"  test-network address: {address_for_fingerprint(fp)}")


def cmd_list(args) -> None:
    vault = Vault.open(args.vault)
    print("Wallets:")
    for wallet_id, fp in vault.wallets().items():
        print(f"  {wallet_id:<24} fingerprint {fp[:16]}...  address {address_for_fingerprint(fp)}")
    print("Registered clients:")
    for cid, name in vault.client_names().items():
        print(f"  {cid}  {name}")


def cmd_address(args) -> None:
    address = Vault.open(args.vault).address(args.wallet_id)
    print(address)
    print(f"  explorer: {Esplora(args.network).address_url(address)}")
    print(f"  send it free {args.network} coins from a faucet, then check with 'balance'")


def cmd_balance(args) -> None:
    address = Vault.open(args.vault).address(args.wallet_id)
    utxos = Esplora(args.network).utxos(address)
    print(f"{args.wallet_id} on {args.network} ({address})")
    print(f"  confirmed  : {sum(u.value for u in utxos if u.confirmed):,} sats")
    print(f"  unconfirmed: {sum(u.value for u in utxos if not u.confirmed):,} sats")
    print(f"  coins      : {len(utxos)}")


def cmd_request(args) -> None:
    send = None
    if args.send_to:
        if args.amount is None:
            raise VaultError("--send-to needs --amount (sats, or 'all')")
        address_to_script(args.send_to)  # catch typos and mainnet addresses before signing
        fee_rate = args.fee_rate or Esplora(args.network).fee_rate()
        send = {"to": args.send_to, "amount": args.amount, "fee_rate": fee_rate, "network": args.network}
    elif args.amount is not None:
        raise VaultError("--amount needs --send-to")
    key = load_client_key(Path(args.key), _password(CLIENT_PASSWORD_ENV, "Client key password: "))
    write_json(Path(args.out), make_request(key, args.wallet_id, send=send))
    if send:
        amount = "everything" if send["amount"] == "all" else f"{send['amount']:,} sats"
        print(f"[OK] signed send request written to {args.out}")
        print(f"  {amount} from '{args.wallet_id}' to {send['to']} on {send['network']}, fee {send['fee_rate']} sat/vB")
    else:
        print(f"[OK] signed release request for '{args.wallet_id}' written to {args.out}")
    print("  single use; the vault refuses it after its age limit (120 s by default)")


def cmd_release(args) -> None:
    vault = Vault.open(args.vault)
    request = read_json(Path(args.request))
    key = vault.release(request, _password(VAULT_PASSWORD_ENV, "Vault password: "))
    print(f"[RELEASED] {request['payload']['wallet_id']}")
    print(f"  private key: {key.hex()}")


def cmd_send(args) -> int:
    vault = Vault.open(args.vault)
    request = read_json(Path(args.request))
    spend, chain = vault.prepare_send(request, _password(VAULT_PASSWORD_ENV, "Vault password: "), chain_for=Esplora)
    print(f"[SIGNED] {chain.network} transaction {spend.tx.txid()}")
    print(f"  from  : {spend.from_address}")
    print(f"  to    : {spend.to_address}")
    print(f"  amount: {spend.amount:,} sats")
    print(f"  fee   : {spend.fee:,} sats ({spend.tx.vsize()} vB)")
    if spend.change:
        print(f"  change: {spend.change:,} sats back to the vault wallet")
    print("  signed inside the vault: the wallet key was never shown or saved")
    if not args.yes and _ask("Broadcast it now? [y/N] ").lower() not in ("y", "yes"):
        print("Not sent. That request is now used up; sign a new one to try again.")
        return 0
    txid = vault.broadcast(spend, chain)
    print(f"[SENT] {txid}")
    print(f"  {chain.tx_url(txid)}")
    return 0


def cmd_audit(args) -> int:
    log = Vault.open(args.vault).audit
    broken = log.verify()
    if broken is not None:
        print(f"[TAMPERED] audit log chain is broken at line {broken}")
        return 3
    for record in log.records():
        extra = " ".join(f"{k}={v}" for k, v in record.items() if k not in ("time", "event", "prev"))
        print(f"  {record['time']}  {record['event']:<18} {extra}")
    print("[OK] hash chain intact")
    return 0


def cmd_demo(args) -> int:
    return 1 if run_demo(Path(args.dir) if args.dir else None) else 0


def cmd_attack(args) -> int:
    from .attack import SECTIONS, run_attack  # numpy/Qiskit are loaded only for the attack lab

    sections = SECTIONS if args.section == "all" else (args.section,)
    report = run_attack(sections, backend=args.backend, shots=args.shots, seed=args.seed,
                        save=Path(args.save) if args.save else None)
    return 1 if report.failures else 0


def cmd_gui(args) -> int:
    from .gui import main as run_gui  # Tkinter is loaded only when the window is wanted

    return run_gui(vault=args.vault, network=args.network)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="qvault", description="Quantum-Secure Crypto Vault (ML-KEM-768 + ML-DSA-65)")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, func, help_text):
        sub = commands.add_parser(name, help=help_text, description=help_text)
        sub.set_defaults(func=func)
        return sub

    def vault_arg(sub):
        sub.add_argument("--vault", default="vault", help="vault directory (default: ./vault)")

    def network_arg(sub):
        sub.add_argument(
            "--network", choices=list(NETWORKS), default=DEFAULT_NETWORK, help=f"test network (default: {DEFAULT_NETWORK})"
        )

    sub = command("init", cmd_init, "create a new vault")
    vault_arg(sub)
    sub.add_argument("--scrypt-n", type=int, default=DEFAULT_SCRYPT_N, help="scrypt cost for the vault password")

    sub = command("client-keygen", cmd_client_keygen, "create an ML-DSA-65 client signing key")
    sub.add_argument("--name", required=True, help="client name, e.g. owner-phone")
    sub.add_argument("--out-dir", default="clients", help="where to write NAME.key and NAME.pub")
    sub.add_argument("--scrypt-n", type=int, default=DEFAULT_SCRYPT_N, help="scrypt cost for the key password")

    sub = command("register", cmd_register, "authorise a client public key to request releases")
    vault_arg(sub)
    sub.add_argument("--pub", required=True, help="client .pub file")

    sub = command("store", cmd_store, "encrypt a wallet private key into the vault")
    vault_arg(sub)
    sub.add_argument("--wallet-id", required=True)
    sub.add_argument("--generate", action="store_true", help="generate a new secp256k1 key instead of entering one")

    sub = command("list", cmd_list, "list stored wallets and registered clients")
    vault_arg(sub)

    sub = command("address", cmd_address, "show a wallet's Bitcoin test-network address")
    vault_arg(sub)
    network_arg(sub)
    sub.add_argument("--wallet-id", required=True)

    sub = command("balance", cmd_balance, "look up a wallet's coins on a Bitcoin test network")
    vault_arg(sub)
    network_arg(sub)
    sub.add_argument("--wallet-id", required=True)

    sub = command("request", cmd_request, "sign a release request, or with --send-to a payment request")
    sub.add_argument("--key", required=True, help="client .key file")
    sub.add_argument("--wallet-id", required=True)
    sub.add_argument("--out", default="request.json")
    sub.add_argument("--send-to", metavar="ADDRESS", help="authorise a payment to this test-network address")
    sub.add_argument("--amount", type=_sats, help="sats to send, or 'all' to empty the wallet")
    sub.add_argument("--fee-rate", type=int, help="sat/vB (default: the network's current half-hour rate)")
    network_arg(sub)

    sub = command("release", cmd_release, "verify a signed request and release the wallet key")
    vault_arg(sub)
    sub.add_argument("--request", default="request.json")

    sub = command("send", cmd_send, "verify a signed payment request, sign the transaction and broadcast it")
    vault_arg(sub)
    sub.add_argument("--request", default="request.json")
    sub.add_argument("--yes", action="store_true", help="broadcast without asking")

    sub = command("audit", cmd_audit, "show the audit log and check its hash chain")
    vault_arg(sub)

    sub = command("demo", cmd_demo, "run the full scripted demonstration")
    sub.add_argument("--dir", help="keep the demo vault here instead of a temporary directory")

    sub = command("attack", cmd_attack, "Phase III quantum attack lab: Shor, toy ECDSA break, harvest-now-decrypt-later")
    sub.add_argument("section", nargs="?", default="all", choices=["all", "shor", "ecdlp", "hndl"],
                     help="which scenarios to run (default: all)")
    sub.add_argument("--backend", choices=["auto", "qiskit", "numpy"], default="auto",
                     help="quantum simulator: Qiskit Aer if installed (auto), or the exact numpy state vector")
    sub.add_argument("--shots", type=int, default=1024, help="measurements per quantum run (default: 1024)")
    sub.add_argument("--seed", type=int, default=2026, help="random seed, for repeatable output (default: 2026)")
    sub.add_argument("--save", metavar="DIR", help="also write attack_results.md/.json and charts to DIR, e.g. results")

    sub = command("gui", cmd_gui, "open the desktop wallet window")
    sub.add_argument("--vault", help="vault folder to open (default: the last one used)")
    sub.add_argument("--network", choices=list(NETWORKS), help="test network (default: the last one used)")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args) or 0
    except AccessDenied as denied:
        print(f"[DENIED] {denied}", file=sys.stderr)
        return 2
    except KeyError as missing:
        print(f"[ERROR] file is missing the field {missing}", file=sys.stderr)
        return 1
    except (VaultError, OSError, ValueError, RuntimeError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1


def _sats(text: str) -> int | str:
    if text == "all":
        return "all"
    if not text.isdigit() or int(text) <= 0:
        raise argparse.ArgumentTypeError(f"'{text}' is not a whole number of sats (or 'all')")
    return int(text)


def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def _password(env_var: str, prompt: str, *, confirm: bool = False) -> str:
    value = os.environ.get(env_var)
    if value:
        return value
    password = getpass.getpass(prompt)
    if not password:
        raise VaultError("password must not be empty")
    if confirm and getpass.getpass("Repeat password: ") != password:
        raise VaultError("passwords do not match")
    return password
