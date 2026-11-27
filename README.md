# Quantum-Secure Crypto Vault — Phase II prototype

A vault that stores cryptocurrency private keys (secp256k1) at rest using
NIST post-quantum cryptography, and uses a key only against a signed,
single-use request.

- **Storage path:** ML-KEM-768 (FIPS 203) → HKDF-SHA256 → AES-256-GCM
- **Access path:** ML-DSA-65 (FIPS 204) signature, checked *before* any decryption, with freshness and replay protection
- **Real payments:** the vault signs and broadcasts a real Bitcoin **testnet4** transaction that the owner authorised with ML-DSA-65. The wallet key never leaves the vault.
- **Desktop wallet:** a Windows app to create a vault, receive and send test bitcoin, and read the history and the audit log
- **Benchmark:** ML-KEM / ML-DSA vs ECDH, X25519, ECDSA, Ed25519 and RSA: sizes and speed, with charts
- **Tests:** 181 automated correctness and security tests, including the official Bitcoin test vectors

| Phase I objective | Status |
|---|---|
| 1. ML-KEM to protect wallet keys at rest | Done: `qvault/storage.py` |
| 2. ML-DSA to authenticate access requests | Done: `qvault/access.py` |
| 3. Benchmark PQC against ECDSA / RSA | Done: `bench/benchmark.py`, `results/` |
| 4. HNDL model and Shor's-algorithm demo | Phase III |

## Setup (Windows, Python 3.10+)

```powershell
cd quantum-vault
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

The only cryptography dependency is `cryptography` (pyca) version 48 or later, which
ships ML-KEM and ML-DSA. It was tested with cryptography 50.0.2 and Python 3.12.

## The 2-minute demo (for the evaluation)

```powershell
python -m qvault demo
```

This runs the whole system and then every attack it is meant to stop, and prints
`9/9 scenarios behaved as expected`:

1. Create the vault (ML-KEM-768 key pair; the private seed is sealed under the vault password)
2. Register the owner's ML-DSA-65 public key
3. Store a secp256k1 wallet key (needs only the public key, no password)
4. Show what an attacker who copies the vault gets: ciphertexts only, and **no secp256k1 public key**
5. Valid signed request → key released, matches the original
6. Replay the same request → `DENIED replay`
7. Edit the request's nonce → `DENIED bad_signature`
8. Request signed by an unregistered key → `DENIED unknown_client`
9. Genuine request captured 10 minutes ago → `DENIED expired`
10. Wrong vault password → `DENIED bad_password`
11. Flip one bit of the stored ciphertext → `DENIED integrity`
12. Audit log shows every attempt; hash chain intact
13. Edit the log to hide a denial → tampering detected

## Using the CLI step by step

```powershell
python -m qvault init                                   # create ./vault, asks for a vault password
python -m qvault client-keygen --name owner-phone       # ML-DSA-65 key pair in ./clients
python -m qvault register --pub clients/owner-phone.pub
python -m qvault store --wallet-id btc-main --generate  # or leave out --generate to type in a key
python -m qvault list
python -m qvault request --key clients/owner-phone.key --wallet-id btc-main   # writes request.json
python -m qvault release                                # verifies request.json, asks for the vault password
python -m qvault release                                # again: DENIED replay
python -m qvault audit                                  # full log + hash-chain check
```

Passwords are asked for interactively. For scripted runs, set `QVAULT_PASSWORD`
(vault) and `QVAULT_CLIENT_PASSWORD` (client key) instead.

## A real Bitcoin testnet payment

The vault can sign and send a real transaction on **Bitcoin testnet4**, a public test network whose coins
have no value. Mainnet addresses are refused on purpose, because this is a prototype, not a wallet for real money.

**1. Make a wallet and get its address.** Run this after the `init`, `client-keygen` and `register` steps above:

```powershell
python -m qvault store --wallet-id btc-test --generate
python -m qvault address --wallet-id btc-test
```

This prints an address starting with `tb1q`.

**2. Get free test coins.** Paste that address into a testnet4 faucet:

- <https://mempool.space/testnet4/faucet>
- <https://faucet.testnet4.dev/>
- <https://coinfaucet.eu/en/btc-testnet4/>

Faucets usually ask you to solve a CAPTCHA, and they sometimes run dry; if one does, try another.
A few thousand sats is plenty. Then check that the coins arrived (unconfirmed coins can already be spent):

```powershell
python -m qvault balance --wallet-id btc-test
```

**3. Authorise a payment on the owner's device.** This creates a request signed with ML-DSA-65 that covers the
destination, the amount, the fee rate and the network:

```powershell
python -m qvault request --key clients/owner-phone.key --wallet-id btc-test --send-to <address> --amount 1000
```

Use `--amount all` to empty the wallet, for example to send the coins back to the faucet's return address.
The fee rate defaults to the network's current half-hour rate; `--fee-rate N` sets it in sat/vB.

**4. Let the vault sign and send it** within 120 seconds of step 3:

```powershell
python -m qvault send
```

The vault checks the request, asks for the vault password, and signs that exact payment. It shows you the
transaction and asks for confirmation before broadcasting it. Then it prints the transaction id and a
mempool.space link where everyone can see the transaction arrive and confirm (about 10 minutes per block).

To use **signet** instead, add `--network signet` to `address`, `balance` and `request`
(faucet: <https://signetfaucet.com/>). testnet3 also works, but it is being retired.

## The desktop wallet (Windows)

The same vault, in a window. Double-click **`Quantum Vault Wallet.bat`** in the `quantum-vault` folder, or run:

```powershell
.venv\Scripts\python -m qvault gui
```

**First run.** Choose *Create a new vault*, pick a folder and set two different passwords: the **vault password**
(unlocks the stored keys, ML-KEM-768) and the **owner key password** (signs requests, ML-DSA-65). A first wallet,
`main`, is created for you. If you already made a vault with the command line, choose *Open an existing vault* and
pick the folder that holds its `vault` and `clients` folders.

| Tab | What it does |
|---|---|
| **Receive** | The wallet's testnet address with *Copy* and *View in explorer*; confirmed, pending and total balance; buttons for the testnet4 faucets |
| **Send** | Pay-to address (checked as you type; mainnet refused), amount or *Send everything*, fee rate with *Use network rate*. *Review and send* asks for both passwords, then shows the four steps: you sign the request, the vault checks it, the vault signs the transaction, broadcast. You see the exact fee and confirm before anything is sent |
| **History** | Recent transactions with amount (+ received, − sent including the fee), fee and status. Double-click one to open it on mempool.space |
| **Security log** | The audit log, newest first, and whether its hash chain is intact |

The **Wallet** menu adds *New wallet*, *Import private key*, *Refresh* (F5) and *Reveal private key*. Revealing
needs both passwords, like a payment, and is recorded in the log. The **Network** menu switches between testnet4,
signet and testnet3.

The window remembers the last vault, owner key and network in `%USERPROFILE%\.qvault\gui.json`: file paths only,
never a password or a key. It never saves a password. For a payment, the wallet key is decrypted inside the
vault's signing step and never reaches the window.

## How it works

### Storage path: protecting the key at rest

```
wallet private key (32 bytes, secp256k1)
        │
        │   ML-KEM-768 encapsulate(vault public key) → shared secret + 1,088-byte KEM ciphertext
        │   HKDF-SHA256(shared secret, info = wallet id) → AES-256 key
        ▼
AES-256-GCM(key, wallet key, associated data = wallet id) → 48-byte ciphertext (32 + 16-byte tag)
```

- Each wallet gets a **fresh encapsulation**, so every entry has its own AES key.
- The wallet id is bound in as HKDF info and as GCM associated data, so an entry can't be moved to another wallet's slot.
- The ML-KEM private key is stored only as its 64-byte seed, **sealed under the vault password** with scrypt (N = 2¹⁷, about 128 MB per guess) and AES-256-GCM. A copied vault directory is useless without the password.
- **The wallet's public key is never stored**, only its SHA-256 fingerprint. A harvested secp256k1 public key is exactly what Shor's algorithm needs; a hash of it is only exposed to Grover's much weaker speed-up.

### Access path: authenticated release

A request is a small JSON document signed with ML-DSA-65:

```json
{"client_id": "43d4b5c93315d78b",
 "payload": {"action": "release", "wallet_id": "btc-main", "timestamp": 1793000000, "nonce": "9f2c…"},
 "signature": "<3,309-byte ML-DSA-65 signature, base64>"}
```

The vault checks, in order, and stops at the first failure:

1. **Well-formed** → else `malformed`
2. **Registered client** → else `unknown_client`
3. **ML-DSA signature** over the exact request bytes, with the FIPS 204 context string `qvault/v1/release-request` → else `bad_signature`
4. **Fresh**: no older than 120 s, at most 30 s in the future → else `expired` / `from_future`
5. **Nonce not used before** → else `replay`

Only then does it ask for the vault password, decrypt, and check the released key against its fingerprint.
Only correctly signed requests reach the nonce store, so an attacker can't flood it. Nonces are kept only
for 120 s, because older requests already fail check 4.

Releasing a key therefore needs **two factors**: the owner's ML-DSA signing key and the vault password.

### Payment path: the key never leaves the vault

A send request goes through the same five checks, but its signed payload also holds `to`, `amount`,
`fee_rate` and `network`:

```json
{"action": "send", "wallet_id": "btc-test", "to": "tb1q...", "amount": 1000, "fee_rate": 1,
 "network": "testnet4", "timestamp": 1793000000, "nonce": "9f2c..."}
```

- **Changing any detail breaks the ML-DSA signature.** An attacker who intercepts a request cannot redirect
  the coins, raise the amount or the fee, or replay it on another network.
- **The actions are kept apart.** A send request cannot release the raw key (`wrong_action`), and a release
  request cannot make a payment.
- **The vault builds and signs the transaction itself**, using `qvault/bitcoin.py`. It spends the wallet's coins
  from a native segwit (P2WPKH) address, signs each input under BIP143 with deterministic (RFC 6979), low-S
  ECDSA, and sends any change back to the wallet. The key is decrypted in memory only for this, and is never
  printed or saved.
- **The address comes from the stored fingerprint.** The fingerprint is SHA-256(public key), and a P2WPKH address is
  RIPEMD-160 of exactly that. So the vault can show the address without the public key ever being on disk.
- The signer matches the official BIP143 test vector byte for byte. Addresses are checked against the
  BIP173/BIP350 vectors. Coins are looked up and transactions broadcast through the public
  [mempool.space](https://mempool.space/testnet4) Esplora API, using only Python's standard library.

### Audit log

Every store, release, signed transaction, broadcast and denial is appended to `audit.log` as one JSON line. Each line includes the
SHA-256 of the previous line, so editing or deleting any earlier line breaks the chain.
The log never contains key material.

### On-disk layout

```
vault/
  vault.json     ML-KEM-768 public key, password-sealed ML-KEM seed, registered ML-DSA public keys
  entries.json   per wallet: KEM ciphertext, nonce, AES-GCM ciphertext, public-key fingerprint
  nonces.json    nonces of requests accepted in the last 120 s
  audit.log      hash-chained event log
```

## Benchmark

```powershell
python bench/benchmark.py              # about 10 s; --iterations N to change the run count
```

This writes `results/benchmark.csv`, `results/benchmark.md` (full tables), `results/sizes.png`
and `results/speed.png`. The timings below come from one run on a Windows 11 AMD laptop (median of 200 runs) and
will differ on other machines. The sizes are fixed by the standards.

| | Public key | Ciphertext / signature | Keygen | Encaps / sign | Decaps / verify |
|---|--:|--:|--:|--:|--:|
| **ML-KEM-768** | 1,184 B | 1,088 B | ~130 µs | ~35 µs | ~50 µs |
| X25519 | 32 B | 32 B | ~27 µs | ~55 µs | ~27 µs |
| RSA-2048 OAEP | 294 B | 256 B | ~25 ms | ~18 µs | ~190 µs |
| **ML-DSA-65** | 1,952 B | 3,309 B | ~140 µs | ~500–800 µs | ~140–210 µs |
| ECDSA secp256k1 | 33 B | 71 B (DER) | ~300–440 µs | ~320–460 µs | ~340–400 µs |
| Ed25519 | 32 B | 64 B | ~40 µs | ~40 µs | ~110 µs |

**Findings:**

- **Size is the real cost.** An ML-DSA-65 signature is **~47×** an ECDSA signature and its public key is **~59×** larger.
  (The Phase I deck quoted 18–20×; that figure is for Falcon, not the ML-DSA used here.)
- **Speed is not a problem.** ML-KEM generates keys about 200× faster than RSA-2048 and decapsulates about 4× faster.
  Only RSA's encryption step is quicker. ML-DSA-65 even *verifies faster than ECDSA secp256k1* in this library. Every operation finishes in under a millisecond, apart from RSA key generation.
- For a vault, where a key is released only occasionally, the size and time overhead is negligible. The size cost
  only matters on-chain, where every transaction carries a signature.

## Tests

```powershell
python -m pytest
```

There are 181 tests across eight files:

- `test_storage.py`: round-trip, fresh encapsulation per entry, FIPS 203 sizes, tampering with any field
  (ciphertext, nonce, KEM ciphertext), moving an entry to another wallet id, the wrong vault key, password sealing.
- `test_access.py`: valid request, replay, any edit to a signed request, a forged client id, an unregistered
  client, a missing context string, expiry, future timestamps, 7 malformed shapes, nonce-store pruning,
  client key files.
- `test_vault.py`: end-to-end release, persistence and replay across reopening, wrong password, unknown wallet,
  tampered entry on disk, **no private or public wallet key anywhere on disk (raw, hex or base64)**,
  invalid ids and keys, the audit log (complete, no secrets, edits and deletions detected).
- `test_cli.py`: the full command-line flow, error handling, and the demo.
- `test_bitcoin.py`: the official BIP143 signing vector byte for byte, the BIP173/BIP350 address vectors (valid
  and invalid), RIPEMD-160, low-S signatures, every test-network address type, mainnet refusal, typo detection,
  and building payments (change, dust, sending everything, not enough coins), and reading the transaction history.
- `test_send.py`: the vault signs exactly the authorised payment; changing the destination, amount, fee or
  network breaks the signature; send and release requests can't be swapped; replay; the key appears in neither
  the transaction nor the log; the command-line payment flow. The network is replaced by a stand-in, so the
  tests run offline.
- `test_app.py`: the desktop wallet's backend: creating and reopening a vault with its owner key, refusing an
  unregistered key, wallets, balances, history, a payment with both passwords, each wrong password, key release.
- `test_gui.py`: the window itself, driven without a person: balances and history on screen, a full payment, which
  step turns red for each kind of failure, declining at the confirmation, the form checks, and the fee estimate
  (checked against the fee the vault actually charges).

The tests were also checked against deliberately broken code: disabling the signature check fails 6 of the
original 57 tests, and disabling the replay check fails 4.

## Project layout

```
qvault/
  storage.py   storage path: ML-KEM-768 + HKDF + AES-256-GCM, password sealing
  access.py    access path: ML-DSA-65 requests, verification, nonce store, client key files
  vault.py     the Vault: joins both paths, on-disk format
  audit.py     hash-chained audit log
  wallet.py    secp256k1 key helpers and fingerprint
  bitcoin.py   test-network addresses, BIP143 signing, payments, Esplora API client
  cli.py       command-line interface (python -m qvault)
  app.py       desktop wallet backend: everything the window does, without GUI code
  gui.py       desktop wallet window (Tkinter): python -m qvault gui
  demo.py      scripted evaluation demo
bench/benchmark.py
tests/
results/       benchmark output
Quantum Vault Wallet.bat   double-click launcher for the desktop wallet
```

## Known limitations (and Phase III work)

- **Spending exposes the public key.** A payment is an ordinary ECDSA transaction, so its witness puts the
  wallet's public key on-chain for good. The change goes back to the same address, so those coins can then be
  harvested; a real wallet would send change to a fresh key. Fixing this needs a post-quantum blockchain, not a
  vault. You can see it on mempool.space: before the first payment the address shows only a hash, and afterwards
  the public key is visible.
- **Test networks only, through a public API.** mempool.space sees the wallet's address and your IP address.
  It cannot redirect coins, because the signatures commit to every input and output, but it could misreport
  the balance.
- **Entries aren't signed.** Storing a key needs only the vault's public key (by design), so someone with
  write access to the vault directory could swap in an entry for a different key. Signing entries with a
  vault ML-DSA key would close this gap.
- **The audit log can't detect lines cut off the end.** The chain catches edits and deletions in the middle.
  Anchoring the latest hash elsewhere would close this gap.
- **Single user, single process.** There's no file locking for concurrent access.
- **The desktop wallet keeps both factors on one computer.** In the design, the owner key lives on a separate
  device (a phone) and the vault on another. The window holds both for convenience, so it shows the protocol but
  not that separation; the command line can still keep them apart.
- **Phase III:** the HNDL attack simulation, the illustrative Shor's-algorithm demo (Qiskit, small modulus),
  and the "classical ECDSA path breaks, lattice path holds" comparison.
