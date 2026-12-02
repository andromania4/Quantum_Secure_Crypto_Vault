"""Desktop wallet for Windows (Tkinter). Start it with `python -m qvault gui`.

The window never handles a wallet key for a payment: it signs a payment
request with the owner's ML-DSA-65 key, and the vault checks that request and
signs the transaction, exactly as the command line does. Network calls and the
slow scrypt and post-quantum steps run on worker threads; their results come
back through a queue, because Tk widgets may only be used from the thread that
created them.
"""

from __future__ import annotations

import math
import queue
import sys
import threading
import tkinter as tk
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk
from tkinter import font as tkfont

from . import __version__
from .app import FAUCETS, Balance, NoOwnerKey, WalletBackend, load_settings, save_settings
from .bitcoin import DEFAULT_NETWORK, DUST_LIMIT, MAX_FEE_RATE, NETWORKS, BitcoinError, address_to_script
from .errors import AccessDenied, VaultError, WrongPassword

NAVY, NAVY_DARK, AMBER = "#002060", "#00143D", "#F2A900"
GREEN, RED, MUTED, BORDER, CARD = "#1E7B34", "#B42318", "#5F6B7A", "#D5DBE3", "#FFFFFF"
UI, UI_BOLD, MONO = "Segoe UI", "Segoe UI Semibold", "Consolas"

NETWORK_LABELS = {
    "testnet4": "Bitcoin testnet4 (default)",
    "signet": "Bitcoin signet",
    "testnet3": "Bitcoin testnet3 (being retired)",
}

# Reasons the vault gives for refusing a request, in plain words.
DENIALS = {
    "malformed": "the request was not well formed",
    "unknown_client": "this owner key is not registered with the vault",
    "bad_signature": "the request's ML-DSA-65 signature did not verify",
    "expired": "the request was too old",
    "from_future": "the request's time is ahead of the vault's clock",
    "replay": "this exact request was already used once",
    "wrong_action": "the request was signed for a different action",
    "unknown_wallet": "the vault has no such wallet",
    "bad_password": "the vault password is wrong",
    "integrity": "the stored key failed its integrity check",
}

EVENTS = {
    "vault_created": "Vault created",
    "client_registered": "Owner key registered",
    "stored": "Wallet stored",
    "released": "Private key released",
    "denied": "Request denied",
    "signed_tx": "Transaction signed",
    "send_failed": "Payment failed",
    "broadcast": "Broadcast",
    "broadcast_failed": "Broadcast failed",
}

SEND_STEPS = [
    ("You sign the payment request", "ML-DSA-65, with the owner key"),
    ("The vault checks the request", "signature, owner, freshness and replay"),
    ("The vault signs the transaction", "key decrypted with ML-KEM-768; it never leaves the vault"),
    ("Broadcast to the test network", "through mempool.space"),
]
STEP_MARKS = {
    "pending": ("○", MUTED),
    "running": ("●", AMBER),
    "done": ("✓", GREEN),
    "failed": ("✗", RED),
    "skipped": ("–", MUTED),
}


def sats(value: int, *, sign: bool = False) -> str:
    return f"{value:+,} sats" if sign else f"{value:,} sats"


def tbtc(value: int) -> str:
    return f"{value / 100_000_000:.8f} tBTC"


def short(text: str, head: int = 10, tail: int = 6) -> str:
    return text if len(text) <= head + tail + 1 else f"{text[:head]}…{text[-tail:]}"


def estimate_fee(coins: int, fee_rate: int, send_all: bool, to_script: int = 22) -> int:
    """The fee build_spend charges for spending every coin (P2WPKH, largest signature) to an output whose
    script is `to_script` bytes, plus a P2WPKH change output. It differs only when the change is dust."""
    outputs = (9 + to_script) + (0 if send_all else 31)
    weight = 4 * (10 + 41 * coins + outputs) + 2 + 108 * coins
    return math.ceil(weight / 4) * fee_rate


def friendly(error: BaseException) -> str:
    if isinstance(error, AccessDenied):
        return f"The vault refused the request: {DENIALS.get(error.reason, error.reason)}."
    if isinstance(error, (VaultError, OSError)):
        return str(error)
    return f"Unexpected error: {error!r}"


# --- dialogs ---


class Dialog(tk.Toplevel):
    """A small modal window centred on its parent. `show()` returns `result`, or None if cancelled."""

    def __init__(self, parent, title: str):
        super().__init__(parent)
        self.withdraw()
        self.title(title)
        self.transient(parent)
        self.resizable(False, False)
        self.result = None
        self.first_field = None
        self.body = ttk.Frame(self, padding=(22, 18, 22, 6))
        self.body.pack(fill="both", expand=True)
        self.footer = ttk.Frame(self, padding=(22, 10, 22, 18))
        self.footer.pack(fill="x")
        self.protocol("WM_DELETE_WINDOW", self.cancel)
        self.bind("<Escape>", lambda event: self.cancel())

    def add_buttons(self, ok_text: str, ok, *, cancel_text: str | None = "Cancel"):
        if cancel_text:
            ttk.Button(self.footer, text=cancel_text, command=self.cancel).pack(side="right")
        primary_button(self.footer, ok_text, ok).pack(side="right", padx=(0, 8))
        self.bind("<Return>", lambda event: ok())

    def field(self, row: int, label: str, *, hint: str = "", secret: bool = False, width: int = 46) -> ttk.Entry:
        ttk.Label(self.body, text=label, style="Strong.TLabel").grid(row=row, column=0, sticky="w")
        if hint:
            ttk.Label(self.body, text=hint, style="Muted.TLabel").grid(row=row, column=1, sticky="e", padx=(12, 0))
        entry = ttk.Entry(self.body, width=width, show="•" if secret else "")
        entry.grid(row=row + 1, column=0, columnspan=2, sticky="we", pady=(3, 12))
        self.first_field = self.first_field or entry
        return entry

    def text(self, row: int, message: str, *, style: str = "TLabel", wrap: int = 440):
        ttk.Label(self.body, text=message, style=style, wraplength=wrap, justify="left").grid(
            row=row, column=0, columnspan=2, sticky="w", pady=(0, 12)
        )

    def show(self):
        self.update_idletasks()
        parent = self.master.winfo_toplevel()
        x = parent.winfo_rootx() + (parent.winfo_width() - self.winfo_reqwidth()) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - self.winfo_reqheight()) // 3
        self.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        self.deiconify()
        self.grab_set()
        (self.first_field or self).focus_force()
        self.wait_window()
        return self.result

    def finish(self, result):
        self.result = result
        self.destroy()

    def cancel(self):
        self.finish(None)


class PasswordsDialog(Dialog):
    """Both factors, as the design requires for a payment or a key release."""

    def __init__(self, parent, title: str, message: str, ok_text: str, *, address: str | None = None, note: str = ""):
        super().__init__(parent, title)
        self.text(0, message, wrap=520)
        if address:
            ttk.Label(self.body, text=address, font=(MONO, 10)).grid(row=1, column=0, columnspan=2, sticky="w", pady=(0, 12))
        if note:
            self.text(2, note, style="Muted.TLabel", wrap=520)
        self.key_password = self.field(3, "Owner key password", hint="signs the request (ML-DSA-65)", secret=True)
        self.vault_password = self.field(5, "Vault password", hint="unlocks the wallet key (ML-KEM-768)", secret=True)
        self.add_buttons(ok_text, self.ok)

    def ok(self):
        if not self.key_password.get() or not self.vault_password.get():
            self.bell()
            return
        self.finish((self.key_password.get(), self.vault_password.get()))


class NewVaultDialog(Dialog):
    def __init__(self, parent, default_folder: Path):
        super().__init__(parent, "Create a new vault")
        self.text(
            0,
            "The vault keeps wallet keys encrypted with ML-KEM-768 under the vault password. The owner key "
            "(ML-DSA-65) signs every payment and has its own password. Spending needs both, so use two "
            "different passwords. If either is forgotten, the coins cannot be recovered.",
        )
        self.folder = self.field(1, "Folder", hint="a 'vault' and a 'clients' folder go here")
        self.folder.insert(0, str(default_folder))
        self.folder.grid_configure(columnspan=1)
        ttk.Button(self.body, text="Browse…", command=self.browse).grid(row=2, column=1, sticky="e", pady=(3, 12))
        self.vault_password = self.field(3, "Vault password", hint="at least 8 characters", secret=True)
        self.vault_confirm = self.field(5, "Repeat the vault password", secret=True)
        self.key_password = self.field(7, "Owner key password", hint="different from the vault password", secret=True)
        self.key_confirm = self.field(9, "Repeat the owner key password", secret=True)
        self.problem = ttk.Label(self.body, text="", style="Bad.TLabel", wraplength=440)
        self.problem.grid(row=11, column=0, columnspan=2, sticky="w")
        self.body.columnconfigure(0, weight=1)
        self.add_buttons("Create vault", self.ok)

    def browse(self):
        folder = filedialog.askdirectory(parent=self, title="Where should the vault go?", mustexist=False)
        if folder:
            self.folder.delete(0, "end")
            self.folder.insert(0, str(Path(folder)))

    def ok(self):
        folder, vault_pw, key_pw = self.folder.get().strip(), self.vault_password.get(), self.key_password.get()
        if not folder:
            problem = "Choose a folder for the vault."
        elif (Path(folder) / "vault" / "vault.json").exists():
            problem = "That folder already has a vault. Use File > Open vault, or choose another folder."
        elif len(vault_pw) < 8 or len(key_pw) < 8:
            problem = "Both passwords need at least 8 characters."
        elif vault_pw != self.vault_confirm.get():
            problem = "The two vault passwords do not match."
        elif key_pw != self.key_confirm.get():
            problem = "The two owner key passwords do not match."
        elif vault_pw == key_pw:
            problem = "Use two different passwords: they are the two separate factors."
        else:
            self.finish((Path(folder), vault_pw, key_pw))
            return
        self.problem.configure(text=problem)
        self.bell()


class WalletNameDialog(Dialog):
    """A name for a new wallet, plus its private key when importing one."""

    def __init__(self, parent, *, importing: bool):
        super().__init__(parent, "Import a private key" if importing else "New wallet")
        if importing:
            self.text(0, "The key is encrypted into the vault straight away. Only import test-network keys.")
        else:
            self.text(0, "A new secp256k1 key is generated and encrypted into the vault. It gets its own testnet address.")
        self.name_entry = self.field(1, "Wallet name", hint="letters, digits, '.', '_' or '-'")
        self.key_entry = self.field(3, "Private key", hint="64 hexadecimal characters", secret=True) if importing else None
        self.add_buttons("Import" if importing else "Create wallet", self.ok)

    def ok(self):
        name, key = self.name_entry.get().strip(), self.key_entry.get().strip() if self.key_entry else None
        if not name or (self.key_entry is not None and not key):
            self.bell()
            return
        self.finish((name, key))


class InfoDialog(Dialog):
    """A result worth copying: a transaction id or a private key."""

    def __init__(self, parent, title: str, heading: str, message: str, value: str, *, link: str | None = None,
                 heading_style: str = "Heading.TLabel"):
        super().__init__(parent, title)
        ttk.Label(self.body, text=heading, style=heading_style).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        self.text(1, message, wrap=520)
        box = ttk.Entry(self.body, width=68, font=(MONO, 10))
        box.insert(0, value)
        box.configure(state="readonly")
        box.grid(row=2, column=0, columnspan=2, sticky="we")
        self.copied = ttk.Label(self.body, text="", style="Good.TLabel")
        self.copied.grid(row=3, column=0, columnspan=2, sticky="w", pady=(6, 0))
        ttk.Button(self.footer, text="Close", command=self.cancel).pack(side="right")
        ttk.Button(self.footer, text="Copy", command=lambda: self.copy(value)).pack(side="right", padx=(0, 8))
        if link:
            primary_button(self.footer, "Open in explorer", lambda: webbrowser.open(link)).pack(side="right", padx=(0, 8))

    def copy(self, value: str):
        self.clipboard_clear()
        self.clipboard_append(value)
        self.copied.configure(text="Copied to the clipboard.")


class ConfirmSendDialog(Dialog):
    def __init__(self, parent, spend, network: str):
        super().__init__(parent, "Confirm payment")
        ttk.Label(self.body, text="The vault signed this payment. Broadcast it?", style="Heading.TLabel").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 12)
        )
        rows = [
            ("Network", network, None),
            ("From", spend.from_address, (MONO, 10)),
            ("To", spend.to_address, (MONO, 10)),
            ("Amount", f"{sats(spend.amount)}  ({tbtc(spend.amount)})", None),
            ("Network fee", sats(spend.fee), None),
            ("Change back to you", sats(spend.change), None),
            ("Leaves the wallet", sats(spend.amount + spend.fee), (UI_BOLD, 10)),
            ("Transaction ID", spend.tx.txid(), (MONO, 9)),
        ]
        for row, (label, value, font) in enumerate(rows, start=1):
            ttk.Label(self.body, text=label, style="Muted.TLabel").grid(row=row, column=0, sticky="w", padx=(0, 18), pady=2)
            ttk.Label(self.body, text=value, **({"font": font} if font else {})).grid(row=row, column=1, sticky="w", pady=2)
        ttk.Label(
            self.body, text="A broadcast transaction cannot be called back. These are test coins with no real value.",
            style="Muted.TLabel",
        ).grid(row=len(rows) + 1, column=0, columnspan=2, sticky="w", pady=(14, 0))
        self.add_buttons("Broadcast now", lambda: self.finish(True), cancel_text="Don't send")


def primary_button(parent, text: str, command) -> tk.Button:
    return tk.Button(
        parent, text=text, command=command, bg=NAVY, fg="white", activebackground=NAVY_DARK, activeforeground="white",
        disabledforeground="#9AA7BD", relief="flat", bd=0, padx=16, pady=4, cursor="hand2", font=(UI_BOLD, 10),
    )


def card(parent) -> tk.Frame:
    return tk.Frame(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1)


# --- the main window ---


class AttackLabWindow(tk.Toplevel):
    """Tools > Quantum attack lab: runs `python -m qvault attack` and shows its output live.

    Not modal and independent of any vault: it builds its own throw-away wallets in a temporary folder.
    """

    SECTIONS = [("Run all", "all"), ("Shor's algorithm", "shor"), ("Toy ECDSA break", "ecdlp"),
                ("Harvest now, decrypt later", "hndl")]
    TAGS = {"BROKEN": RED, "EXPOSED": RED, "FAILED": RED, "HELD": GREEN, "SAFE": GREEN, "FACTORED": NAVY,
            "SOLVED": NAVY}

    def __init__(self, owner: WalletWindow):
        super().__init__(owner.root)
        self.owner = owner
        self.title("Quantum attack lab")
        self.geometry(f"{owner.px(980)}x{owner.px(640)}")
        self.running = False
        top = ttk.Frame(self, padding=(owner.px(14), owner.px(12), owner.px(14), owner.px(6)))
        top.pack(fill="x")
        ttk.Label(top, text="Quantum attack lab", style="Heading.TLabel").pack(anchor="w")
        ttk.Label(
            top, style="Muted.TLabel", wraplength=owner.px(940), justify="left",
            text="Shor's algorithm on toy sizes (simulated quantum computer), the classical ECDSA path breaking, and a "
                 "harvest-now-decrypt-later attack on a classical wallet and on this vault. Real key sizes use a "
                 "clearly labelled simulated oracle. Uses throw-away keys; your vault is not touched.",
        ).pack(anchor="w", pady=(owner.px(2), owner.px(8)))
        bar = ttk.Frame(top)
        bar.pack(fill="x")
        self.buttons = []
        for text, section in self.SECTIONS:
            button = ttk.Button(bar, text=text, command=lambda s=section: self.run(s))
            button.pack(side="left", padx=(0, owner.px(6)))
            self.buttons.append(button)
        ttk.Label(bar, text="Simulator:").pack(side="left", padx=(owner.px(12), owner.px(4)))
        self.backend_var = tk.StringVar(value="auto")
        ttk.Combobox(bar, textvariable=self.backend_var, values=["auto", "qiskit", "numpy"], width=8,
                     state="readonly").pack(side="left")
        self.verdict = ttk.Label(bar, text="", style="Strong.TLabel")
        self.verdict.pack(side="right")
        self.output = scrolledtext.ScrolledText(self, font=(MONO, 9), wrap="none", height=30)
        self.output.pack(fill="both", expand=True, padx=owner.px(14), pady=(0, owner.px(14)))
        for word, colour in self.TAGS.items():
            self.output.tag_configure(word, foreground=colour, font=(MONO, 9, "bold"))
        self.output.configure(state="disabled")

    def run(self, section: str):
        if self.running:
            return
        from .attack import SECTIONS, run_attack

        self.running = True
        for button in self.buttons:
            button.configure(state="disabled")
        self.verdict.configure(text="Running…", style="Strong.TLabel")
        self._clear()
        stream = _PostingStream(self.owner, self._append)
        sections = SECTIONS if section == "all" else (section,)
        backend = self.backend_var.get()
        self.owner.run_task(lambda: run_attack(sections, backend=backend, out=stream), self._done, self._failed,
                            busy="Running the quantum attack lab…")

    def _done(self, report):
        passed = len(report.scenarios) - report.failures
        self.verdict.configure(text=f"{passed}/{len(report.scenarios)} scenarios behaved as expected",
                               style="GoodStrong.TLabel" if report.failures == 0 else "BadStrong.TLabel")
        self._finish()

    def _failed(self, error):
        self._append(f"\n[ERROR] {error}\n")
        self.verdict.configure(text="The lab stopped with an error", style="BadStrong.TLabel")
        self._finish()

    def _finish(self):
        self.running = False
        for button in self.buttons:
            button.configure(state="normal")

    def _clear(self):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")

    def _append(self, text: str):
        if not self.winfo_exists():
            return
        self.output.configure(state="normal")
        start = self.output.index("end-1c")
        self.output.insert("end", text)
        for word in self.TAGS:
            index = start
            while index := self.output.search(word, index, stopindex="end"):
                self.output.tag_add(word, index, f"{index}+{len(word)}c")
                index = f"{index}+{len(word)}c"
        self.output.see("end")
        self.output.configure(state="disabled")


class _PostingStream:
    """A file-like object for print() that hands each piece of text to the Tk thread."""

    def __init__(self, owner: WalletWindow, sink):
        self.owner, self.sink = owner, sink

    def write(self, text: str) -> int:
        if text:
            self.owner.post(self.sink, text)
        return len(text)

    def flush(self):
        pass


class WalletWindow:
    def __init__(self, root: tk.Tk, *, backend: WalletBackend | None = None, vault: str | None = None,
                 network: str | None = None, settings_path: Path | None = None, backend_options: dict | None = None):
        self.root = root
        self.settings_path = settings_path
        self.settings = load_settings(settings_path)
        saved_network = self.settings.get("network")
        self.network = network or (saved_network if saved_network in NETWORKS else DEFAULT_NETWORK)
        self.backend_options = backend_options or {}
        self.backend: WalletBackend | None = None
        self.current: str | None = None
        self.addresses: dict[str, str] = {}
        self.balance: Balance | None = None
        self.sending = False
        self._inbox: queue.Queue = queue.Queue()
        self._busy = 0
        self._status_is_busy = False
        self._running_step: int | None = None

        self.scale = root.winfo_fpixels("1i") / 96
        self._styles()
        self._build()
        self.root.after(50, self._poll)

        if backend is not None:
            self.set_backend(backend)
        elif vault:
            self.open_vault(Path(vault))
        elif self.settings.get("vault") and Path(self.settings["vault"], "vault.json").exists():
            key = self.settings.get("key")
            self.open_vault(Path(self.settings["vault"]), Path(key) if key and Path(key).exists() else None, quiet=True)
        elif Path("vault", "vault.json").exists():
            self.open_vault(Path("vault"), quiet=True)
        if self.backend is None:
            self.show_welcome()

    def px(self, value: float) -> int:
        return int(value * self.scale)

    # --- look ---

    def _styles(self):
        style = ttk.Style(self.root)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont"):
            tkfont.nametofont(name).configure(family=UI, size=10)
        line = tkfont.nametofont("TkDefaultFont").metrics("linespace")
        style.configure("Treeview", rowheight=line + self.px(10))
        style.configure("Treeview.Heading", font=(UI_BOLD, 9))
        style.configure("TNotebook.Tab", padding=(self.px(14), self.px(5)))
        style.configure("TButton", padding=(self.px(8), self.px(3)))
        style.configure("Heading.TLabel", font=(UI_BOLD, 15))
        style.configure("Section.TLabel", font=(UI_BOLD, 11))
        style.configure("Strong.TLabel", font=(UI_BOLD, 10))
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Good.TLabel", foreground=GREEN)
        style.configure("Bad.TLabel", foreground=RED)
        style.configure("GoodStrong.TLabel", foreground=GREEN, font=(UI_BOLD, 10))
        style.configure("BadStrong.TLabel", foreground=RED, font=(UI_BOLD, 10))
        style.configure("GoodHeading.TLabel", foreground=GREEN, font=(UI_BOLD, 15))

        icon = tk.PhotoImage(width=32, height=32)
        icon.put(NAVY, to=(0, 0, 32, 32))
        icon.put(AMBER, to=(7, 7, 25, 25))
        icon.put(NAVY, to=(11, 11, 21, 21))
        icon.put(AMBER, to=(19, 19, 27, 27))
        self.root.iconphoto(True, icon)
        self._icon = icon

    def _build(self):
        root = self.root
        root.title("Quantum Vault Wallet")
        # fit the screen, leaving room for the taskbar and the title bar
        screen_w, screen_h = root.winfo_screenwidth(), root.winfo_screenheight()
        width, height = min(self.px(1140), int(screen_w * 0.92)), min(self.px(740), int(screen_h * 0.82))
        root.geometry(f"{width}x{height}+{(screen_w - width) // 2}+{max(0, (screen_h - height) // 3)}")
        root.minsize(min(self.px(960), width), min(self.px(600), height))
        self._menu()

        header = tk.Frame(root, bg=NAVY, padx=self.px(20), pady=self.px(12))
        header.pack(fill="x")
        tk.Label(header, text="Quantum Vault", bg=NAVY, fg="white", font=(UI_BOLD, 17)).pack(side="left")
        tk.Label(
            header, text="  Bitcoin wallet protected by post-quantum cryptography  ·  ML-KEM-768 + ML-DSA-65",
            bg=NAVY, fg="#C3CEE3", font=(UI, 10),
        ).pack(side="left", pady=(self.px(5), 0))
        self.badge = tk.Label(header, bg=AMBER, fg="#1A1A1A", font=(UI_BOLD, 9), padx=self.px(10), pady=self.px(3))
        self.badge.pack(side="right")

        status = ttk.Frame(root, padding=(self.px(12), self.px(4)))
        status.pack(side="bottom", fill="x")
        ttk.Separator(root).pack(side="bottom", fill="x")
        self.status_info = ttk.Label(status, text="", style="Muted.TLabel")
        self.status_info.pack(side="left")
        self.status_text = ttk.Label(status, text="Ready", style="Muted.TLabel")
        self.status_text.pack(side="right")

        self.main = ttk.Frame(root)
        self.main.pack(fill="both", expand=True)
        self.welcome = self._build_welcome(self.main)
        self.workspace = self._build_workspace(self.main)
        self._update_network_labels()

    def _menu(self):
        bar = tk.Menu(self.root)
        file_menu = tk.Menu(bar, tearoff=False)
        file_menu.add_command(label="New vault…", command=self.create_vault)
        file_menu.add_command(label="Open vault…", command=self.choose_vault)
        file_menu.add_command(label="Choose owner key…", command=self.choose_key)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.root.destroy)
        bar.add_cascade(label="File", menu=file_menu)

        self.wallet_menu = tk.Menu(bar, tearoff=False)
        self.wallet_menu.add_command(label="New wallet…", command=self.new_wallet)
        self.wallet_menu.add_command(label="Import private key…", command=self.import_wallet)
        self.wallet_menu.add_separator()
        self.wallet_menu.add_command(label="Refresh", accelerator="F5", command=self.refresh)
        self.wallet_menu.add_separator()
        self.wallet_menu.add_command(label="Reveal private key…", command=self.reveal_key)
        bar.add_cascade(label="Wallet", menu=self.wallet_menu)

        self.network_var = tk.StringVar(value=self.network)
        network_menu = tk.Menu(bar, tearoff=False)
        for name in NETWORKS:
            network_menu.add_radiobutton(
                label=NETWORK_LABELS.get(name, name), value=name, variable=self.network_var, command=self.change_network
            )
        bar.add_cascade(label="Network", menu=network_menu)

        tools_menu = tk.Menu(bar, tearoff=False)
        tools_menu.add_command(label="Quantum attack lab…", command=self.open_attack_lab)
        bar.add_cascade(label="Tools", menu=tools_menu)

        help_menu = tk.Menu(bar, tearoff=False)
        help_menu.add_command(label="Get free test coins", command=lambda: self.open_faucet(0))
        help_menu.add_command(label="About Quantum Vault", command=self.about)
        bar.add_cascade(label="Help", menu=help_menu)
        self.root.configure(menu=bar)
        self.root.bind("<F5>", lambda event: self.refresh())
        self._menus_enabled(False)

    def _menus_enabled(self, enabled: bool):
        for index in (0, 1, 3, 5):
            self.wallet_menu.entryconfigure(index, state="normal" if enabled else "disabled")

    def _build_welcome(self, parent) -> ttk.Frame:
        frame = ttk.Frame(parent)
        inner = ttk.Frame(frame)
        inner.place(relx=0.5, rely=0.42, anchor="center")
        ttk.Label(inner, text="Welcome to Quantum Vault", font=(UI_BOLD, 22)).pack()
        ttk.Label(
            inner, wraplength=self.px(560), justify="center", style="Muted.TLabel",
            text="A Bitcoin test-network wallet whose keys are stored with post-quantum encryption. "
                 "Every payment needs a signed request from your owner key and the vault password.",
        ).pack(pady=(self.px(8), self.px(22)))
        buttons = ttk.Frame(inner)
        buttons.pack()
        primary_button(buttons, "Create a new vault", self.create_vault).pack(side="left", padx=self.px(6))
        ttk.Button(buttons, text="Open an existing vault…", command=self.choose_vault).pack(side="left", padx=self.px(6))
        ttk.Label(
            inner, style="Muted.TLabel", wraplength=self.px(640), justify="center",
            text="Made a vault with the command line? Open the folder that holds its 'vault' and 'clients' folders.",
        ).pack(pady=(self.px(22), 0))
        return frame

    def _build_workspace(self, parent) -> ttk.Frame:
        frame = ttk.Frame(parent, padding=(self.px(16), self.px(14), self.px(16), self.px(10)))
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(0, weight=1)

        side = ttk.Frame(frame, width=self.px(280))
        side.grid(row=0, column=0, sticky="nsw", padx=(0, self.px(16)))
        side.grid_propagate(False)
        side.rowconfigure(1, weight=1)
        side.columnconfigure(0, weight=1)
        ttk.Label(side, text="Wallets", style="Section.TLabel").grid(row=0, column=0, sticky="w", pady=(0, self.px(6)))
        self.wallet_list = ttk.Treeview(side, columns=("name", "address"), show="headings", selectmode="browse")
        self.wallet_list.heading("name", text="Name", anchor="w")
        self.wallet_list.heading("address", text="Address", anchor="w")
        self.wallet_list.column("name", width=self.px(100), anchor="w")
        self.wallet_list.column("address", width=self.px(170), anchor="w")
        self.wallet_list.grid(row=1, column=0, sticky="nsew")
        self.wallet_list.bind("<<TreeviewSelect>>", self._wallet_selected)
        buttons = ttk.Frame(side)
        buttons.grid(row=2, column=0, sticky="we", pady=(self.px(8), 0))
        ttk.Button(buttons, text="New wallet", command=self.new_wallet).pack(side="left")
        ttk.Button(buttons, text="Import key…", command=self.import_wallet).pack(side="left", padx=(self.px(6), 0))
        self.vault_label = ttk.Label(side, text="", style="Muted.TLabel", wraplength=self.px(270), justify="left")
        self.vault_label.grid(row=3, column=0, sticky="we", pady=(self.px(12), 0))

        content = ttk.Frame(frame)
        content.grid(row=0, column=1, sticky="nsew")
        content.columnconfigure(0, weight=1)
        content.rowconfigure(1, weight=1)
        top = ttk.Frame(content)
        top.grid(row=0, column=0, sticky="we", pady=(0, self.px(8)))
        self.wallet_title = ttk.Label(top, text="", style="Heading.TLabel")
        self.wallet_title.pack(side="left")
        self.wallet_subtitle = ttk.Label(top, text="", style="Muted.TLabel")
        self.wallet_subtitle.pack(side="left", padx=(self.px(12), 0), pady=(self.px(6), 0))
        ttk.Button(top, text="⟳ Refresh", command=self.refresh).pack(side="right")

        self.tabs = ttk.Notebook(content)
        self.tabs.grid(row=1, column=0, sticky="nsew")
        self.tabs.add(self._build_receive(self.tabs), text="Receive")
        self.tabs.add(self._build_send(self.tabs), text="Send")
        self.tabs.add(self._build_history(self.tabs), text="History")
        self.tabs.add(self._build_audit(self.tabs), text="Security log")

        self.empty = ttk.Frame(content)
        ttk.Label(self.empty, text="No wallets yet", style="Heading.TLabel").pack(pady=(self.px(80), self.px(6)))
        ttk.Label(self.empty, text="Create a wallet to get a testnet address.", style="Muted.TLabel").pack()
        primary_button(self.empty, "New wallet", self.new_wallet).pack(pady=self.px(16))
        return frame

    def _build_receive(self, parent) -> ttk.Frame:
        tab = ttk.Frame(parent, padding=self.px(18))
        tab.columnconfigure(0, weight=1)
        ttk.Label(tab, text="Your testnet address", style="Section.TLabel").grid(row=0, column=0, sticky="w")
        row = ttk.Frame(tab)
        row.grid(row=1, column=0, sticky="we", pady=(self.px(6), self.px(4)))
        row.columnconfigure(0, weight=1)
        self.address_box = ttk.Entry(row, font=(MONO, 12), state="readonly")
        self.address_box.grid(row=0, column=0, sticky="we", ipady=self.px(3))
        ttk.Button(row, text="Copy", command=self.copy_address).grid(row=0, column=1, padx=(self.px(8), 0))
        ttk.Button(row, text="View in explorer", command=self.open_address).grid(row=0, column=2, padx=(self.px(6), 0))
        self.receive_hint = ttk.Label(tab, text="", style="Muted.TLabel")
        self.receive_hint.grid(row=2, column=0, sticky="w")

        cards = ttk.Frame(tab)
        cards.grid(row=3, column=0, sticky="we", pady=(self.px(18), self.px(18)))
        self.balance_cards = {}
        for column, (key, title) in enumerate([("confirmed", "Confirmed"), ("unconfirmed", "Pending"), ("total", "Total")]):
            cards.columnconfigure(column, weight=1, uniform="cards")
            box = card(cards)
            box.grid(row=0, column=column, sticky="we", padx=(0 if column == 0 else self.px(10), 0))
            tk.Label(box, text=title.upper(), bg=CARD, fg=MUTED, font=(UI_BOLD, 8)).pack(anchor="w", padx=self.px(14), pady=(self.px(10), 0))
            value = tk.Label(box, text="—", bg=CARD, fg="#111827", font=(UI_BOLD, 18))
            value.pack(anchor="w", padx=self.px(14))
            detail = tk.Label(box, text="", bg=CARD, fg=MUTED, font=(UI, 9))
            detail.pack(anchor="w", padx=self.px(14), pady=(0, self.px(10)))
            self.balance_cards[key] = (value, detail)

        ttk.Label(tab, text="Get free test coins", style="Section.TLabel").grid(row=4, column=0, sticky="w")
        ttk.Label(
            tab, style="Muted.TLabel", wraplength=self.px(700), justify="left",
            text="Copy the address above into a faucet. Faucets ask you to solve a CAPTCHA; the coins show up here "
                 "as Pending within a minute or two and confirm in about 10 minutes.",
        ).grid(row=5, column=0, sticky="w", pady=(self.px(2), self.px(6)))
        self.faucet_row = ttk.Frame(tab)
        self.faucet_row.grid(row=6, column=0, sticky="w")

        ttk.Separator(tab).grid(row=7, column=0, sticky="we", pady=self.px(18))
        ttk.Label(
            tab, style="Muted.TLabel", wraplength=self.px(700), justify="left",
            text="How this wallet is protected: the private key is stored encrypted under ML-KEM-768 and is never "
                 "shown to this window when you pay. A payment needs a request signed with your ML-DSA-65 owner key "
                 "and the vault password, and the vault signs only the exact payment in that request.",
        ).grid(row=8, column=0, sticky="w")
        return tab

    def _build_send(self, parent) -> ttk.Frame:
        tab = ttk.Frame(parent, padding=self.px(18))
        tab.columnconfigure(1, weight=1)
        self.available = ttk.Label(tab, text="", style="Muted.TLabel")
        self.available.grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, self.px(12)))

        self.to_var = tk.StringVar()
        self.amount_var = tk.StringVar()
        self.all_var = tk.BooleanVar(value=False)
        self.fee_var = tk.StringVar(value="2")

        ttk.Label(tab, text="Pay to", style="Strong.TLabel").grid(row=1, column=0, sticky="w", padx=(0, self.px(14)))
        ttk.Entry(tab, textvariable=self.to_var, font=(MONO, 11)).grid(row=1, column=1, columnspan=2, sticky="we", ipady=self.px(2))
        self.to_check = ttk.Label(tab, text=" ", style="Muted.TLabel")
        self.to_check.grid(row=2, column=1, columnspan=2, sticky="w", pady=(self.px(2), self.px(10)))

        ttk.Label(tab, text="Amount", style="Strong.TLabel").grid(row=3, column=0, sticky="w")
        amount_row = ttk.Frame(tab)
        amount_row.grid(row=3, column=1, columnspan=2, sticky="w")
        self.amount_entry = ttk.Entry(amount_row, textvariable=self.amount_var, width=16, font=(UI, 11))
        self.amount_entry.pack(side="left", ipady=self.px(1))
        ttk.Label(amount_row, text="sats").pack(side="left", padx=(self.px(6), self.px(16)))
        ttk.Checkbutton(amount_row, text="Send everything", variable=self.all_var).pack(side="left")
        self.amount_hint = ttk.Label(tab, text=" ", style="Muted.TLabel")
        self.amount_hint.grid(row=4, column=1, columnspan=2, sticky="w", pady=(self.px(2), self.px(10)))

        ttk.Label(tab, text="Fee rate", style="Strong.TLabel").grid(row=5, column=0, sticky="w")
        fee_row = ttk.Frame(tab)
        fee_row.grid(row=5, column=1, columnspan=2, sticky="w")
        ttk.Spinbox(fee_row, from_=1, to=MAX_FEE_RATE, textvariable=self.fee_var, width=6, font=(UI, 11)).pack(side="left")
        ttk.Label(fee_row, text="sat/vB").pack(side="left", padx=(self.px(6), self.px(16)))
        ttk.Button(fee_row, text="Use network rate", command=lambda: self.fetch_fee_rate(quiet=False)).pack(side="left")
        self.fee_hint = ttk.Label(tab, text=" ", style="Muted.TLabel")
        self.fee_hint.grid(row=6, column=1, columnspan=2, sticky="w", pady=(self.px(2), self.px(14)))

        self.review_button = primary_button(tab, "Review and send…", self.review_send)
        self.review_button.grid(row=7, column=1, sticky="w")

        steps = card(tab)
        steps.grid(row=8, column=0, columnspan=3, sticky="we", pady=(self.px(22), 0))
        tk.Label(steps, text="WHAT HAPPENS WHEN YOU SEND", bg=CARD, fg=MUTED, font=(UI_BOLD, 8)).grid(
            row=0, column=0, columnspan=3, sticky="w", padx=self.px(14), pady=(self.px(10), self.px(4))
        )
        self.step_widgets = []
        for index, (title, detail) in enumerate(SEND_STEPS):
            mark = tk.Label(steps, text="○", bg=CARD, fg=MUTED, font=("Segoe UI Symbol", 13), width=2)
            mark.grid(row=index + 1, column=0, padx=(self.px(10), 0), pady=self.px(3))
            tk.Label(steps, text=f"{index + 1}. {title}", bg=CARD, font=(UI_BOLD, 10)).grid(row=index + 1, column=1, sticky="w")
            note = tk.Label(steps, text=detail, bg=CARD, fg=MUTED, font=(UI, 9), wraplength=self.px(480), justify="left")
            note.grid(row=index + 1, column=2, sticky="w", padx=(self.px(12), self.px(14)))
            self.step_widgets.append((mark, note, detail))
        tk.Frame(steps, bg=CARD, height=self.px(8)).grid(row=len(SEND_STEPS) + 1, column=0)

        for var in (self.to_var, self.amount_var, self.all_var, self.fee_var):
            var.trace_add("write", lambda *args: self._update_send_hints())
        return tab

    def _build_history(self, parent) -> ttk.Frame:
        tab = ttk.Frame(parent, padding=self.px(14))
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)
        ttk.Label(tab, text="Double-click a transaction to open it in the block explorer.", style="Muted.TLabel").grid(
            row=0, column=0, sticky="w", pady=(0, self.px(8))
        )
        columns = {"date": ("Date", 140), "amount": ("Amount (sats)", 130), "fee": ("Fee", 80),
                   "status": ("Status", 110), "txid": ("Transaction ID", 330)}
        self.history_list = ttk.Treeview(tab, columns=list(columns), show="headings", selectmode="browse")
        for key, (title, width) in columns.items():
            anchor = "e" if key in ("amount", "fee") else "w"
            self.history_list.heading(key, text=title, anchor=anchor)
            self.history_list.column(key, width=self.px(width), anchor=anchor, stretch=key == "txid")
        self.history_list.tag_configure("in", foreground=GREEN)
        self.history_list.tag_configure("out", foreground="#9A3412")
        self.history_list.grid(row=1, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(tab, orient="vertical", command=self.history_list.yview)
        scroll.grid(row=1, column=1, sticky="ns")
        self.history_list.configure(yscrollcommand=scroll.set)
        self.history_list.bind("<Double-1>", self._open_transaction)
        self.history_empty = ttk.Label(tab, text="", style="Muted.TLabel")
        self.history_empty.grid(row=2, column=0, sticky="w", pady=(self.px(8), 0))
        return tab

    def _build_audit(self, parent) -> ttk.Frame:
        tab = ttk.Frame(parent, padding=self.px(14))
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)
        self.chain_status = ttk.Label(tab, text="", style="Strong.TLabel")
        self.chain_status.grid(row=0, column=0, sticky="w", pady=(0, self.px(8)))
        columns = {"time": ("Time", 150), "event": ("Event", 170), "details": ("Details", 460)}
        self.audit_list = ttk.Treeview(tab, columns=list(columns), show="headings", selectmode="browse")
        for key, (title, width) in columns.items():
            self.audit_list.heading(key, text=title, anchor="w")
            self.audit_list.column(key, width=self.px(width), anchor="w", stretch=key == "details")
        self.audit_list.tag_configure("alert", foreground=RED)
        self.audit_list.grid(row=1, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(tab, orient="vertical", command=self.audit_list.yview)
        scroll.grid(row=1, column=1, sticky="ns")
        self.audit_list.configure(yscrollcommand=scroll.set)
        ttk.Label(
            tab, style="Muted.TLabel",
            text="Each record holds the SHA-256 of the one before it, so editing or deleting a line breaks the chain.",
            wraplength=self.px(760),
        ).grid(row=2, column=0, sticky="w", pady=(self.px(8), 0))
        return tab

    # --- background work ---

    def post(self, callback, *args):
        """Run `callback(*args)` on the Tk thread. Safe to call from any thread."""
        self._inbox.put((callback, args))

    def run_task(self, work, done=None, failed=None, *, busy: str = "Working…"):
        """Run `work()` on a worker thread, then `done(result)` or `failed(error)` on the Tk thread."""
        self._busy += 1
        self.root.configure(cursor="watch")
        self.set_status(busy)
        self._status_is_busy = True

        def worker():
            try:
                result = work()
            except Exception as error:  # noqa: BLE001 - every failure is reported in the window
                self.post(self._task_ended, failed or self.show_error, error)
            else:
                self.post(self._task_ended, done or (lambda value: None), result)

        threading.Thread(target=worker, daemon=True).start()

    def _task_ended(self, callback, value):
        self._busy -= 1
        if self._busy == 0:
            self.root.configure(cursor="")
        callback(value)
        if self._busy == 0 and self._status_is_busy:
            self.set_status("Ready")

    def _poll(self):
        try:
            if not self.root.winfo_exists():
                return  # the window was closed: drop late results
        except tk.TclError:
            return
        try:
            while True:
                callback, args = self._inbox.get_nowait()
                callback(*args)
        except queue.Empty:
            pass
        self.root.after(50, self._poll)

    def set_status(self, text: str, *, error: bool = False):
        self._status_is_busy = False
        self.status_text.configure(text=text, style="Bad.TLabel" if error else "Muted.TLabel")

    # --- vault ---

    def show_welcome(self):
        self.workspace.pack_forget()
        self.welcome.pack(fill="both", expand=True)
        self.status_info.configure(text="No vault open")

    def set_backend(self, backend: WalletBackend):
        backend.network = self.network
        self.backend = backend
        self.settings.update(vault=str(backend.vault.path), key=str(backend.key_path), network=self.network)
        save_settings(self.settings, self.settings_path)
        self.welcome.pack_forget()
        self.workspace.pack(fill="both", expand=True)
        self._menus_enabled(True)
        self.vault_label.configure(text=f"Vault folder:\n{backend.vault.path}")
        self._update_network_labels()
        self.load_wallets()
        self.fetch_fee_rate(quiet=True)

    def create_vault(self):
        answer = NewVaultDialog(self.root, Path.home() / "QuantumVault").show()
        if not answer:
            return
        folder, vault_password, key_password = answer
        options = dict(self.backend_options, network=self.network)

        def work():
            backend = WalletBackend.create(folder, vault_password, key_password, **options)
            backend.new_wallet("main")
            return backend

        def done(backend):
            self.set_backend(backend)
            messagebox.showinfo(
                "Vault created",
                f"Your vault is in {folder}.\n\nA first wallet, 'main', is ready. Copy its address on the Receive tab "
                "into a faucet to get free test coins.",
                parent=self.root,
            )

        self.run_task(work, done, busy="Creating the vault (scrypt, ML-KEM-768, ML-DSA-65)…")

    def choose_vault(self):
        folder = filedialog.askdirectory(parent=self.root, title="Choose the vault folder, or the folder that holds it")
        if folder:
            self.open_vault(Path(folder))

    def open_vault(self, folder: Path, key_path: Path | None = None, *, quiet: bool = False) -> bool:
        try:
            backend = WalletBackend.open(folder, key_path, network=self.network, **self.backend_options)
        except NoOwnerKey:
            if quiet:
                return False
            key = filedialog.askopenfilename(
                parent=self.root, title="Choose your owner key", filetypes=[("Owner key", "*.key"), ("All files", "*.*")]
            )
            return bool(key) and self.open_vault(folder, Path(key))
        except (VaultError, OSError, ValueError, KeyError) as error:
            if quiet:
                self.set_status(f"Could not open the last vault: {error}", error=True)
            else:
                self.show_error(error, title="Could not open the vault")
            return False
        self.set_backend(backend)
        return True

    def choose_key(self):
        if not self.backend:
            return
        key = filedialog.askopenfilename(
            parent=self.root, title="Choose your owner key", filetypes=[("Owner key", "*.key"), ("All files", "*.*")]
        )
        if not key:
            return
        try:
            self.backend.use_key(Path(key))
        except (VaultError, OSError, ValueError) as error:
            self.show_error(error)
            return
        self.settings["key"] = key
        save_settings(self.settings, self.settings_path)
        self._update_network_labels()

    def change_network(self):
        self.network = self.network_var.get()
        self.settings["network"] = self.network
        save_settings(self.settings, self.settings_path)
        self._update_network_labels()
        if self.backend:
            self.backend.network = self.network
            self._show_wallet(self.current)
            self.fetch_fee_rate(quiet=True)

    def _update_network_labels(self):
        self.badge.configure(text=f"{self.network.upper()}  ·  TEST COINS ONLY")
        if self.backend:
            self.status_info.configure(
                text=f"Network: {NETWORK_LABELS.get(self.network, self.network)}   ·   Owner key: {self.backend.key_path.name}"
            )
        for child in self.faucet_row.winfo_children():
            child.destroy()
        faucets = FAUCETS.get(self.network, [])
        for index, (name, _) in enumerate(faucets):
            ttk.Button(self.faucet_row, text=f"{name} ↗", command=lambda i=index: self.open_faucet(i)).pack(
                side="left", padx=(0, self.px(8))
            )
        if not faucets:
            ttk.Label(self.faucet_row, text="No faucet listed for this network.", style="Muted.TLabel").pack(side="left")

    # --- wallets ---

    def load_wallets(self, select: str | None = None):
        self.addresses = dict(self.backend.wallets())
        self.wallet_list.delete(*self.wallet_list.get_children())
        for wallet_id, address in self.addresses.items():
            self.wallet_list.insert("", "end", iid=wallet_id, values=(wallet_id, short(address, 9, 6)))
        target = select if select in self.addresses else self.current if self.current in self.addresses else None
        target = target or next(iter(self.addresses), None)
        if target:
            self.wallet_list.selection_set(target)
            self.wallet_list.see(target)
        self._show_wallet(target)

    def _wallet_selected(self, event=None):
        selection = self.wallet_list.selection()
        if selection and selection[0] != self.current:
            self._show_wallet(selection[0])

    def _show_wallet(self, wallet_id: str | None):
        self.current = wallet_id
        self.balance = None
        if wallet_id is None:
            self.tabs.grid_remove()
            self.empty.grid(row=1, column=0, sticky="nsew")
            self.wallet_title.configure(text="")
            self.wallet_subtitle.configure(text="")
            self.load_audit()
            return
        self.empty.grid_remove()
        self.tabs.grid()
        address = self.addresses[wallet_id]
        self.wallet_title.configure(text=wallet_id)
        self.wallet_subtitle.configure(text=NETWORK_LABELS.get(self.network, self.network))
        self.address_box.configure(state="normal")
        self.address_box.delete(0, "end")
        self.address_box.insert(0, address)
        self.address_box.configure(state="readonly")
        self.receive_hint.configure(text=f"Share this address to receive test bitcoin on {self.network}. Never send real bitcoin to it.")
        for value, detail in self.balance_cards.values():
            value.configure(text="…")
            detail.configure(text="")
        self.show_history([])
        self.history_empty.configure(text="Loading…")
        self._reset_steps()
        self._update_send_hints()
        self.refresh()

    def new_wallet(self):
        self._add_wallet(importing=False)

    def import_wallet(self):
        self._add_wallet(importing=True)

    def _add_wallet(self, *, importing: bool):
        if not self.backend:
            return
        answer = WalletNameDialog(self.root, importing=importing).show()
        if not answer:
            return
        name, key = answer
        try:
            self.backend.import_wallet(name, key) if importing else self.backend.new_wallet(name)
        except VaultError as error:
            self.show_error(error)
            return
        self.load_wallets(select=name)
        self.set_status(f"Wallet '{name}' {'imported' if importing else 'created'} and encrypted into the vault.")

    def refresh(self):
        if not self.backend or not self.current:
            return
        backend, wallet_id, network = self.backend, self.current, self.network

        def still_showing() -> bool:
            return backend is self.backend and wallet_id == self.current and network == self.network

        def done(result):
            if still_showing():
                balance, history = result
                self.show_balance(balance)
                self.show_history(history)
                self.set_status(f"Updated {datetime.now():%H:%M:%S} from mempool.space ({backend.network})")

        def failed(error):
            if still_showing():
                for value, detail in self.balance_cards.values():
                    value.configure(text="—")
                    detail.configure(text="unavailable")
                self.history_empty.configure(text="Could not load the history.")
                self.set_status(f"Could not reach the test network: {error}", error=True)

        self.run_task(lambda: (backend.balance(wallet_id), backend.history(wallet_id)), done, failed,
                      busy=f"Checking {backend.network}…")
        self.load_audit()

    def show_balance(self, balance: Balance):
        self.balance = balance
        for key, amount in (("confirmed", balance.confirmed), ("unconfirmed", balance.unconfirmed), ("total", balance.total)):
            value, detail = self.balance_cards[key]
            value.configure(text=sats(amount))
            detail.configure(text=tbtc(amount))
        coins = f"{balance.coins} coin{'s' if balance.coins != 1 else ''}"
        self.balance_cards["total"][1].configure(text=f"{tbtc(balance.total)}  ·  {coins}")
        self._update_send_hints()

    def show_history(self, transactions):
        self.history_list.delete(*self.history_list.get_children())
        self._history_txids = {}
        for tx in transactions:
            when = datetime.fromtimestamp(tx.block_time).strftime("%Y-%m-%d %H:%M") if tx.block_time else "—"
            row = self.history_list.insert(
                "", "end", tags=("in" if tx.amount >= 0 else "out",),
                values=(when, f"{tx.amount:+,}", f"{tx.fee:,}", "Confirmed" if tx.confirmed else "In mempool", short(tx.txid, 20, 8)),
            )
            self._history_txids[row] = tx.txid
        self.history_empty.configure(
            text=f"{len(transactions)} transaction{'s' if len(transactions) != 1 else ''} (the explorer returns the most recent ones)"
            if transactions else "No transactions yet. Get free test coins from a faucet on the Receive tab."
        )

    def load_audit(self):
        if not self.backend or self.sending:  # the log is being written to during a payment
            return
        records, broken = self.backend.audit()
        if broken is None:
            self.chain_status.configure(
                text=f"✓  Hash chain intact: all {len(records)} records link to the one before", style="GoodStrong.TLabel"
            )
        else:
            self.chain_status.configure(text=f"✗  Chain broken at line {broken}: the log was changed", style="BadStrong.TLabel")
        self.audit_list.delete(*self.audit_list.get_children())
        for record in reversed(records):
            try:
                when = datetime.fromisoformat(record["time"]).astimezone().strftime("%Y-%m-%d %H:%M:%S")
            except (KeyError, ValueError):
                when = record.get("time", "")
            event = record.get("event", "")
            details = "   ".join(
                f"{key.replace('_id', '')}={short(str(value), 12, 4) if key in ('client_id', 'txid', 'fingerprint') else value}"
                for key, value in record.items() if key not in ("time", "event", "prev")
            )
            tags = ("alert",) if event in ("denied", "send_failed", "broadcast_failed", "released") else ()
            self.audit_list.insert("", "end", values=(when, EVENTS.get(event, event), details), tags=tags)

    # --- receive ---

    def copy_address(self):
        if self.current:
            self.root.clipboard_clear()
            self.root.clipboard_append(self.addresses[self.current])
            self.set_status("Address copied to the clipboard.")

    def open_address(self):
        if self.current:
            webbrowser.open(self.backend.chain().address_url(self.addresses[self.current]))

    def open_faucet(self, index: int):
        faucets = FAUCETS.get(self.network, [])
        if index < len(faucets):
            webbrowser.open(faucets[index][1])

    def _open_transaction(self, event=None):
        selection = self.history_list.selection()
        if selection and self.backend:
            webbrowser.open(self.backend.chain().tx_url(self._history_txids[selection[0]]))

    # --- send ---

    def _update_send_hints(self):
        if not hasattr(self, "fee_hint"):
            return
        balance = self.balance
        self.available.configure(
            text=f"From '{self.current}'  ·  available {sats(balance.total)} in {balance.coins} coin{'s' if balance.coins != 1 else ''}"
            if balance and self.current else f"From '{self.current}'" if self.current else ""
        )
        to, to_script = self.to_var.get().strip(), 22
        if not to:
            self.to_check.configure(text=f"A {self.network} address (tb1…, m…, n… or 2…)", style="Muted.TLabel")
        else:
            try:
                to_script = len(address_to_script(to))
                own = self.current and to == self.addresses.get(self.current)
                self.to_check.configure(text="✓ This wallet's own address" if own else "✓ Valid test-network address",
                                        style="Good.TLabel")
            except BitcoinError as error:
                self.to_check.configure(text=f"✗ {error}", style="Bad.TLabel")

        self.amount_entry.configure(state="disabled" if self.all_var.get() else "normal")
        amount = self.amount_var.get().strip().replace(",", "")
        if self.all_var.get():
            self.amount_hint.configure(text="The whole balance, minus the network fee", style="Muted.TLabel")
        elif amount.isdigit():
            low = int(amount) < DUST_LIMIT
            self.amount_hint.configure(text=f"At least {DUST_LIMIT} sats" if low else tbtc(int(amount)),
                                       style="Bad.TLabel" if low else "Muted.TLabel")
        else:
            self.amount_hint.configure(text="Whole sats: 100,000,000 sats = 1 tBTC" if not amount else "✗ Enter a whole number of sats",
                                       style="Muted.TLabel" if not amount else "Bad.TLabel")

        rate = self.fee_var.get().strip()
        if rate.isdigit() and 1 <= int(rate) <= MAX_FEE_RATE:
            if balance and balance.coins:
                fee = estimate_fee(balance.coins, int(rate), self.all_var.get(), to_script)
                coins = f"{balance.coins} coin{'s' if balance.coins != 1 else ''}"
                text = f"≈ {sats(fee)} fee to spend {coins}  ·  the vault sets the exact fee when it signs"
            else:
                text = "No coins to spend yet" if balance else "The fee depends on the coins spent"
            self.fee_hint.configure(text=text, style="Muted.TLabel")
        else:
            self.fee_hint.configure(text=f"✗ 1 to {MAX_FEE_RATE} sat/vB", style="Bad.TLabel")

    def payment_inputs(self) -> tuple[str, int | str, int]:
        """The form's payment, checked. Raises ValueError with a message for the person."""
        if not self.current:
            raise ValueError("Choose a wallet first.")
        to = self.to_var.get().strip()
        if not to:
            raise ValueError("Enter the address to pay.")
        try:
            address_to_script(to)
        except BitcoinError as error:
            raise ValueError(str(error)) from None
        if self.all_var.get():
            amount = "all"
        else:
            text = self.amount_var.get().strip().replace(",", "")
            if not text.isdigit() or int(text) < DUST_LIMIT:
                raise ValueError(f"Enter an amount of at least {DUST_LIMIT} sats, or tick 'Send everything'.")
            amount = int(text)
            if self.balance and amount > self.balance.total:
                raise ValueError(f"The wallet holds {sats(self.balance.total)}; {sats(amount)} is more than that.")
        rate = self.fee_var.get().strip()
        if not rate.isdigit() or not 1 <= int(rate) <= MAX_FEE_RATE:
            raise ValueError(f"The fee rate must be a whole number from 1 to {MAX_FEE_RATE} sat/vB.")
        return to, amount, int(rate)

    def review_send(self):
        if self.sending:
            return
        try:
            to, amount, fee_rate = self.payment_inputs()
        except ValueError as error:
            messagebox.showwarning("Check the payment", str(error), parent=self.root)
            return
        what = "everything in the wallet" if amount == "all" else sats(amount)
        passwords = self.ask_passwords(
            "Approve payment", f"Send {what} from '{self.current}' on {self.network} to:", "Sign request",
            address=to, note="Next you will see the exact fee and confirm once more. Nothing is broadcast before that.",
        )
        if passwords:
            self.start_send(to, amount, fee_rate, *passwords)

    def start_send(self, to: str, amount: int | str, fee_rate: int, key_password: str, vault_password: str):
        backend, wallet_id = self.backend, self.current
        self.sending = True
        self.review_button.configure(state="disabled")
        self._reset_steps()
        self._step(0, "running")

        def work():
            return backend.prepare_send(
                wallet_id, to, amount, fee_rate, key_password, vault_password, progress=lambda step: self.post(self._request_signed)
            )

        self.run_task(work, lambda result: self._send_prepared(backend, *result), self._send_failed, busy="Signing the payment…")

    def _request_signed(self):
        self._step(0, "done", "signed with the ML-DSA-65 owner key")
        self._step(1, "running")

    def _send_prepared(self, backend, spend, chain):
        self._step(1, "done", "signature, owner, freshness and replay checks passed")
        self._step(2, "done", f"signed transaction {short(spend.tx.txid(), 12, 6)}; fee {sats(spend.fee)}")
        self._step(3, "running", "waiting for your confirmation")
        self.set_status("Signed. Waiting for your confirmation before broadcasting.")
        if not self.confirm_broadcast(spend):
            self._step(3, "skipped", "cancelled: the signed transaction was discarded, nothing was sent")
            self._send_finished()
            self.set_status("Payment cancelled. Nothing was sent.")
            return
        self._step(3, "running", "sending to mempool.space…")
        self.run_task(lambda: backend.broadcast(spend, chain), lambda txid: self._broadcast_done(chain, txid),
                      self._send_failed, busy="Broadcasting…")

    def _broadcast_done(self, chain, txid: str):
        self._step(3, "done", f"in the mempool as {short(txid, 12, 6)}")
        self._send_finished()
        self.to_var.set("")
        self.amount_var.set("")
        self.all_var.set(False)
        self._update_send_hints()
        self.set_status(f"Sent. Transaction {short(txid, 12, 6)} is in the {chain.network} mempool.")
        self.show_sent(txid, chain.tx_url(txid))
        self.refresh()

    def _send_failed(self, error: Exception):
        step = self._running_step or 0
        refused = isinstance(error, AccessDenied) and error.reason not in ("bad_password", "integrity")
        if step == 1 and not refused:  # the checks passed; decrypting, finding coins or signing failed
            self._step(1, "done", "signature, owner, freshness and replay checks passed")
            step = 2
        self._step(step, "failed", DENIALS.get(error.reason, error.reason) if isinstance(error, AccessDenied) else str(error))
        for later in range(step + 1, len(SEND_STEPS)):
            self._step(later, "skipped")
        self._send_finished()
        self.set_status("The payment was not sent.", error=True)
        self.show_error(error, title="Payment not sent")

    def _send_finished(self):
        self.sending = False
        self.review_button.configure(state="normal")
        self.load_audit()

    def _reset_steps(self):
        self._running_step = None
        for index in range(len(SEND_STEPS)):
            self._step(index, "pending")

    def _step(self, index: int, state: str, detail: str | None = None):
        mark, note, default = self.step_widgets[index]
        symbol, colour = STEP_MARKS[state]
        mark.configure(text=symbol, fg=colour)
        note.configure(text=detail or default, fg=RED if state == "failed" else MUTED)
        if state == "running":
            self._running_step = index

    def fetch_fee_rate(self, *, quiet: bool):
        if not self.backend:
            return
        backend = self.backend

        def done(rate):
            if backend is self.backend:
                self.fee_var.set(str(rate))
                self.set_status(f"Network fee rate on {backend.network}: {rate} sat/vB for confirmation in about 30 minutes.")

        self.run_task(backend.fee_rate, done, (lambda error: None) if quiet else self.show_error,
                      busy="Fetching the network fee rate…")

    # --- key release ---

    def reveal_key(self):
        if not self.backend or not self.current:
            return
        if not messagebox.askokcancel(
            "Reveal private key",
            "Anyone who sees this key can spend the wallet's coins without the vault. Releasing it is recorded "
            "in the security log.\n\nShow the private key?",
            icon="warning", parent=self.root,
        ):
            return
        passwords = self.ask_passwords(
            "Release private key", f"Releasing the key of '{self.current}' needs both factors, like a payment.", "Release key"
        )
        if not passwords:
            return
        backend, wallet_id = self.backend, self.current

        def done(key_hex):
            self.load_audit()
            InfoDialog(
                self.root, "Private key", f"Private key of '{wallet_id}'",
                "Keep it secret. Close this window when you are done; the key is not stored anywhere else by this app.",
                key_hex, heading_style="Heading.TLabel",
            ).show()

        def failed(error):
            self.load_audit()
            self.show_error(error, title="Key not released")

        self.run_task(lambda: backend.reveal_key(wallet_id, *passwords), done, failed, busy="Releasing the key…")

    # --- dialogs (replaced in tests) ---

    def ask_passwords(self, title: str, message: str, ok_text: str, **details):
        return PasswordsDialog(self.root, title, message, ok_text, **details).show()

    def confirm_broadcast(self, spend) -> bool:
        return bool(ConfirmSendDialog(self.root, spend, self.network).show())

    def show_sent(self, txid: str, url: str):
        InfoDialog(
            self.root, "Payment sent", "✓  Broadcast to the test network",
            "The transaction is in the mempool. It usually confirms within about 10 minutes; "
            "the History tab shows its status.",
            txid, link=url, heading_style="GoodHeading.TLabel",
        ).show()

    def show_error(self, error: BaseException, *, title: str = "Something went wrong"):
        messagebox.showerror(title, friendly(error), parent=self.root)

    def open_attack_lab(self) -> AttackLabWindow:
        lab = getattr(self, "attack_lab", None)
        if lab is not None and lab.winfo_exists():
            lab.lift()
            return lab
        self.attack_lab = AttackLabWindow(self)
        return self.attack_lab

    def about(self):
        messagebox.showinfo(
            "About Quantum Vault",
            f"Quantum Vault {__version__}\n\nA Bitcoin test-network wallet built on a post-quantum key vault:\n"
            "ML-KEM-768 (FIPS 203) encrypts the stored keys; ML-DSA-65 (FIPS 204) signs every request.\n\n"
            "Test networks only. Mainnet addresses are refused.",
            parent=self.root,
        )


def main(vault: str | None = None, network: str | None = None) -> int:
    _windows_setup()
    root = tk.Tk()
    WalletWindow(root, vault=vault, network=network)
    root.mainloop()
    return 0


def _windows_setup():
    """Sharp text on high-DPI screens, and the window's own icon in the taskbar."""
    if sys.platform != "win32":
        return
    import ctypes

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("QuantumVault.Wallet")
    except (AttributeError, OSError):
        pass
