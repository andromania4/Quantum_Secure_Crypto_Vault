"""The desktop window, driven without a person: its dialogs are replaced and the chain is fake."""

import time
import tkinter as tk

import pytest

from qvault import gui
from qvault.app import WalletBackend
from qvault.bitcoin import Utxo, address_to_script, build_spend
from qvault.errors import AccessDenied, WrongPassword

from .conftest import FAKE_TXID, FAST_SCRYPT_N

TO_ADDRESS = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"


@pytest.fixture(scope="session")
def tk_app():
    """One Tk interpreter for the run: starting many in one process under pytest's fd capture is flaky on Windows."""
    try:
        app = tk.Tk()
    except tk.TclError as error:
        pytest.skip(f"Tk cannot start here: {error}")
    app.withdraw()
    yield app
    app.destroy()


@pytest.fixture
def root(tk_app):
    root = tk.Toplevel(tk_app)
    root.withdraw()
    yield root
    root.destroy()


@pytest.fixture
def window(root, tmp_path, fake_chain, monkeypatch):
    monkeypatch.chdir(tmp_path)
    backend = WalletBackend.create(tmp_path / "w", "vault-pw", "key-pw", scrypt_n=FAST_SCRYPT_N, chain_for=fake_chain)
    backend.import_wallet("main", "11" * 32)
    window = gui.WalletWindow(root, backend=backend, settings_path=tmp_path / "gui.json")
    window.errors, window.sent = [], []
    window.show_error = lambda error, title="": window.errors.append(error)
    window.show_sent = lambda txid, url: window.sent.append(txid)
    window.confirm_broadcast = lambda spend: True
    settle(window)
    return window


def settle(window, until=lambda: True, timeout=15):
    """Run the Tk loop until no background work is left and `until()` holds."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        window.root.update()
        if window._busy == 0 and window._inbox.empty() and until():
            return
        time.sleep(0.01)
    raise AssertionError("the window did not finish its work")


def marks(window):
    return "".join(mark.cget("text") for mark, _, _ in window.step_widgets)


def pay(window, passwords, amount="25000"):
    window.ask_passwords = lambda *args, **details: passwords
    window.to_var.set(TO_ADDRESS)
    window.amount_var.set(amount)
    window.review_send()
    settle(window)


def test_window_shows_the_wallet(window):
    assert window.wallet_list.get_children() == ("main",)
    assert window.balance_cards["confirmed"][0].cget("text") == "60,000 sats"
    assert window.balance_cards["total"][0].cget("text") == "100,000 sats"
    rows = [window.history_list.item(row, "values") for row in window.history_list.get_children()]
    assert [(row[1], row[3]) for row in rows] == [("-25,300", "In mempool"), ("+60,000", "Confirmed")]
    assert "intact" in window.chain_status.cget("text")
    assert window.fee_var.get() == "3"  # fetched from the network
    assert window.address_box.get() == window.backend.vault.address("main")


def test_payment_through_the_window(window, fake_chain):
    pay(window, ("key-pw", "vault-pw"))
    assert window.sent == [FAKE_TXID] and len(fake_chain.sent) == 1
    assert marks(window) == "✓✓✓✓"
    assert window.to_var.get() == "" and window.errors == []
    events = [window.audit_list.item(row, "values")[1] for row in window.audit_list.get_children()]
    assert events[:2] == ["Broadcast", "Transaction signed"]


def test_wrong_owner_password_fails_at_the_first_step(window, fake_chain):
    pay(window, ("wrong", "vault-pw"))
    assert marks(window) == "✗–––"
    assert isinstance(window.errors[0], WrongPassword) and fake_chain.sent == []
    assert str(window.review_button.cget("state")) == "normal"


def test_wrong_vault_password_fails_at_the_vault_step(window, fake_chain):
    pay(window, ("key-pw", "wrong"))
    assert marks(window) == "✓✓✗–"
    assert window.errors[0].reason == "bad_password" and fake_chain.sent == []


def test_empty_wallet_fails_after_the_checks_pass(window, fake_chain):
    fake_chain.coins = []
    pay(window, ("key-pw", "vault-pw"))
    assert marks(window) == "✓✓✗–"
    assert "no coins" in str(window.errors[0])


def test_declining_at_the_confirmation_sends_nothing(window, fake_chain):
    window.confirm_broadcast = lambda spend: False
    pay(window, ("key-pw", "vault-pw"))
    assert marks(window) == "✓✓✓–" and fake_chain.sent == [] and window.sent == []


@pytest.mark.parametrize(
    "to, amount, fee, message",
    [
        ("", "25000", "3", "address"),
        ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "25000", "3", "mainnet"),
        (TO_ADDRESS, "100", "3", "at least"),
        (TO_ADDRESS, "250000", "3", "more than"),
        (TO_ADDRESS, "25000", "0", "fee rate"),
    ],
)
def test_form_is_checked_before_asking_for_passwords(window, to, amount, fee, message):
    window.to_var.set(to)
    window.amount_var.set(amount)
    window.fee_var.set(fee)
    with pytest.raises(ValueError, match=message):
        window.payment_inputs()


def test_send_everything(window):
    window.to_var.set(TO_ADDRESS)
    window.all_var.set(True)
    assert window.payment_inputs() == (TO_ADDRESS, "all", 3)
    assert str(window.amount_entry.cget("state")) == "disabled"
    assert window.amount_hint.cget("text") == "The whole balance, minus the network fee"


def test_new_wallet_from_the_window(window, monkeypatch):
    class Answer:
        def __init__(self, parent, *, importing):
            pass

        def show(self):
            return ("savings", None)

    monkeypatch.setattr(gui, "WalletNameDialog", Answer)
    window.new_wallet()
    settle(window)
    assert window.wallet_list.get_children() == ("main", "savings") and window.current == "savings"


def test_reveal_key_needs_both_passwords(window, monkeypatch):
    monkeypatch.setattr(gui.messagebox, "askokcancel", lambda *args, **kwargs: True)
    shown = []
    monkeypatch.setattr(gui.InfoDialog, "show", lambda dialog: shown.append(dialog) or dialog.destroy())
    window.ask_passwords = lambda *args, **details: ("key-pw", "vault-pw")
    window.reveal_key()
    settle(window, until=lambda: shown)
    assert window.audit_list.item(window.audit_list.get_children()[0], "values")[1] == "Private key released"


def test_welcome_screen_without_a_vault(root, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    window = gui.WalletWindow(root, settings_path=tmp_path / "gui.json")
    root.update()
    assert window.welcome.winfo_manager() == "pack" and window.workspace.winfo_manager() == ""


def test_last_vault_is_reopened(root, window, tmp_path):
    second = tk.Toplevel(root)  # settings were saved when the first window opened its vault
    reopened = gui.WalletWindow(second, settings_path=tmp_path / "gui.json", backend_options={"chain_for": type(window.backend.chain())})
    assert reopened.backend.vault.path == window.backend.vault.path


def test_messages_for_people():
    assert gui.friendly(AccessDenied("replay")) == "The vault refused the request: this exact request was already used once."
    assert gui.short("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7") == "tb1qrp33g0…0sl5k7"


@pytest.mark.parametrize("coins", [1, 2, 5])
@pytest.mark.parametrize("to", [TO_ADDRESS, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"])
@pytest.mark.parametrize("amount", [25_000, "all"])
def test_fee_estimate_matches_what_the_vault_charges(coins, to, amount):
    utxos = [Utxo(f"{i:064x}", 0, 100_000) for i in range(coins)]
    spend = build_spend(bytes.fromhex("11" * 32), utxos, to, amount, 3)
    assert gui.estimate_fee(coins, 3, amount == "all", len(address_to_script(to))) == spend.fee


def test_quantum_attack_lab_runs_from_the_tools_menu(window):
    lab = window.open_attack_lab()
    assert window.open_attack_lab() is lab  # a second click brings the same window forward
    lab.backend_var.set("numpy")
    lab.run("shor")
    settle(window, until=lambda: not lab.running, timeout=60)
    text = lab.output.get("1.0", "end")
    assert "[FACTORED] 35 = 5 x 7" in text and "4/4 scenarios behaved as expected" in text
    assert lab.verdict.cget("text") == "4/4 scenarios behaved as expected"
    assert lab.output.tag_ranges("FACTORED")
    lab.destroy()
