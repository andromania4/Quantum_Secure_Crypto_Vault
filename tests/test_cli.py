"""The command-line interface, driven the way a user would run it."""

import pytest

from qvault.cli import main


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("QVAULT_PASSWORD", "vault-pw")
    monkeypatch.setenv("QVAULT_CLIENT_PASSWORD", "client-pw")
    return tmp_path


def test_full_command_line_flow(workdir, capsys):
    assert main(["init", "--scrypt-n", "4096"]) == 0
    assert main(["client-keygen", "--name", "phone", "--scrypt-n", "4096"]) == 0
    assert main(["register", "--pub", "clients/phone.pub"]) == 0
    assert main(["store", "--wallet-id", "btc-main", "--generate"]) == 0
    assert main(["list"]) == 0
    assert main(["request", "--key", "clients/phone.key", "--wallet-id", "btc-main"]) == 0
    capsys.readouterr()

    assert main(["release"]) == 0
    assert "[RELEASED] btc-main" in capsys.readouterr().out

    assert main(["release"]) == 2  # same request.json again
    assert "replay" in capsys.readouterr().err

    assert main(["audit"]) == 0
    assert "hash chain intact" in capsys.readouterr().out


def test_missing_vault_is_a_clean_error(workdir, capsys):
    assert main(["list"]) == 1
    assert "no vault found" in capsys.readouterr().err


def test_demo_passes_every_scenario(tmp_path, capsys):
    assert main(["demo", "--dir", str(tmp_path)]) == 0
    assert "9/9 scenarios behaved as expected" in capsys.readouterr().out
