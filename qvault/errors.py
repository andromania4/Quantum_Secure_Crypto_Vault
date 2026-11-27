"""Exceptions raised by the vault."""


class VaultError(Exception):
    """Base class for every vault error."""


class WrongPassword(VaultError):
    """A password-sealed key could not be opened."""


class IntegrityError(VaultError):
    """Stored data failed its authentication check: it was changed or corrupted."""


class AccessDenied(VaultError):
    """A release request was refused. `reason` is a short machine-readable code."""

    def __init__(self, reason: str, detail: str = ""):
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)
