"""Why a upatch or a tree was refused, in words both sides use."""


class UpatchBlocked(Exception):
    """Raised by a upatch when it refuses an input. Never counts toward the breaker.

    ``instead`` is the exception the caller is to see: the one the fixed
    release raises for such input, so that code which handles that error
    handles the refusal too. Without it the caller sees this exception."""

    def __init__(self, reason="", instead=None):
        super().__init__(reason)
        self.instead = instead


class UpatchError(Exception):
    """A upatch was refused. ``category`` is a stable machine-readable reason."""

    category = "error"

    def __init__(self, message, category=None):
        super().__init__(message)
        if category:
            self.category = category


class GateError(UpatchError):
    category = "gate_rejected"


class TreeError(UpatchError):
    category = "tree_rejected"


class TrustError(UpatchError):
    category = "signature_rejected"
