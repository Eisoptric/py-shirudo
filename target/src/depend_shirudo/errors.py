"""Every reason the engine refuses a upatch.

The ones the operator also speaks of live in the shared package and are
named here again, so that the engine and an application have one place to
look. The rest only a running target can meet.
"""

from depend_shirudo_spec.errors import GateError, TreeError, TrustError, UpatchBlocked, UpatchError

__all__ = ["GateError", "Pending", "ResolveError", "SwapError", "TreeError", "TrustError",
           "UpatchBlocked", "UpatchError"]


class ResolveError(UpatchError):
    category = "target_unresolved"


class Pending(UpatchError):
    """The target module is not imported yet; retry on a later pass."""

    category = "pending"


class SwapError(UpatchError):
    category = "swap_refused"
