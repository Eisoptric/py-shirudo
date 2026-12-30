"""depend-shirudo: in-memory, restart-free upatches for running CPython processes.

Kept import-light: ``depend_shirudo.boot`` is imported from a ``.pth`` file in
every interpreter start, so nothing heavy may load from here.
"""

__version__ = "0.1.0"


def status():
    """Status of the engine started by ``depend_shirudo.boot``, or None."""
    from depend_shirudo import boot

    return boot.engine.status() if boot.engine is not None else None


def wait_for_enforcement(upatch_id, payload_sha256, timeout=10):
    """Wait in the application process for this exact signed guard to enforce.

    A False result means the process must not be classified as protected.
    This does not measure whether the guard makes the right decision.
    """
    import time

    deadline = time.monotonic() + timeout
    while True:
        state = status()
        if (state and state["verifier"] == "ml-dsa-87" and state["generation"] is not None
                and any(p["id"] == upatch_id and p["mode"] == "enforce"
                        and p["payload_sha256"] == payload_sha256 for p in state["loaded"])):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(remaining, 0.05))
