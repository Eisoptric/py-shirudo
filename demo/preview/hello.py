"""A signed policy on one synthetic price function. Runs offline in this process."""

from pathlib import Path
from tempfile import TemporaryDirectory

from depend_shirudo.application.engine import Engine
from depend_shirudo.errors import UpatchBlocked
from depend_shirudo.infrastructure.source import LocalDirSource
from depend_shirudo_op.application import publish
from depend_shirudo_op.infrastructure import signing
from depend_shirudo_spec.trust import MLDSAVerifier


def price(quantity):
    return 5 * quantity


GUARD = b"""def price(quantity):
    if quantity < 0:
        raise Blocked("negative quantity")
    return original(quantity)
"""


def main():
    original = price
    with TemporaryDirectory(prefix="depend-shirudo-preview-") as root:
        tree = str(Path(root) / "tree")
        key, public, _ = signing.genkey(str(Path(root) / "keys"))
        verifier = MLDSAVerifier([Path(public).read_bytes()])
        engine = Engine(LocalDirSource(tree), verifier, emit=lambda *args, **kwargs: None)
        publish.add(tree, "quantity", f"{__name__}:price", GUARD, mode="observe", key=key)
        try:
            engine.reconcile()
            assert original(-1) == -5 and original(3) == 15
            assert engine.status()["loaded"][0]["hits"] == 1
            print("1  Observe    One refusal recorded. Both calls completed.")
            publish.promote(tree, "quantity", key=key)  # Explicit approval for this demo only.
            engine.reconcile()
            try:
                original(-1)
            except UpatchBlocked:
                print("2  Enforce    Negative quantity blocked. A valid order still costs 15.")
            else:
                raise RuntimeError("expected the guard to refuse a negative quantity")
            assert original(3) == 15
            publish.withdraw(tree, "quantity", key=key)
            engine.reconcile()
            assert original(-1) == -5 and not engine.applied
            print("3  Withdraw   The original function is back. No restart was needed.")
        finally:
            for installed in list(engine.applied.values()):
                installed.revert()


if __name__ == "__main__":
    main()
