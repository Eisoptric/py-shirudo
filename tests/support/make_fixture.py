"""Regenerate tests/fixtures/signed_tree.json. Needs OpenSSL 3.5+.

The fixture lets the verifier tests run where OpenSSL has no ML-DSA. The
key made here is thrown away: only its public half is stored.

    .venv/bin/python tests/support/make_fixture.py
"""

import json
import os
import tempfile

from depend_shirudo_op.interface import cli

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAYLOAD = '''def plain(x):
    if x < 0:
        raise Blocked("negative")
    return original(x)
'''


def main():
    with tempfile.TemporaryDirectory() as tmp:
        keys, tree, patch = (os.path.join(tmp, n) for n in ("keys", "tree", "p.py"))
        with open(patch, "w") as f:
            f.write(PAYLOAD)
        assert cli.main(["genkey", "--out", keys]) == 0
        key = os.path.join(keys, "signing_key.pem")
        assert cli.main(["tree", "add", "--tree", tree, "--tree-id", "fixture", "--id", "neg",
                         "--target", "targets:plain", "--patch", patch, "--key", key]) == 0
        pub = next(n for n in os.listdir(keys) if n.endswith(".pub"))
        fixture = {
            "public_key": open(os.path.join(keys, pub), "rb").read().hex(),
            "document": open(os.path.join(tree, "tree.json"), "rb").read().decode(),
            "signature": open(os.path.join(tree, "tree.json.sig"), "rb").read().hex(),
            "payload": PAYLOAD,
        }
    os.makedirs(os.path.join(HERE, "fixtures"), exist_ok=True)
    with open(os.path.join(HERE, "fixtures", "signed_tree.json"), "w") as f:
        json.dump(fixture, f, indent=1)
    print("wrote fixtures/signed_tree.json")


if __name__ == "__main__":
    main()
