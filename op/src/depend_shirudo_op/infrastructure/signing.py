"""Operator side: make an ML-DSA-87 key and sign tree documents.

Signing handles the private key, so it is done by OpenSSL (3.5 or newer),
never by this package's own Python. Nothing here is imported by the
runtime that goes into application processes.
"""

import os
import shutil
import subprocess

from depend_shirudo_spec.errors import TrustError
from depend_shirudo_spec import mldsa
from depend_shirudo_spec.trust import CONTEXT, fingerprint

# DER SubjectPublicKeyInfo header for id-ml-dsa-87 (2.16.840.1.101.3.4.3.19);
# the raw 2592-byte key follows it.
_SPKI_PREFIX = bytes.fromhex("30820a32300b06096086480165030403130382 0a2100".replace(" ", ""))


def _openssl():
    path = os.environ.get("DEPEND_SHIRUDO_OPENSSL") or shutil.which("openssl")
    if not path:
        raise TrustError("openssl was not found; set DEPEND_SHIRUDO_OPENSSL", "openssl_missing")
    return path


def _run(args, data=None):
    done = subprocess.run([_openssl(), *args], input=data, capture_output=True)
    if done.returncode != 0:
        detail = done.stderr.decode(errors="replace").strip().splitlines()
        raise TrustError(
            f"openssl {args[0]} failed ({detail[-1] if detail else 'no output'}); "
            "ML-DSA-87 needs OpenSSL 3.5 or newer", "openssl_failed")
    return done.stdout


def public_key(key_path):
    """The raw public key that belongs to the private key at ``key_path``."""
    der = _run(["pkey", "-in", key_path, "-pubout", "-outform", "DER"])
    if not der.startswith(_SPKI_PREFIX) or len(der) != len(_SPKI_PREFIX) + mldsa.PUBLIC_KEY_BYTES:
        raise TrustError("the key is not an ML-DSA-87 key", "wrong_algorithm")
    return der[len(_SPKI_PREFIX):]


def genkey(directory, name="signing_key.pem"):
    """Write the private key (0600) and ``<fingerprint16>.pub``. Returns
    ``(key_path, pub_path, fingerprint)``."""
    os.makedirs(directory, exist_ok=True)
    key_path = os.path.join(directory, name)
    if os.path.exists(key_path):
        raise TrustError(f"{key_path} already exists; refusing to overwrite a key", "key_exists")
    pem = _run(["genpkey", "-algorithm", "ML-DSA-87"])
    descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(pem)
    pub = public_key(key_path)
    key_fingerprint = fingerprint(pub)
    pub_path = os.path.join(directory, key_fingerprint[:16] + ".pub")
    with open(pub_path, "wb") as file:
        file.write(pub)
    return key_path, pub_path, key_fingerprint


def sign(document, key_path, context=CONTEXT):
    """Sign ``document`` and check the result with the runtime's verifier."""
    pub = public_key(key_path)  # also refuses a key of another algorithm
    import tempfile

    # pkeyutl wants the message in a file, not on stdin. The document is public.
    with tempfile.NamedTemporaryFile(prefix="depend-shirudo-tree-") as file:
        file.write(document)
        file.flush()
        signature = _run(
            ["pkeyutl", "-sign", "-inkey", key_path, "-in", file.name,
             "-pkeyopt", "context-string:" + context.decode()])
    if not mldsa.verify(pub, document, signature, context):
        raise TrustError("the signature OpenSSL made does not verify", "self_check_failed")
    return signature


def desktop_certificate(data, host):
    """Persist one self-signed TLS leaf across restarts, separate from tree signing."""
    import base64
    from pathlib import Path
    import ssl
    import tempfile

    path = Path(data) / "keys" / "docker-tls.pem"
    if not path.exists():
        with tempfile.TemporaryDirectory(dir=path.parent) as directory:
            private = Path(directory) / "private.pem"
            cert = _run([
                "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-noenc", "-keyout", str(private), "-days", "365", "-subj", f"/CN={host}",
                "-addext", f"subjectAltName=DNS:{host}",
                "-addext", "basicConstraints=critical,CA:FALSE",
                "-addext", "keyUsage=critical,digitalSignature",
                "-addext", "extendedKeyUsage=serverAuth",
            ])
            combined = Path(directory) / "server.pem"
            with os.fdopen(os.open(combined, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                f.write(cert)
                f.write(private.read_bytes())
            os.replace(combined, path)
    # Never publish a profile that has already expired.
    try:
        _run(["x509", "-in", str(path), "-noout", "-checkend", "0"])
    except TrustError as error:
        raise TrustError("invalid or expired Docker TLS certificate. Rotate keys/docker-tls.pem "
                         "and replace the container environment") from error
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    # Only the leaf certificate belongs in target.env. Never export the combined PEM.
    pem = path.read_text(encoding="ascii").split("-----END CERTIFICATE-----", 1)[0]
    der = ssl.PEM_cert_to_DER_cert(pem + "-----END CERTIFICATE-----")
    return context, base64.b64encode(der).decode("ascii")
