"""Start the engine at interpreter start.

Something imports this module when the interpreter starts: the ``.pth``
file ``pyshirudo install-pth`` writes into site-packages at build time, or
the ``sitecustomize.py`` of a mounted bundle (``pyshirudo bundle``). With
none of the variables below set, it does nothing and costs one ``import
os``. Otherwise the engine starts on a background thread, so the
application's own start-up is not held up by it.

Where the tree comes from (one of):
  PYSHIRUDO_TREE_URL        base URL of a published tree: any web server or
                            object store holding tree.json, tree.json.sig
                            and blobs/
  PYSHIRUDO_OP_URL          an operator service: the tree is read from
                            <url>/tree and reports are POSTed to it
  PYSHIRUDO_DOCKER_OP_URL   HTTPS alternative to a loopback operator inside Docker Desktop
  PYSHIRUDO_DOCKER_CERT     its self-signed TLS leaf, base64 DER
  PYSHIRUDO_TREE_DIR        a directory, filled by a sidecar or a volume
  PYSHIRUDO_REGISTRY        oci://host/repository[:tag]

What to trust:
  PYSHIRUDO_KEYS            trusted ML-DSA-87 public keys as base64 text
                            (comma or space separated): a secret, no file
  PYSHIRUDO_KEYS_DIR        or a directory of *.pub files
                            (local experiments only)
  PYSHIRUDO_KEYS_EPOCH      the least epoch of the key list to accept: with it a
                            new process refuses keys that were replaced before
  PYSHIRUDO_STATE_DIR       a directory that outlives the process, to remember
                            that epoch in

What to tell the operator:
  PYSHIRUDO_REPORT          "http" (to PYSHIRUDO_OP_URL; the default when it
                            is set), "log" (as lines in this process's log),
                            or "off"
  PYSHIRUDO_REPORT_TOKEN    bearer token for "http"
  PYSHIRUDO_SERVICE         this service's name; see identity.py for what
  PYSHIRUDO_SERVICE_VERSION is used when they are not set
  PYSHIRUDO_INVENTORY_DIR   also write the report to a file here

  PYSHIRUDO_ONLY            start only in processes whose command line contains
                            one of these words (comma or space separated), e.g.
                            "uvicorn gunicorn": other Python run in the same
                            container (pip, scripts) is left alone
  PYSHIRUDO_TREE_AUTH       Authorization header for PYSHIRUDO_TREE_URL
  PYSHIRUDO_INTERVAL        seconds between passes (default 5)
"""

import os

engine = None
_SOURCES = ("PYSHIRUDO_TREE_URL", "PYSHIRUDO_OP_URL", "PYSHIRUDO_TREE_DIR", "PYSHIRUDO_REGISTRY")
_thread = None
_done = None


def configured():
    if not any(os.environ.get(name) for name in _SOURCES):
        return False
    only = os.environ.get("PYSHIRUDO_ONLY")
    if only:
        # A container runs more Python than its service: pip, a migration, a
        # shell. With PYSHIRUDO_ONLY the engine starts only in a process whose
        # command line contains one of the given words.
        import sys

        command = " ".join(getattr(sys, "orig_argv", None) or sys.argv)
        return any(word in command for word in only.replace(",", " ").split())
    return True


def _operator(env, in_container):
    """Select the Desktop listener only for a local enrollment inside Docker."""
    operator = env("PYSHIRUDO_OP_URL")
    desktop = env("PYSHIRUDO_DOCKER_OP_URL")
    if not in_container or not operator or not desktop:
        return operator, None

    import base64
    import ssl
    from urllib.parse import urlsplit

    from pyshirudo_spec.transport import endpoint

    local = urlsplit(endpoint(operator))
    if local.scheme != "http" or local.hostname not in ("localhost", "127.0.0.1", "::1"):
        return operator, None
    parts = urlsplit(endpoint(desktop))
    if (parts.scheme != "https" or parts.hostname != "host.docker.internal"
            or not parts.port or parts.path not in ("", "/")):
        raise ValueError("invalid Docker Desktop operator URL")
    cert = env("PYSHIRUDO_DOCKER_CERT")
    if not cert:
        raise ValueError("missing Docker Desktop operator certificate")
    # An empty trust store plus the local leaf. Never modify global TLS defaults.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=base64.b64decode(cert, validate=True))
    return desktop.rstrip("/"), context


def autostart():
    """Build and start the engine now, on this thread. Does nothing when no
    source is configured or an engine exists."""
    global engine
    if not configured() or engine is not None:
        return
    # Imported only now: an interpreter without the variables pays for `os` alone.
    from pyshirudo.application.engine import Engine
    from pyshirudo.infrastructure import identity, telemetry
    from pyshirudo_spec.trust import MLDSAVerifier, RejectAll

    env = os.environ.get
    telemetry.identify(**identity.fields())

    if env("PYSHIRUDO_KEYS"):
        # With keys configured there is no unsigned path at all.
        verifier = MLDSAVerifier.from_text(env("PYSHIRUDO_KEYS"))
    elif env("PYSHIRUDO_KEYS_DIR"):
        verifier = MLDSAVerifier.from_dir(env("PYSHIRUDO_KEYS_DIR"))
    else:
        verifier = RejectAll()
    epochs = None
    if isinstance(verifier, MLDSAVerifier):
        verifier.min_epoch = int(env("PYSHIRUDO_KEYS_EPOCH") or "0")
        if env("PYSHIRUDO_STATE_DIR"):
            from pyshirudo.infrastructure.state import EpochFile

            epochs = EpochFile(env("PYSHIRUDO_STATE_DIR"), verifier.keys)
            verifier.min_epoch = max(verifier.min_epoch, epochs.read())

    operator, desktop_tls = _operator(env, os.path.isfile("/.dockerenv"))
    if env("PYSHIRUDO_TREE_DIR"):
        from pyshirudo.infrastructure.source import LocalDirSource

        where = env("PYSHIRUDO_TREE_DIR")
        source = LocalDirSource(where)
    elif env("PYSHIRUDO_REGISTRY"):
        from pyshirudo_spec.oci import RegistrySource

        where = env("PYSHIRUDO_REGISTRY")
        source = RegistrySource(where)
    else:
        from pyshirudo.infrastructure.source import HttpSource

        where = env("PYSHIRUDO_TREE_URL") or operator.rstrip("/") + "/tree"
        source = HttpSource(where, auth=env("PYSHIRUDO_TREE_AUTH"),
                            desktop_tls=None if env("PYSHIRUDO_TREE_URL") else desktop_tls)

    emit, reporter = telemetry.emit, None
    mode = env("PYSHIRUDO_REPORT") or ("http" if operator else "off")
    if mode == "http" and operator:
        from pyshirudo.infrastructure.report import Reporter

        reporter = Reporter(operator, token=env("PYSHIRUDO_REPORT_TOKEN"),
                            desktop_tls=desktop_tls)

        def emit(event, **fields):  # noqa: F811
            telemetry.emit(event, **fields)
            reporter.note(event, fields)
    elif mode == "log":
        from pyshirudo.infrastructure.report import LogReporter

        reporter = LogReporter()

    interval = float(env("PYSHIRUDO_INTERVAL") or "5")
    engine = Engine(source, verifier, emit=emit, epochs=epochs)
    if reporter is not None:
        reporter.status = engine.status
        engine.reporters.append(reporter)
    if env("PYSHIRUDO_INVENTORY_DIR"):
        from pyshirudo.infrastructure.inventory import Writer

        engine.reporters.append(Writer(env("PYSHIRUDO_INVENTORY_DIR"), status=engine.status))
    engine.start(interval)
    emit("engine_started", source=where, interval=interval, verifier=verifier.name,
         report=mode, trusted_keys=sorted(k[:16] for k in getattr(verifier, "keys", {})))


def _guarded():
    try:
        autostart()
    except Exception as e:  # never break the host process
        try:
            from pyshirudo.infrastructure import telemetry

            telemetry.emit("engine_error", category="boot_failed", detail=f"boot failed: {type(e).__name__}: {e}")
        except Exception:
            pass
    finally:
        _done.set()


def start_in_background():
    """What runs at interpreter start: hand everything to a thread and return."""
    global _thread, _done
    import threading

    _done = threading.Event()
    _thread = threading.Thread(target=_guarded, name="pyshirudo-boot", daemon=True)
    _thread.start()


def wait(timeout=10):
    """Block until the background start has finished. True if an engine runs."""
    if _done is not None:
        _done.wait(timeout)
    return engine is not None


def _before_fork():
    # A fork in the middle of the background imports would leave the child
    # with import locks held by a thread it does not have.
    if _done is not None and not _done.is_set():
        _done.wait(5)


def _after_fork_in_child():
    # The engine restarts its own thread in a child. Only the case of a fork
    # that came before the engine existed is handled here.
    if engine is None and configured():
        start_in_background()


if configured():
    try:
        start_in_background()
        if hasattr(os, "register_at_fork"):
            os.register_at_fork(before=_before_fork, after_in_child=_after_fork_in_child)
    except Exception:
        pass
