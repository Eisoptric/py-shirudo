"""Commands for a host that runs upatched processes.

Nothing here writes or signs a upatch; that is the operator's side.
"""

import argparse
import json
import os
import site
import sys

from depend_shirudo.errors import UpatchError


def cmd_inventory(args):
    """Print what this interpreter has installed and imported."""
    from depend_shirudo.infrastructure import inventory

    doc = json.dumps(inventory.snapshot(), indent=1)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(doc)
        print(f"wrote {args.out}")
    else:
        print(doc)
    return 0


_SITECUSTOMIZE = '''\
# Written by `depend-shirudo bundle`. Python imports a module of this name from
# sys.path at start-up, so putting this directory on PYTHONPATH is all it
# takes to start depend-shirudo in a process: no change to the image.
import os as _os
import sys as _sys

try:
    import depend_shirudo.boot  # noqa: F401  does nothing unless DEPEND_SHIRUDO_* says where the tree is
except Exception:
    pass

# An application's own sitecustomize, further along the path, still gets its
# turn. Looked for by file name first: the import machinery is only brought
# in when there is one to run.
try:
    _here = _os.path.dirname(_os.path.abspath(__file__))
    for _entry in _sys.path:
        if not _entry or _os.path.abspath(_entry) == _here:
            continue
        _path = _os.path.join(_entry, "sitecustomize.py")
        if _os.path.isfile(_path):
            import importlib.util as _util

            _spec = _util.spec_from_file_location("sitecustomize", _path)
            _module = _util.module_from_spec(_spec)
            _spec.loader.exec_module(_module)
            break
except Exception:
    pass
'''


def cmd_bundle(args):
    """Write a directory that starts depend-shirudo in any process that has it on
    PYTHONPATH: the package, the shared formats it reads, and a
    sitecustomize.py."""
    import shutil

    import depend_shirudo_spec

    # This file is depend_shirudo/interface/cli.py: the package is one directory up.
    package = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    for source in (package, os.path.dirname(os.path.abspath(depend_shirudo_spec.__file__))):
        destination = os.path.join(out, os.path.basename(source))
        if os.path.exists(destination):
            shutil.rmtree(destination)
        shutil.copytree(source, destination, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    from importlib import metadata
    from pathlib import Path

    # The runtime and the spec use the same BSD-2-Clause notice.
    try:
        license_text = metadata.distribution("depend-shirudo").read_text("licenses/LICENSE")
    except metadata.PackageNotFoundError:
        license_text = None
    if not license_text:
        license_text = (Path(package).parents[1] / "LICENSE").read_text(encoding="utf-8")
    (Path(out) / "LICENSE").write_text(license_text, encoding="utf-8")
    with open(os.path.join(out, "sitecustomize.py"), "w", encoding="utf-8") as f:
        f.write(_SITECUSTOMIZE)
    # A bundle is usually mounted read-only, where Python cannot keep its own
    # compiled files and would compile the sources at every start. Ship them.
    # They serve interpreters of the version that wrote them; another version
    # ignores them and compiles as before.
    import compileall
    import py_compile

    compileall.compile_dir(out, quiet=1, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    print(f"{out}\nmount it into a container and set PYTHONPATH to where it is mounted")
    return 0


def cmd_install_pth(args):
    directory = args.site_dir or site.getsitepackages()[0]
    path = os.path.join(directory, "depend_shirudo.pth")
    with open(path, "w") as f:
        f.write("import depend_shirudo.boot\n")
    print(path)


_ATTACH_SCRIPT = """\
# Written by `depend-shirudo attach`; runs once inside the target process.
import json, os, sys
_result = {{"pid": os.getpid()}}
try:
    if {package_parent!r} not in sys.path:
        sys.path.append({package_parent!r})
    os.environ.update({env!r})
    _before = sys.modules.get("depend_shirudo.boot")
    _result["already_running"] = getattr(_before, "engine", None) is not None
    import depend_shirudo.boot as _boot  # starts the engine, in the background, on first import
    if _boot.engine is None and (_boot._done is None or _boot._done.is_set()):
        _boot.start_in_background()   # imported earlier, before there was anything to read
    _result["ok"] = _boot.wait(8)
except BaseException as _e:
    _result["ok"] = False
    _result["error"] = f"{{type(_e).__name__}}: {{_e}}"
with open({done!r}, "w") as _f:
    json.dump(_result, _f)
"""


def cmd_attach(args):
    """Start the engine inside a process that is already running (PEP 768)."""
    import tempfile
    import time

    if not hasattr(sys, "remote_exec"):
        raise SystemExit("error: attach needs CPython 3.14 or newer on both sides (sys.remote_exec)")
    if bool(args.tree) == bool(args.registry):
        raise SystemExit("error: give exactly one of --tree or --registry")
    env = {"DEPEND_SHIRUDO_INTERVAL": str(args.interval)}
    if args.tree:
        env["DEPEND_SHIRUDO_TREE_DIR"] = os.path.abspath(args.tree)
    else:
        env["DEPEND_SHIRUDO_REGISTRY"] = args.registry
    if args.keys:
        env["DEPEND_SHIRUDO_KEYS_DIR"] = os.path.abspath(args.keys)
    package_parent = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    workdir = tempfile.mkdtemp(prefix="depend-shirudo-attach-")
    script, done = os.path.join(workdir, "attach.py"), os.path.join(workdir, "done.json")
    with open(script, "w") as f:
        f.write(_ATTACH_SCRIPT.format(package_parent=package_parent, env=env, done=done))
    try:
        try:
            sys.remote_exec(args.pid, script)
        except Exception as e:
            print(f"error: cannot attach to pid {args.pid}: {type(e).__name__}: {e}", file=sys.stderr)
            return 1
        # The target runs the script at its next safe point; there is no
        # reply channel, so the script leaves a result file.
        deadline = time.time() + args.timeout
        while time.time() < deadline and not os.path.exists(done):
            time.sleep(0.05)
        if not os.path.exists(done):
            print(f"error: pid {args.pid} did not run the attach script within "
                  f"{args.timeout}s (blocked in native code, or not CPython 3.14+?)", file=sys.stderr)
            return 1
        time.sleep(0.05)
        with open(done) as f:
            result = json.load(f)
        if not result.get("ok"):
            print(f"error: attach failed in pid {args.pid}: {result.get('error')}", file=sys.stderr)
            return 1
        note = " (an engine was already running; left as it was)" if result.get("already_running") else ""
        print(f"attached to pid {result['pid']}, reading {args.registry or env['DEPEND_SHIRUDO_TREE_DIR']}{note}")
        return 0
    finally:
        for path in (script, done):
            try:
                os.remove(path)
            except OSError:
                pass
        try:
            os.rmdir(workdir)
        except OSError:
            pass


def main(argv=None):
    p = argparse.ArgumentParser(prog="depend-shirudo")
    sub = p.add_subparsers(dest="cmd", required=True)

    iv = sub.add_parser("inventory", help="print this interpreter's packages and imported modules")
    iv.add_argument("--out")
    iv.set_defaults(fn=cmd_inventory)

    b = sub.add_parser("bundle", help="write a directory that starts depend-shirudo through "
                                      "PYTHONPATH alone (no change to an image)")
    b.add_argument("--out", required=True)
    b.set_defaults(fn=cmd_bundle)

    i = sub.add_parser("install-pth", help="write depend_shirudo.pth into site-packages (build time)")
    i.add_argument("--site-dir")
    i.set_defaults(fn=cmd_install_pth)

    at = sub.add_parser("attach", help="start the engine inside a running process (CPython 3.14+)")
    at.add_argument("pid", type=int)
    at.add_argument("--tree", help="tree directory the process should read")
    at.add_argument("--registry", help="or: oci://host/repository[:tag]")
    at.add_argument("--keys", help="directory of trusted *.pub keys")
    at.add_argument("--interval", type=float, default=5.0)
    at.add_argument("--timeout", type=float, default=10.0)
    at.set_defaults(fn=cmd_attach)

    args = p.parse_args(argv)
    try:
        return args.fn(args) or 0
    except UpatchError as e:
        print(f"error: {e.category}: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
