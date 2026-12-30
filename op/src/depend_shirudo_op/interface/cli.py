"""depend-shirudo-op: one command, no options.

    depend-shirudo-op

It starts the operator service and opens its dashboard. Everything else is
done there: the settings, running a pass now, promoting or withdrawing a
upatch, the audits, publishing a upatch by hand, starting over.

What has to be known before a dashboard exists comes from the environment,
each with a default:

    DEPEND_SHIRUDO_OP_LISTEN        where it listens             127.0.0.1:8780
    DEPEND_SHIRUDO_OP_DOCKER_PORT   Desktop target TLS port or off (macOS: next port)
    DEPEND_SHIRUDO_OP_DATA          where it keeps its data      .depend-shirudo
    DEPEND_SHIRUDO_OP_PUBLISH_CMD   run after every publish, to copy the tree to
                               where targets read it; {dir} is the directory
    DEPEND_SHIRUDO_OP_ROOT_KEY      where the root key is, if not with the other keys:
                               a mounted secret or a removable disk
    DEPEND_SHIRUDO_OP_DEMO_LOGIN   set to 1 only for a local demo
    DEPEND_SHIRUDO_OP_ADMIN_PASSWORD  admin login override (private, 12+ characters)
    DEPEND_SHIRUDO_OP_GUEST_PASSWORD  enable a read-only guest (private, 12+ characters)
    DEPEND_SHIRUDO_OP_NO_BROWSER    set it to not open a browser
"""

import os
import sys
import threading
import webbrowser

from depend_shirudo_op.application.options import Options
from depend_shirudo_op.interface import service


def options_from_environment():
    docker = os.environ.get("DEPEND_SHIRUDO_OP_DOCKER_PORT")
    port = None
    if docker == "off":
        port = -1
    elif docker:
        if not (docker.isascii() and docker.isdigit() and len(docker) <= 5 and 0 < int(docker) <= 65535):
            raise SystemExit("DEPEND_SHIRUDO_OP_DOCKER_PORT must be a port number or off")
        port = int(docker)
    data = os.environ.get("DEPEND_SHIRUDO_OP_DATA") or Options.data
    if ("DEPEND_SHIRUDO_OP_DATA" not in os.environ and not os.path.exists(data)
            and os.path.isfile(".pyshirudo/admin_token")):
        # An upgrade must not silently generate a different operator signing key.
        data = ".pyshirudo"
        print("Using existing .pyshirudo data. Stop the operator before renaming "
              "the directory to .depend-shirudo.", file=sys.stderr)
    return Options(data=data,
                   demo_login=os.environ.get("DEPEND_SHIRUDO_OP_DEMO_LOGIN") == "1",
                   docker_port=port,
                   listen=os.environ.get("DEPEND_SHIRUDO_OP_LISTEN") or "127.0.0.1:8780",
                   root_key=os.environ.get("DEPEND_SHIRUDO_OP_ROOT_KEY") or None,
                   publish_cmd=os.environ.get("DEPEND_SHIRUDO_OP_PUBLISH_CMD") or None)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv in (["--help"], ["-h"]):
        print(__doc__)
        return 0
    if argv:
        print("depend-shirudo-op takes no options: start it, and use the dashboard.\n"
              "See `python -c \"import depend_shirudo_op.interface.cli as c; print(c.__doc__)\"` "
              "for the environment variables it reads.")
        return 2
    options = options_from_environment()
    if options.listen.rpartition(":")[0] not in ("127.0.0.1", "localhost"):
        raise SystemExit("the operator is loopback only")
    if options.demo_login:
        print("Local demo accounts enabled. Do not expose this operator.")
    elif not os.environ.get("DEPEND_SHIRUDO_OP_ADMIN_PASSWORD"):
        print("Sign in as admin using the private admin_token file as your password.")
    if not os.environ.get("DEPEND_SHIRUDO_OP_NO_BROWSER"):
        # Once the service is up, show the dashboard: it is how the operator is used.
        threading.Timer(1.5, webbrowser.open, [f"http://{options.listen}"]).start()
    print(f"depend-shirudo operator: http://{options.listen}   (data in "
          f"{os.path.abspath(options.data)}; Ctrl-C stops it)", flush=True)
    return service.serve(options)


if __name__ == "__main__":
    sys.exit(main())
