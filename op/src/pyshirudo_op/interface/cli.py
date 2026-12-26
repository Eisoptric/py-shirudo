"""pyshirudo-op: one command, no options.

    pyshirudo-op

It starts the operator service and opens its dashboard. Everything else is
done there: the settings, running a pass now, promoting or withdrawing a
upatch, the audits, publishing a upatch by hand, starting over.

What has to be known before a dashboard exists comes from the environment,
each with a default:

    PYSHIRUDO_OP_LISTEN        where it listens             127.0.0.1:8780
    PYSHIRUDO_OP_DOCKER_PORT   Desktop target TLS port or off (macOS: next port)
    PYSHIRUDO_OP_DATA          where it keeps its data      .pyshirudo
    PYSHIRUDO_OP_PUBLISH_CMD   run after every publish, to copy the tree to
                               where targets read it; {dir} is the directory
    PYSHIRUDO_OP_ROOT_KEY      where the root key is, if not with the other keys:
                               a mounted secret or a removable disk
    PYSHIRUDO_OP_NO_BROWSER    set it to not open a browser
"""

import os
import sys
import threading
import webbrowser

from pyshirudo_op.application.options import Options
from pyshirudo_op.interface import service


def options_from_environment():
    docker = os.environ.get("PYSHIRUDO_OP_DOCKER_PORT")
    port = None
    if docker == "off":
        port = -1
    elif docker:
        if not (docker.isascii() and docker.isdigit() and len(docker) <= 5 and 0 < int(docker) <= 65535):
            raise SystemExit("PYSHIRUDO_OP_DOCKER_PORT must be a port number or off")
        port = int(docker)
    return Options(data=os.environ.get("PYSHIRUDO_OP_DATA") or ".pyshirudo",
                   docker_port=port,
                   listen=os.environ.get("PYSHIRUDO_OP_LISTEN") or "127.0.0.1:8780",
                   root_key=os.environ.get("PYSHIRUDO_OP_ROOT_KEY") or None,
                   publish_cmd=os.environ.get("PYSHIRUDO_OP_PUBLISH_CMD") or None)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        print("pyshirudo-op takes no options: start it, and use the dashboard.\n"
              "See `python -c \"import pyshirudo_op.interface.cli as c; print(c.__doc__)\"` "
              "for the environment variables it reads.")
        return 2
    options = options_from_environment()
    if options.listen.rpartition(":")[0] not in ("127.0.0.1", "localhost"):
        raise SystemExit("the operator is loopback only")
    print("Dashboard login: read admin_token from the private data directory.")
    if not os.environ.get("PYSHIRUDO_OP_NO_BROWSER"):
        # Once the service is up, show the dashboard: it is how the operator is used.
        threading.Timer(1.5, webbrowser.open, [f"http://{options.listen}"]).start()
    print(f"pyshirudo operator: http://{options.listen}   (data in "
          f"{os.path.abspath(options.data)}; Ctrl-C stops it)", flush=True)
    return service.serve(options)


if __name__ == "__main__":
    sys.exit(main())
