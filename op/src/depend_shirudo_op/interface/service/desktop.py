"""Loopback-only HTTPS for Docker Desktop targets. No management routes."""

from http.server import ThreadingHTTPServer
import ssl
import sys
import threading

from depend_shirudo_op.infrastructure import signing

HOST = "host.docker.internal"


def port_for(options):
    """Use the next port on macOS. Port zero requests an ephemeral test port."""
    port = options.docker_port
    if port is None:
        if sys.platform != "darwin":
            return None
        primary = int(options.listen.rsplit(":", 1)[1])
        port = primary + 1 if primary else 0
    if port == -1:
        return None
    if not 0 <= port <= 65535:
        raise ValueError("choose a valid DEPEND_SHIRUDO_OP_DOCKER_PORT or off")
    return port


class TargetServer(ThreadingHTTPServer):
    """Negotiate TLS in a worker so one slow handshake cannot block other targets."""

    def finish_request(self, request, client_address):
        request.settimeout(10)
        try:
            with self.context.wrap_socket(request, server_side=True) as stream:
                super().finish_request(stream, client_address)
        except (ssl.SSLError, TimeoutError, ConnectionError):
            pass


class OperatorServer(ThreadingHTTPServer):
    targets = None
    on_close = None

    def start_targets(self, op, port, handler):
        context, cert = signing.desktop_certificate(op.data, HOST)
        try:
            server = TargetServer(("127.0.0.1", port), handler)
        except OSError as error:
            raise OSError(f"cannot bind Docker Desktop target port {port}. "
                          "Set DEPEND_SHIRUDO_OP_DOCKER_PORT to a free port or off") from error
        server.context = context
        url = f"https://{HOST}:{server.server_port}"
        try:
            threading.Thread(target=server.serve_forever, name="desktop-targets", daemon=True).start()
        except Exception:
            server.server_close()
            raise
        self.targets = server
        op.docker_url, op.docker_cert = url, cert
        op.log(f"Docker Desktop targets at {url} (loopback only)")

    def server_close(self):
        if self.targets is not None:
            self.targets.shutdown()
            self.targets.server_close()
            self.targets = None
        super().server_close()
        if self.on_close is not None:
            self.on_close()
            self.on_close = None
