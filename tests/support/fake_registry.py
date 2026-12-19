"""A minimal in-process OCI registry: blobs, monolithic uploads, manifests."""

import hashlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


class FakeRegistry:
    def __init__(self):
        self.blobs = {}       # digest -> bytes
        self.manifests = {}   # (repo, tag) -> bytes
        registry = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, body=b"", headers=None):
                self.send_response(status)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _parts(self):
                url = urlparse(self.path)
                assert url.path.startswith("/v2/")
                return url.path[4:], parse_qs(url.query)

            def _read(self):
                return self.rfile.read(int(self.headers.get("Content-Length", 0)))

            def do_GET(self):
                path, _ = self._parts()
                if "/blobs/" in path:
                    body = registry.blobs.get(path.split("/blobs/")[1])
                elif "/manifests/" in path:
                    repo, tag = path.split("/manifests/")
                    body = registry.manifests.get((repo, tag))
                else:
                    body = None
                self._send(200, body) if body is not None else self._send(404)

            do_HEAD = do_GET

            def do_POST(self):
                path, _ = self._parts()
                self._read()
                repo = path.split("/blobs/uploads/")[0]
                self._send(202, headers={"Location": f"/v2/{repo}/blobs/uploads/session1?state=x"})

            def do_PUT(self):
                path, query = self._parts()
                body = self._read()
                if "/manifests/" in path:
                    repo, tag = path.split("/manifests/")
                    registry.manifests[(repo, tag)] = body
                else:
                    digest = query["digest"][0]
                    if "sha256:" + hashlib.sha256(body).hexdigest() != digest:
                        return self._send(400)
                    registry.blobs[digest] = body
                self._send(201)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.host = "127.0.0.1:%d" % self.server.server_address[1]

    def ref(self, repo="team/app", tag="stable"):
        return f"oci+http://{self.host}/{repo}:{tag}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
