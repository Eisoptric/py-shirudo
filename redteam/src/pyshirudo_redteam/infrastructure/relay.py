"""Runs INSIDE a container and stands alone: pass TCP connections on to one
address, and to nowhere else.

A model-written attack script runs on a network with no route out. When
the service it attacks is somewhere else (a URL the user gave), this relay
is the one door in that wall: it listens on that network and forwards every
connection to the one host and port it was started with. Bytes are passed
on untouched, so TLS goes end to end.

    python relay.py <listen port> <host> <port>
"""

import socket
import sys
import threading

CHUNK = 65536


def pump(source, destination):
    try:
        while True:
            data = source.recv(CHUNK)
            if not data:
                break
            destination.sendall(data)
    except OSError:
        pass
    finally:
        for end in (source, destination):
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            end.close()


def serve(listen_port, host, port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", listen_port))
    listener.listen(128)
    print(f"relay: :{listen_port} -> {host}:{port}", flush=True)
    while True:
        client, _ = listener.accept()
        try:
            upstream = socket.create_connection((host, port), timeout=10)
            upstream.settimeout(None)
        except OSError:
            client.close()
            continue
        threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
        threading.Thread(target=pump, args=(upstream, client), daemon=True).start()


if __name__ == "__main__":
    serve(int(sys.argv[1]), sys.argv[2], int(sys.argv[3]))
