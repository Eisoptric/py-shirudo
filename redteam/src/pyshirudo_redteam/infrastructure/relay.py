"""Runs INSIDE a container and stands alone: pass TCP connections on to one
address, and to nowhere else.

A model-written attack script runs on a network with no route out. When
the service it attacks is somewhere else (a URL the user gave), this relay
is the one door in that wall: it listens on that network and forwards every
connection to the one host and port it was started with. Bytes are passed
on untouched, so TLS goes end to end.

A connection that cannot be made within ``PATIENCE`` seconds is said on
standard output (a line starting with ``LOST``). Whoever reads an attack's
result has to know: a script that waits for an answer cannot tell a service
that hangs from a way there that does.

    python relay.py <listen port> <host> <port>
"""

import socket
import sys
import threading

CHUNK = 65536
PATIENCE = 2        # less than any time a script would call a hang
GIVE_UP = 10
LOST = "relay: lost"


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


def connect(host, port):
    """A connection to the service, or None. The first try is short, so that
    a loss is on record before the script that waits for it ends. A refusal
    is no loss: the machine at the other end answered."""
    for seconds in (PATIENCE, GIVE_UP - PATIENCE):
        try:
            upstream = socket.create_connection((host, port), timeout=seconds)
            upstream.settimeout(None)
            return upstream
        except ConnectionRefusedError:
            return None
        except OSError as error:
            if seconds == PATIENCE:
                print(f"{LOST} a connection to {host}:{port}: {error}", flush=True)
    return None


def pass_on(client, host, port):
    """One connection. It is made here and not where connections are
    accepted: one that hangs must not hold up the others."""
    upstream = connect(host, port)
    if upstream is None:
        client.close()
        return
    threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
    pump(upstream, client)


def serve(listen_port, host, port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", listen_port))
    listener.listen(128)
    print(f"relay: :{listen_port} -> {host}:{port}", flush=True)
    while True:
        client, _ = listener.accept()
        try:
            threading.Thread(target=pass_on, args=(client, host, port), daemon=True).start()
        except RuntimeError as error:       # as many threads as the container may have
            print(f"{LOST} a connection to {host}:{port}: {error}", flush=True)
            client.close()


if __name__ == "__main__":
    serve(int(sys.argv[1]), sys.argv[2], int(sys.argv[3]))
