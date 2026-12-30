"""Fixed harmless fixture: loopback marker exchange and self-only FD count."""
import os
import socket
import threading


def receive_exact(conn, size):
    received = b""
    while len(received) < size:
        chunk = conn.recv(size - len(received))
        if not chunk:
            raise RuntimeError("incomplete fixture marker")
        received += chunk
    return received


marker = b"SIGNALBENCH_SYNTHETIC"
errors = []
server = socket.socket()
server.bind(("127.0.0.1", 0))
server.listen(1)
server.settimeout(2)
address = server.getsockname()


def client():
    try:
        with socket.create_connection(address, timeout=2) as conn:
            conn.sendall(marker)
            if receive_exact(conn, 2) != b"OK":
                raise RuntimeError("invalid fixture acknowledgement")
    except Exception as error:
        errors.append(type(error).__name__)


worker = threading.Thread(target=client, daemon=True)
worker.start()
with server:
    conn, peer = server.accept()
    with conn:
        conn.settimeout(2)
        if peer[0] != "127.0.0.1" or receive_exact(conn, len(marker)) != marker:
            raise RuntimeError("invalid fixture peer or marker")
        conn.sendall(b"OK")
worker.join(2)
if worker.is_alive() or errors:
    raise RuntimeError("fixture client failed")
count = len(os.listdir("/proc/self/fd"))
fd = os.open(
    "python-marker.txt",
    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
    0o600,
)
with os.fdopen(fd, "w") as output:
    output.write(
        "loopback_marker_exchange=completed\nself_fd_count=" + str(count) + "\n"
    )
