"""Extractor-only entrypoint. Never run in a mailbox daemon; no persistent data."""
import fcntl
import json
import stat
import os
import socket
import struct
import threading
import time
from .attachment_channel import MAX_INPUT, MAX_OUTPUT, DEADLINE, SOCKET, receive, send
from .attachment_text import extract_sandboxed


def serve():
    path = os.environ.get('DOKIMASIA_EXTRACTOR_SOCKET', SOCKET)
    # Only the task I/O volume is writable. A lock prevents two owners, including
    # after a crash leaves a stale socket; never unlink another UID's object.
    lock_fd = os.open(path + '.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        previous = os.lstat(path)
    except FileNotFoundError:
        previous = None
    if previous is not None:
        if previous.st_uid != os.getuid() or not stat.S_ISSOCK(previous.st_mode):
            raise RuntimeError('unexpected channel object')
        os.unlink(path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        os.chmod(path, 0o666)  # Volume is shared only with the four mailbox daemons.
        server.listen(4)
        slots = threading.BoundedSemaphore(1)
        def handle(conn):
            try:
                with conn:
                    deadline = time.monotonic() + DEADLINE
                    _, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    if uid not in (1000, 10001):  # Existing deployment UIDs; no root peers.
                        return
                    payload = receive(conn, MAX_INPUT + 5, deadline)
                    kind, sep, data = payload.partition(b'\n')
                    if not sep or kind not in (b'pdf', b'docx', b'xlsx', b'pptx', b'png', b'jpeg', b'svg', b'ics') or len(data) > MAX_INPUT:
                        result = {'status': 'invalid_request'}
                    else:
                        result = extract_sandboxed(kind.decode('ascii'), data)
                    output = json.dumps(result).encode()
                    if len(output) > MAX_OUTPUT:
                        output = b'{"status":"limit"}'
                    send(conn, output, deadline)
            except (OSError, ValueError):
                pass  # Never log request data or parser output.
            finally:
                slots.release()
        try:
            while True:
                # Bound accepted connections/threads, not only running parsers.
                slots.acquire()
                try:
                    conn, _ = server.accept()
                    threading.Thread(target=handle, args=(conn,), daemon=True).start()
                except BaseException:
                    slots.release()
                    raise
        finally:
            os.unlink(path)


if __name__ == '__main__':
    serve()
