"""Extractor-only entrypoint. Never run in a mailbox daemon; no persistent data."""
import fcntl
import json
import stat
import os
import socket
import struct
import threading
import time
from .attachment_channel import MAX_INPUT, MAX_OUTPUT, MAX_DIAGNOSTICS, DEADLINE, SOCKET, V2_KINDS, receive, send
from .attachment_text import TIMEOUT, extract_sandboxed


def _allowed_peer_uids() -> frozenset[int]:
    """Return allowed non-root peer UIDs for the extractor UNIX socket.

    Inside the hardened UID 10001 container this resolves strictly to `{10001}`.
    Optional `DOKIMASIA_EXTRACTOR_PEER_UIDS` (comma-separated positive integers)
    allows legacy host UIDs explicitly; root UID 0 is always rejected.
    """
    raw = os.environ.get('DOKIMASIA_EXTRACTOR_PEER_UIDS', '').strip()
    if raw:
        parsed: set[int] = set()
        for tok in raw.split(','):
            tok = tok.strip()
            if not tok:
                continue
            try:
                uid = int(tok, 10)
            except ValueError:
                continue
            if uid > 0:
                parsed.add(uid)
        if parsed:
            return frozenset(parsed)
    return frozenset(uid for uid in (os.getuid(), 10001) if uid > 0)


def serve():
    path = os.environ.get('DOKIMASIA_EXTRACTOR_SOCKET', SOCKET)
    allowed_uids = _allowed_peer_uids()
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
        os.chmod(path, 0o660)  # Owner/group (10001:10001) only; shared only with mailbox daemons.
        server.listen(4)
        conn_slots = threading.BoundedSemaphore(3)
        work_lock = threading.Lock()
        probe_lock = threading.Lock()

        def handle(conn):
            try:
                with conn:
                    started = time.monotonic()
                    deadline = started + DEADLINE
                    _, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    if uid <= 0 or uid not in allowed_uids:
                        return
                    payload = receive(conn, MAX_INPUT + 5, deadline)
                    kind, sep, data = payload.partition(b'\n')
                    v2 = bool(data) and kind in V2_KINDS
                    if v2:
                        kind = V2_KINDS[kind]
                    diagnostics = {}
                    if not sep or kind not in (b'pdf', b'docx', b'xlsx', b'pptx', b'png', b'jpeg', b'svg', b'ics') or len(data) > MAX_INPUT:
                        result = {'status': 'invalid_request'}
                    elif len(data) == 0:
                        lock_wait = max(0.0, deadline - time.monotonic() - 0.5)
                        if not probe_lock.acquire(timeout=lock_wait):
                            result = {'status': 'timeout'}
                        else:
                            try:
                                remaining = deadline - time.monotonic() - 0.2
                                if remaining <= 0.1:
                                    result = {'status': 'timeout'}
                                else:
                                    result = extract_sandboxed(
                                        kind.decode('ascii'),
                                        data,
                                        timeout=min(TIMEOUT, remaining),
                                    )
                            finally:
                                probe_lock.release()
                    else:
                        before_lock = time.monotonic()
                        lock_wait = max(0.0, deadline - before_lock - 1.0)
                        acquired = work_lock.acquire(timeout=lock_wait)
                        after_lock = time.monotonic()
                        exec_ms = 0
                        if not acquired:
                            result = {'status': 'timeout'}
                        else:
                            try:
                                remaining = deadline - time.monotonic() - 0.5
                                if remaining <= 0.5:
                                    result = {'status': 'timeout'}
                                else:
                                    before_exec = time.monotonic()
                                    result = extract_sandboxed(
                                        kind.decode('ascii'),
                                        data,
                                        timeout=min(TIMEOUT, remaining),
                                        **({'diagnostics': diagnostics} if v2 else {}),
                                    )
                                    exec_ms = int((time.monotonic() - before_exec) * 1000)
                            finally:
                                work_lock.release()
                        if v2:
                            diagnostics.update(lock_wait_ms=int((after_lock - before_lock) * 1000),
                                               exec_ms=exec_ms, total_ms=int((time.monotonic() - started) * 1000))
                    output = json.dumps(result).encode()
                    if len(output) > MAX_OUTPUT:
                        output = b'{"status":"limit"}'
                    elif diagnostics:
                        extra = json.dumps(diagnostics).encode()
                        if len(extra) <= MAX_DIAGNOSTICS and len(output) + 1 + len(extra) <= MAX_OUTPUT:
                            output += b'\x1e' + extra
                    send(conn, output, deadline)
            except (OSError, ValueError):
                pass  # Never log request data or parser output.
            finally:
                conn_slots.release()
        try:
            while True:
                # Bound accepted connections/threads, not only running parsers.
                conn_slots.acquire()
                try:
                    conn, _ = server.accept()
                    threading.Thread(target=handle, args=(conn,), daemon=True).start()
                except BaseException:
                    conn_slots.release()
                    raise
        finally:
            os.unlink(path)


if __name__ == '__main__':
    serve()
