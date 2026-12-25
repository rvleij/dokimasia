"""Extractor-only entrypoint. Never run in a mailbox daemon; no persistent data."""
import fcntl
import json
import stat
import os
import socket
import struct
import threading
import time
from .attachment_channel import (
    DEADLINE,
    MAX_DIAGNOSTICS,
    MAX_HEADER_EXTRA,
    MAX_INPUT,
    MAX_OUTPUT,
    SOCKET,
    V2_KINDS,
    normalize_mailbox_tag,
    read_exact,
    send,
)
from .attachment_text import TIMEOUT, extract_sandboxed

_ALLOWED_KIND_BYTES = frozenset((b'pdf', b'docx', b'xlsx', b'pptx', b'png', b'jpeg', b'svg', b'ics'))
MAX_WORK_SLOTS = 3
MAX_PER_MAILBOX_INFLIGHT = 2
MAX_ACCEPT_SLOTS = 8
HEADER_TIMEOUT_S = 2.0


class _FairWorkScheduler:
    """Bounded work-slot coordinator with per-mailbox inflight caps and round-robin turn selection.

    Invariants:
    - At most `max_work_slots` (default 3) work requests may be queued or running in total.
    - At most `max_per_mailbox` (default 2) work requests per fairness key (and per peer PID when
      `peer_pid > 0` in a shared PID namespace) may be in-flight at once, reserving capacity for
      other mailboxes; excess requests fast-fail with `status: "busy"` before allocating body buffers.
    - At most 1 sandboxed parser executes at a time (bounded container RAM/CPU).
    - When the active parser completes, a waiting key different from `last_served_key` is served next.
    """

    def __init__(self, *, max_work_slots: int = MAX_WORK_SLOTS, max_per_mailbox: int = MAX_PER_MAILBOX_INFLIGHT) -> None:
        self.max_work_slots = max(1, int(max_work_slots))
        self.max_per_mailbox = max(1, min(self.max_work_slots, int(max_per_mailbox)))
        self._cond = threading.Condition()
        self._total_inflight = 0
        self._inflight_by_key: dict[str, int] = {}
        self._inflight_by_pid: dict[int, int] = {}
        self._executing = False
        self._last_served_key = ''
        self._seq = 0
        self._waiters: list[tuple[int, str]] = []

    def try_enter(self, key: str, *, peer_pid: int = 0) -> bool:
        with self._cond:
            if self._total_inflight >= self.max_work_slots:
                return False
            if self._inflight_by_key.get(key, 0) >= self.max_per_mailbox:
                return False
            if peer_pid > 0 and self._inflight_by_pid.get(peer_pid, 0) >= self.max_per_mailbox:
                return False
            self._total_inflight += 1
            self._inflight_by_key[key] = self._inflight_by_key.get(key, 0) + 1
            if peer_pid > 0:
                self._inflight_by_pid[peer_pid] = self._inflight_by_pid.get(peer_pid, 0) + 1
            return True

    def _is_my_turn(self, seq: int) -> bool:
        if self._executing or not self._waiters:
            return False
        # Prefer the earliest waiter whose key differs from the most recently served key.
        preferred = next((w for w in self._waiters if w[1] != self._last_served_key), None)
        chosen = preferred if preferred is not None else self._waiters[0]
        return chosen[0] == seq

    def acquire_exec(self, key: str, timeout: float) -> bool:
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._cond:
            self._seq += 1
            my_seq = self._seq
            entry = (my_seq, key)
            self._waiters.append(entry)
            try:
                while not self._is_my_turn(my_seq):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        return False
                    self._cond.wait(timeout=remaining)
                self._executing = True
                self._last_served_key = key
                return True
            finally:
                try:
                    self._waiters.remove(entry)
                except ValueError:
                    pass
                if not self._executing:
                    self._cond.notify_all()

    def leave(self, key: str, *, peer_pid: int = 0, release_exec: bool) -> None:
        with self._cond:
            if release_exec:
                self._executing = False
            self._total_inflight = max(0, self._total_inflight - 1)
            cur = self._inflight_by_key.get(key, 0) - 1
            if cur <= 0:
                self._inflight_by_key.pop(key, None)
            else:
                self._inflight_by_key[key] = cur
            if peer_pid > 0:
                pcur = self._inflight_by_pid.get(peer_pid, 0) - 1
                if pcur <= 0:
                    self._inflight_by_pid.pop(peer_pid, None)
                else:
                    self._inflight_by_pid[peer_pid] = pcur
            self._cond.notify_all()


def _parse_frame_header(header: bytes, has_data: bool) -> tuple[bytes, bool, str] | None:
    """Parse `<kind>[;mb=<tag>]` frame header. Returns `(kind_bytes, is_v2, mailbox_tag)` or None."""
    if not header or len(header) > MAX_HEADER_EXTRA:
        return None
    raw_kind, mb_sep, raw_mb = header.partition(b';mb=')
    mb_tag = ''
    if mb_sep:
        try:
            mb_str = raw_mb.decode('ascii')
        except UnicodeDecodeError:
            return None
        mb_tag = normalize_mailbox_tag(mb_str)
        if not mb_tag or mb_tag != mb_str:
            return None
    v2 = has_data and raw_kind in V2_KINDS
    kind = V2_KINDS[raw_kind] if v2 else raw_kind
    if kind not in _ALLOWED_KIND_BYTES:
        return None
    return kind, v2, mb_tag


def _receive_frame_head(conn, header_deadline: float) -> tuple[bytes, bytes, int]:
    """Read frame length + bounded header prefix under a short deadline before any body allocation.

    Returns `(header_bytes, body_prefix_bytes, remaining_body_bytes)`.
    Raises `ValueError`/`TimeoutError`/`OSError` on oversized, malformed, or slow headers.
    """
    frame_size = int.from_bytes(read_exact(conn, 4, header_deadline), 'big')
    if frame_size > MAX_INPUT + MAX_HEADER_EXTRA + 1:
        raise ValueError('oversized frame')
    head_read_len = min(frame_size, MAX_HEADER_EXTRA + 1)
    initial = read_exact(conn, head_read_len, header_deadline)
    header, sep, prefix = initial.partition(b'\n')
    if not sep:
        return b'', b'', -1
    remaining_body = frame_size - head_read_len
    total_body = len(prefix) + remaining_body
    if total_body > MAX_INPUT:
        return b'', b'', -1
    return header, prefix, remaining_body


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
        server.listen(MAX_ACCEPT_SLOTS * 2)
        accept_slots = threading.BoundedSemaphore(MAX_ACCEPT_SLOTS)
        # Reserved probe capacity is checked completely independently of work slots so
        # health probes never block behind saturated PDF/OCR workloads.
        probe_slots = threading.BoundedSemaphore(1)
        scheduler = _FairWorkScheduler(
            max_work_slots=MAX_WORK_SLOTS,
            max_per_mailbox=MAX_PER_MAILBOX_INFLIGHT,
        )

        def handle(conn):
            try:
                with conn:
                    started = time.monotonic()
                    deadline = started + DEADLINE
                    header_deadline = min(deadline, started + HEADER_TIMEOUT_S)
                    peer_pid, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    if uid <= 0 or uid not in allowed_uids:
                        return
                    header, prefix, remaining_body = _receive_frame_head(conn, header_deadline)
                    total_body_len = len(prefix) + remaining_body if remaining_body >= 0 else -1
                    parsed = _parse_frame_header(header, total_body_len > 0) if remaining_body >= 0 else None
                    diagnostics = {}
                    if parsed is None or total_body_len < 0 or total_body_len > MAX_INPUT:
                        result = {'status': 'invalid_request'}
                    elif total_body_len == 0:
                        kind, _v2, _mb = parsed
                        lock_wait = max(0.0, deadline - time.monotonic() - 0.5)
                        if not probe_slots.acquire(timeout=lock_wait):
                            result = {'status': 'timeout'}
                        else:
                            try:
                                remaining = deadline - time.monotonic() - 0.2
                                if remaining <= 0.1:
                                    result = {'status': 'timeout'}
                                else:
                                    result = extract_sandboxed(
                                        kind.decode('ascii'),
                                        b'',
                                        timeout=min(TIMEOUT, remaining),
                                    )
                            finally:
                                probe_slots.release()
                    else:
                        kind, v2, mb_tag = parsed
                        fair_key = f'mb:{mb_tag}' if mb_tag else f'pid:{peer_pid}'
                        if not scheduler.try_enter(fair_key, peer_pid=peer_pid):
                            # Fast-fail BEFORE reading/allocating multi-MB attachment body!
                            result = {'status': 'busy'}
                        else:
                            acquired_exec = False
                            try:
                                data = prefix + (read_exact(conn, remaining_body, deadline) if remaining_body > 0 else b'')
                                before_lock = time.monotonic()
                                lock_wait = max(0.0, deadline - before_lock - 1.0)
                                acquired_exec = scheduler.acquire_exec(fair_key, timeout=lock_wait)
                                after_lock = time.monotonic()
                                exec_ms = 0
                                if not acquired_exec:
                                    result = {'status': 'timeout'}
                                else:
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
                                if v2:
                                    diagnostics.update(
                                        lock_wait_ms=int((after_lock - before_lock) * 1000),
                                        exec_ms=exec_ms,
                                        total_ms=int((time.monotonic() - started) * 1000),
                                    )
                            finally:
                                scheduler.leave(fair_key, peer_pid=peer_pid, release_exec=acquired_exec)
                    output = json.dumps(result).encode()
                    if len(output) > MAX_OUTPUT:
                        output = b'{"status":"limit"}'
                    elif diagnostics:
                        extra = json.dumps(diagnostics).encode()
                        if len(extra) <= MAX_DIAGNOSTICS and len(output) + 1 + len(extra) <= MAX_OUTPUT:
                            output += b'\x1e' + extra
                    send(conn, output, deadline)
            except (OSError, ValueError, TimeoutError):
                pass  # Never log request data or parser output.
            finally:
                accept_slots.release()

        try:
            while True:
                # Bound accepted connections/threads safely inside pids_limit without starving probes.
                accept_slots.acquire()
                conn = None
                try:
                    conn, _ = server.accept()
                    threading.Thread(target=handle, args=(conn,), daemon=True).start()
                except (RuntimeError, OSError):
                    if conn is not None:
                        try:
                            conn.close()
                        except OSError:
                            pass
                    accept_slots.release()
                    if isinstance(conn, type(None)):
                        raise
                except BaseException:
                    if conn is not None:
                        try:
                            conn.close()
                        except OSError:
                            pass
                    accept_slots.release()
                    raise
        finally:
            os.unlink(path)


if __name__ == '__main__':
    serve()
