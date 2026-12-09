"""Availability gates for the *deployed* attachment pipeline.

`tests/test_attachment_channel.py` and part of `tests/test_attachment_payment.py`
describe the shipped two-container pipeline: a live extractor socket inside the
`attachment-channel` volume and a client process under `deploy/seccomp-extractor.json`.
A plain developer host has neither, so those assertions are skipped with a reason that
names what is missing — never silently reported as green, and never replaced by an
in-process fallback (the pipeline itself forbids that).

Point `DOKIMASIA_EXTRACTOR_SOCKET` at a running extractor to execute them here.
"""
import ctypes
import os
import stat

from dokimasia import attachment_channel as channel

UNSHARE = 272  # x86_64 syscall number; the seccomp profile denies it with EPERM.


def extractor_socket():
    return os.environ.get('DOKIMASIA_EXTRACTOR_SOCKET', channel.SOCKET)


def require_extractor_socket(test):
    """Skip when no live extractor socket exists; these tests talk to the real server."""
    path = extractor_socket()
    try:
        mode = os.stat(path).st_mode
    except OSError:
        ok = False
    else:
        ok = stat.S_ISSOCK(mode)
    if not ok:
        test.skipTest(f'no live extractor socket at {path} — these assertions run against the '
                      'deployed two-container pipeline (deploy/compose.attachments.yaml: extractor '
                      'service plus the read-only attachment-channel volume in each mailbox '
                      'daemon). Start that stack, or point DOKIMASIA_EXTRACTOR_SOCKET at a running '
                      'extractor, to execute them here')


def require_seccomp_hardening(test):
    """Skip unless this process is confined like the shipped containers.

    The probe is `unshare(0)`: harmless on any kernel, but the profile's default action
    denies the syscall itself. The tests it gates call `unshare(CLONE_NEWUSER)`, which on
    an unconfined host *succeeds*, moves the test process into a new user namespace and
    then makes every later bubblewrap sandbox in the same run fail.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.syscall(UNSHARE, 0) != -1:
        test.skipTest('this process is not confined by deploy/seccomp-extractor.json '
                      '(unshare is permitted here) — the assertion describes the shipped '
                      'dokimasia/extractor containers, and calling unshare(CLONE_NEWUSER) '
                      'unconfined would break later sandbox tests in the same run')
