"""Capture the negative attachment-client probe under the client seccomp profile.

For mixed-profile discovery, run `python3 -B -m tests.attachment_client_probe`
in a separate disposable client container with deploy/seccomp-extractor-baseline.json.
Pass its stdout into discovery as a read-only fixture using
DOKIMASIA_ATTACHMENT_CLIENT_PROBE_RESULT. The fixture runner must generate it
anew on each run, and abort if the client process fails.
"""
import json
import subprocess
import sys

from dokimasia import attachment_text as at
from tests.test_attachment_payment import NEW_IBAN, pdf


def probe():
    # If the fixture allows this syscall, only the child enters the namespace.
    rc, errno = json.loads(subprocess.check_output([sys.executable, '-B', '-c',
        'import ctypes,json; libc=ctypes.CDLL(None,use_errno=True); '
        'rc=libc.syscall(272,0x10000000); print(json.dumps([rc,ctypes.get_errno()]))'],
        timeout=5))
    return rc, errno, at.extract_sandboxed('pdf', pdf(NEW_IBAN))['status']


if __name__ == '__main__':
    print(json.dumps(probe()))
