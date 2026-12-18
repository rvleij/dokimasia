#!/usr/bin/env bash
# Run the live-channel acceptance tests against the images loaded by the CI matrix.
set -euo pipefail

channel="$(docker volume create --driver local --opt type=tmpfs --opt device=tmpfs --opt o=size=1m,mode=1777)"
server=""
cleanup() {
  if [[ -n "$server" ]]; then docker rm -f "$server" >/dev/null || true; fi
  docker volume rm "$channel" >/dev/null || true
}
trap cleanup EXIT
socket_dir=/run/dokimasia-extractor
flags=(--network none --read-only --cap-drop ALL --security-opt no-new-privileges:true
       --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --user 10001:10001)
# Match the existing Ubuntu CI extractor smoke test's AppArmor exception.
server="$(docker run -d --init "${flags[@]}" --pids-limit 32 --memory 512m --memory-swap 512m --cpus 1 \
  --security-opt apparmor=unconfined --security-opt "seccomp=$PWD/deploy/seccomp-extractor.json" \
  --volume "$channel:$socket_dir" dokimasia-extractor:ci-runtime)"

# The attested image carries tests but deliberately lacks their PDF fixture
# generator and the binary used by the negative client test. Mount disposable
# copies from the matching extractor build, without changing either image.
fixture="$(mktemp -d "${RUNNER_TEMP:?}/channel-fixture.XXXXXX")"
docker cp "$server:/usr/local/lib/python3.14/site-packages" "$fixture/packages"
docker cp "$server:/usr/bin/bwrap" "$fixture/bwrap"
chmod 755 "$fixture"
docker run --rm -i "${flags[@]}" --volume "$channel:$socket_dir:ro" \
  --volume "$fixture/packages:/fixtures:ro" --env PYTHONPATH=/fixtures \
  --volume "$fixture/bwrap:/usr/bin/bwrap:ro" \
  --security-opt "seccomp=$PWD/deploy/seccomp-extractor-baseline.json" \
  --entrypoint python dokimasia:ci-attested -B - <<'PY'
import os
import platform
import time
import unittest
from dokimasia.attachment_channel import SOCKET
from tests.test_attachment_channel import ChannelAcceptance
from tests.test_attachment_payment import AttachmentPayment

for _ in range(100):
    if os.path.exists(SOCKET):
        break
    time.sleep(0.1)
else:
    raise SystemExit("Extractor socket did not appear")

loader = unittest.defaultTestLoader
suite = loader.loadTestsFromTestCase(AttachmentPayment)
# These two existing kernel checks use x86_64 syscall numbers. Run the
# architecture-independent socket and payment tests on both architectures.
amd64_only = {"test_client_has_no_namespace_exception", "test_forbidden_syscall_remains_blocked"}
for name in loader.getTestCaseNames(ChannelAcceptance):
    if platform.machine() == "x86_64" or name not in amd64_only:
        suite.addTest(ChannelAcceptance(name))
result = unittest.TextTestRunner(verbosity=2).run(suite)
if result.skipped or not result.wasSuccessful():
    raise SystemExit("Live extractor acceptance requires all selected tests to pass")
PY
