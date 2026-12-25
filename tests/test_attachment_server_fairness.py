"""Regression tests for PR 3.6: extractor probe reservation, per-mailbox fairness, and seccomp-app.json."""
from __future__ import annotations

import json
import os
from pathlib import Path
import select
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from dokimasia import analysis_schema, auto_update, pipeline_metrics
from dokimasia import attachment_channel as channel
from dokimasia import attachment_server as server

ROOT = Path(__file__).resolve().parents[1]


def _start_test_extractor_server(sock_path: str, fake_sandboxed, *, peer_pid: int = 0):
    """Run real `attachment_server.serve()` on a stoppable Unix socket for deterministic tests."""
    stop_event = threading.Event()
    ready_event = threading.Event()
    real_socket_cls = socket.socket

    class _StoppableServerSocket:
        def __init__(self, *args, **kwargs):
            self._sock = real_socket_cls(*args, **kwargs)

        def __enter__(self):
            self._sock.__enter__()
            return self

        def __exit__(self, *exc):
            return self._sock.__exit__(*exc)

        def bind(self, address):
            return self._sock.bind(address)

        def listen(self, backlog=1):
            res = self._sock.listen(backlog)
            ready_event.set()
            return res

        def accept(self):
            while not stop_event.is_set():
                readable, _, _ = select.select([self._sock], [], [], 0.05)
                if readable:
                    return self._sock.accept()
            raise OSError("server stopped")

        def __getattr__(self, name):
            return getattr(self._sock, name)

    class _ServerSocketMod:
        AF_UNIX = socket.AF_UNIX
        SOCK_STREAM = socket.SOCK_STREAM
        SOL_SOCKET = socket.SOL_SOCKET
        SO_PEERCRED = socket.SO_PEERCRED
        socket = _StoppableServerSocket

    def _run():
        try:
            server.serve()
        except OSError:
            pass

    ctx_env = patch.dict(os.environ, {"DOKIMASIA_EXTRACTOR_SOCKET": sock_path})
    ctx_sock = patch.object(server, "socket", _ServerSocketMod)
    ctx_cred = patch.object(server.struct, "unpack", return_value=(peer_pid, 10001, 10001))
    ctx_ext = patch.object(server, "extract_sandboxed", side_effect=fake_sandboxed)
    ctx_env.start()
    ctx_sock.start()
    ctx_cred.start()
    ctx_ext.start()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    if not ready_event.wait(timeout=3.0):
        stop_event.set()
        raise RuntimeError("extractor server failed to listen")

    def cleanup():
        stop_event.set()
        thread.join(timeout=2.0)
        ctx_ext.stop()
        ctx_cred.stop()
        ctx_sock.stop()
        ctx_env.stop()

    return cleanup


class ExtractorFairnessAndSeccompTests(unittest.TestCase):
    def test_health_probe_succeeds_under_200ms_when_all_3_work_slots_are_saturated(self):
        with tempfile.TemporaryDirectory() as tmp:
            sock_path = os.path.join(tmp, "ext.sock")
            first_started = threading.Event()
            release_work = threading.Event()
            state = {"active": 0, "max_active": 0}
            guard = threading.Lock()

            def fake_sandboxed(kind, data, *, timeout=None, diagnostics=None):
                if not data:
                    return {"status": "invalid"}
                with guard:
                    state["active"] += 1
                    state["max_active"] = max(state["max_active"], state["active"])
                first_started.set()
                try:
                    release_work.wait(timeout=2.0)
                    return {"status": "ok", "text": f"{kind}:{len(data)}"}
                finally:
                    with guard:
                        state["active"] -= 1

            cleanup = _start_test_extractor_server(sock_path, fake_sandboxed, peer_pid=0)
            self.addCleanup(cleanup)

            results: dict[str, dict] = {}

            def run_work(name: str, mb: str):
                results[name] = channel.extract_external("pdf", b"%PDF-1.4 slow", mailbox=mb)

            # Fill all 3 work_slots (2 for alpha + 1 for beta = 100% saturated)
            t1 = threading.Thread(target=run_work, args=("a1", "alpha"), daemon=True)
            t1.start()
            self.assertTrue(first_started.wait(timeout=2.0))
            t2 = threading.Thread(target=run_work, args=("a2", "alpha"), daemon=True)
            t3 = threading.Thread(target=run_work, args=("b1", "beta"), daemon=True)
            t2.start()
            t3.start()
            # Give t2 and t3 a moment to enter work_slots and queue on scheduler
            time.sleep(0.1)

            # Confirm a 4th work job fast-fails with status='busy' (all 3 work_slots saturated)
            overflow = channel.extract_external("pdf", b"%PDF-1.4 extra", mailbox="gamma")
            self.assertEqual(overflow, {"status": "busy"})
            self.assertTrue(channel.is_blocking_coverage_entry(overflow))

            # Dedicated probe slot MUST still respond in < 200ms while all 3 work_slots are saturated!
            t0 = time.monotonic()
            probe_res = channel.extract_external("pdf", b"")
            dt = time.monotonic() - t0
            self.assertEqual(probe_res, {"status": "invalid"})
            self.assertLess(dt, 0.2, f"health probe took {dt:.3f}s under saturated work_slots")

            release_work.set()
            for t in (t1, t2, t3):
                t.join(timeout=3.0)
            for key in ("a1", "a2", "b1"):
                self.assertEqual(results.get(key, {}).get("status"), "ok")
            self.assertEqual(state["max_active"], 1)

    def test_mailbox_a_flood_cannot_starve_mailbox_b_and_excess_fast_fails_busy(self):
        with tempfile.TemporaryDirectory() as tmp:
            sock_path = os.path.join(tmp, "ext.sock")
            first_started = threading.Event()
            release_first = threading.Event()
            exec_order: list[str] = []
            state = {"active": 0, "max_active": 0}
            guard = threading.Lock()

            def fake_sandboxed(kind, data, *, timeout=None, diagnostics=None):
                if not data:
                    return {"status": "invalid"}
                tag = data.decode("ascii", errors="replace")
                with guard:
                    state["active"] += 1
                    state["max_active"] = max(state["max_active"], state["active"])
                    exec_order.append(tag)
                if tag == "alpha-0":
                    first_started.set()
                    release_first.wait(timeout=2.0)
                else:
                    time.sleep(0.05)
                try:
                    return {"status": "ok", "text": tag}
                finally:
                    with guard:
                        state["active"] -= 1

            cleanup = _start_test_extractor_server(sock_path, fake_sandboxed, peer_pid=0)
            self.addCleanup(cleanup)

            alpha_results: list[dict] = [{} for _ in range(20)]
            alpha_threads: list[threading.Thread] = []

            def run_alpha(idx: int):
                alpha_results[idx] = channel.extract_external("pdf", f"alpha-{idx}".encode("ascii"), mailbox="alpha")

            # Start alpha-0 so it holds the single active execution slot
            t0 = threading.Thread(target=run_alpha, args=(0,), daemon=True)
            alpha_threads.append(t0)
            t0.start()
            self.assertTrue(first_started.wait(timeout=2.0))

            # Flood 19 more concurrent jobs from Mailbox A ("alpha")
            for i in range(1, 20):
                t = threading.Thread(target=run_alpha, args=(i,), daemon=True)
                alpha_threads.append(t)
                t.start()
            time.sleep(0.15)

            # While Mailbox A is flooding 20 jobs (capped at 2 of 3 work_slots),
            # Mailbox B MUST be admitted into the reserved 3rd slot and run NEXT (round-robin)!
            beta_box: dict = {}

            def run_beta():
                beta_box["res"] = channel.extract_external("pdf", b"beta-1", mailbox="beta")

            tb = threading.Thread(target=run_beta, daemon=True)
            tb.start()
            time.sleep(0.1)

            release_first.set()
            tb.join(timeout=3.0)
            for t in alpha_threads:
                t.join(timeout=3.0)

            self.assertEqual(beta_box.get("res"), {"status": "ok", "text": "beta-1"})
            alpha_ok = sum(1 for r in alpha_results if r.get("status") == "ok")
            alpha_busy = sum(1 for r in alpha_results if r.get("status") == "busy")
            self.assertEqual(alpha_ok, 2, f"expected at most 2 in-flight alpha jobs, got {alpha_ok}")
            self.assertEqual(alpha_busy, 18, f"expected 18 fast-failed busy alpha jobs, got {alpha_busy}")
            # Round-robin turn selection serves beta-1 right after alpha-0, ahead of alpha's 2nd queued job!
            self.assertEqual(exec_order[0], "alpha-0")
            self.assertEqual(exec_order[1], "beta-1")
            self.assertEqual(state["max_active"], 1)

    def test_same_pid_spoof_cannot_bypass_per_mailbox_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            sock_path = os.path.join(tmp, "ext.sock")
            first_started = threading.Event()
            release_work = threading.Event()

            def fake_sandboxed(kind, data, *, timeout=None, diagnostics=None):
                first_started.set()
                release_work.wait(timeout=2.0)
                return {"status": "ok", "text": "ok"}

            # Simulate shared PID namespace where a single local PID tries spoofing 3 distinct ;mb= tags
            cleanup = _start_test_extractor_server(sock_path, fake_sandboxed, peer_pid=4242)
            self.addCleanup(cleanup)

            res: dict[str, dict] = {}
            t1 = threading.Thread(
                target=lambda: res.__setitem__("1", channel.extract_external("pdf", b"a", mailbox="spoof-1")),
                daemon=True,
            )
            t1.start()
            self.assertTrue(first_started.wait(timeout=2.0))
            t2 = threading.Thread(
                target=lambda: res.__setitem__("2", channel.extract_external("pdf", b"b", mailbox="spoof-2")),
                daemon=True,
            )
            t2.start()
            time.sleep(0.1)

            # 3rd concurrent request from the SAME peer PID must fast-fail with 'busy' despite distinct ;mb= tag!
            r3 = channel.extract_external("pdf", b"c", mailbox="spoof-3")
            self.assertEqual(r3, {"status": "busy"})

            release_work.set()
            t1.join(timeout=3.0)
            t2.join(timeout=3.0)
            self.assertEqual(res.get("1", {}).get("status"), "ok")
            self.assertEqual(res.get("2", {}).get("status"), "ok")

    def test_header_parsing_rejects_malformed_mailbox_tags_and_client_falls_back(self):
        self.assertEqual(server._parse_frame_header(b"pdf;mb=primary", True), (b"pdf", False, "primary"))
        self.assertEqual(server._parse_frame_header(b"PDF;mb=mb_1.prod", True), (b"pdf", True, "mb_1.prod"))
        for bad in (
            b"pdf;mb=",
            b"pdf;mb=../etc",
            b"pdf;mb=UPPER",
            b"pdf;mb=" + b"a" * 60,
            b"pdf;mb=a\rb",
            b"evil;mb=primary",
        ):
            self.assertIsNone(server._parse_frame_header(bad, True), f"should reject {bad!r}")

        # Verify client transparently degrades to untagged wire kind on older servers
        with patch.object(channel, "socket"), \
             patch.object(channel, "send") as m_send, \
             patch.object(channel, "receive", side_effect=[b'{"status":"invalid_request"}', b'{"status":"ok","text":"hi"}']):
            res = channel.extract_external("pdf", b"data", mailbox="primary")
        self.assertEqual(res, {"status": "ok", "text": "hi"})
        sent_frames = [call.args[1] for call in m_send.call_args_list]
        self.assertEqual(sent_frames, [b"pdf;mb=primary\ndata", b"pdf\ndata"])

        # Verify fallback to DOKIMASIA_USER when DOKIMASIA_MAILBOX_LABEL is unset (default compose.yaml runner)
        with patch.dict(os.environ, {"DOKIMASIA_MAILBOX_LABEL": "", "DOKIMASIA_USER": "work"}, clear=False), \
             patch.object(channel, "socket"), \
             patch.object(channel, "send") as m_send2, \
             patch.object(channel, "receive", return_value=b'{"status":"ok","text":"hi"}'):
            res2 = channel.extract_external("pdf", b"data")
        self.assertEqual(res2, {"status": "ok", "text": "hi"})
        self.assertEqual(m_send2.call_args_list[0].args[1], b"pdf;mb=work\ndata")

        # Verify telemetry enum and updater env propagation
        self.assertIn("busy", analysis_schema.OUTCOMES)
        self.assertIn("busy", pipeline_metrics.ENUMS["att_statuses"])
        self.assertIn("DOKIMASIA_APP_SECCOMP", auto_update.NON_SECRET_UPDATER_ENV)

    def test_seccomp_app_profile_multiarch_and_forbidden_syscalls(self):
        profile_path = ROOT / "deploy/seccomp-app.json"
        self.assertTrue(profile_path.is_file())
        profile = json.loads(profile_path.read_text(encoding="utf-8"))

        self.assertEqual(profile["defaultAction"], "SCMP_ACT_ERRNO")
        self.assertEqual(profile["defaultErrnoRet"], 1)

        arches = {entry["architecture"] for entry in profile["archMap"]}
        self.assertIn("SCMP_ARCH_X86_64", arches)
        self.assertIn("SCMP_ARCH_AARCH64", arches)

        allowed_names: set[str] = set()
        socket_families: set[int] = set()
        has_masked_clone = False
        has_clone3_enosys = False
        has_amd64_arch_prctl = False
        has_arm64_syscalls = False

        for rule in profile["syscalls"]:
            inc = rule.get("includes") or {}
            self.assertNotIn("caps", inc, f"cap-gated rule must not exist in seccomp-app.json: {rule}")
            names = rule.get("names") or []
            action = rule.get("action")
            if action == "SCMP_ACT_ALLOW":
                allowed_names.update(names)
                if names == ["socket"]:
                    for arg in rule.get("args") or []:
                        if arg.get("index") == 0 and arg.get("op") == "SCMP_CMP_EQ":
                            socket_families.add(int(arg["value"]))
                if names == ["clone"] and any(
                    a.get("op") == "SCMP_CMP_MASKED_EQ" and a.get("value") == 2114060288
                    for a in (rule.get("args") or [])
                ):
                    has_masked_clone = True
                if "arch_prctl" in names and "amd64" in (inc.get("arches") or []):
                    has_amd64_arch_prctl = True
                if "cacheflush" in names and "arm64" in (inc.get("arches") or []):
                    has_arm64_syscalls = True
            elif names == ["clone3"] and action == "SCMP_ACT_ERRNO" and rule.get("errnoRet") == 38:
                has_clone3_enosys = True

        # Required multi-arch runtime syscalls
        for req in ("openat", "newfstatat", "faccessat2", "pselect6", "ppoll", "epoll_pwait", "epoll_pwait2", "rseq", "getrandom", "statx"):
            self.assertIn(req, allowed_names, f"required runtime syscall missing: {req}")
        self.assertTrue(has_masked_clone, "clone must mask out all CLONE_NEW* bits")
        self.assertTrue(has_clone3_enosys, "clone3 must return ENOSYS (38) for glibc fallback")
        self.assertTrue(has_amd64_arch_prctl)
        self.assertTrue(has_arm64_syscalls)
        self.assertEqual(socket_families, {1, 2, 10, 16})

        # Strictly forbidden high-risk syscalls (including socketcall/memfd/execveat)
        forbidden = (
            "ptrace", "process_vm_readv", "process_vm_writev",
            "mount", "umount2", "bpf", "kexec_load", "kexec_file_load",
            "perf_event_open", "userfaultfd", "keyctl", "add_key", "request_key",
            "init_module", "finit_module", "delete_module",
            "setns", "unshare", "pivot_root", "chroot", "reboot",
            "swapon", "swapoff", "io_uring_setup", "io_uring_enter", "io_uring_register",
            "open_by_handle_at", "name_to_handle_at", "modify_ldt", "syslog", "kcmp",
            "socketcall", "memfd_create", "memfd_secret", "execveat",
        )
        for bad in forbidden:
            self.assertNotIn(bad, allowed_names, f"forbidden syscall allowed in seccomp-app.json: {bad}")

        # Verify compose.yaml wires seccomp-app.json with DOKIMASIA_APP_SECCOMP override on all 8 runtime services
        compose_text = (ROOT / "compose.yaml").read_text(encoding="utf-8")
        self.assertEqual(
            compose_text.count("seccomp=${DOKIMASIA_APP_SECCOMP:-./deploy/seccomp-app.json}"),
            8,
        )


if __name__ == "__main__":
    unittest.main()
