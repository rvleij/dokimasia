#!/usr/bin/python3
"""LAN status: successful daemon polls plus fresh independent watchdog evidence.

GET /healthz: 200 only if ALL four mailboxes pass, otherwise 503.
GET /healthz/<profile>: mailbox-specific 200/503. Runs in the status container,
port 8794; no mail contents or credentials are exposed. Infrastructure liveness
is not a claim that rollback/deployment-integrity gates are green.
"""
from __future__ import annotations
import http.server
import json
import os
import socketserver
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dokimasia.watchdog import _active_users, probe, report, startup_detail, USERS

PORT = int(os.environ.get('DOKIMASIA_STATUS_PORT', '8794'))
MAILBOXES = USERS


def _mailboxes() -> tuple[str, ...]:
    if MAILBOXES != USERS:
        return tuple(MAILBOXES)
    return _active_users()


def check_mailbox(name: str) -> dict:
    live = probe(name)
    watched = report(name)
    reasons = sorted(set(live['reasons']) | set(watched['reasons']))
    if watched.get('pending_notifications'):
        reasons.append('watchdog_notification_pending')
    detail = ', '.join(reasons)
    starting = startup_detail(live) or startup_detail(watched)
    if starting:
        detail = '; '.join(filter(None, (detail, starting)))
    return {'ok': not reasons, 'detail': detail or 'successful poll and watchdog fresh',
            'live': live, 'watchdog': watched}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def _send(self, code: int, body: dict) -> None:
        payload = (json.dumps(body, ensure_ascii=False)+'\n').encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Robots-Tag', 'noindex')
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        import dokimasia
        mg_version = dokimasia.__version__
        path = (self.path or '/').split('?', 1)[0].rstrip('/') or '/'
        if path == '/integrity':
            from dokimasia.integrity import read_effective_report
            rep = dict(read_effective_report())
            rep['version'] = mg_version
            return self._send(200, rep)
        if path == '/cluster':
            return self._cluster()
        if path in ('/', '/healthz'):
            return self._all()
        if path.startswith('/healthz/'):
            name = path.rsplit('/', 1)[-1]
            mailboxes = _mailboxes()
            canonical = next((m for m in mailboxes if m == name), None)
            if canonical is None:
                return self._send(404, {'error': 'unknown mailbox', 'known': list(mailboxes)})
            result = check_mailbox(canonical)
            return self._send(200 if result['ok'] else 503,
                              {'mailbox': canonical, 'version': mg_version, **result, 'checked_at': int(time.time())})
        return self._send(404, {'error': 'use /healthz, /healthz/<profile>, /integrity, or /cluster'})

    def _all(self) -> None:
        import dokimasia
        mg_version = dokimasia.__version__
        mailboxes = _mailboxes()
        with ThreadPoolExecutor(max_workers=max(1, len(mailboxes))) as pool:
            results = dict(zip(mailboxes, pool.map(check_mailbox, mailboxes)))
        ok = all(row['ok'] for row in results.values())
        self._send(200 if ok else 503, {'ok': ok, 'version': mg_version, 'checked_at': int(time.time()), 'mailboxes': results})

    def _cluster(self) -> None:
        import dokimasia
        mg_version = dokimasia.__version__
        from dokimasia.cluster_status import (
            AUTO_UPDATE_DEGRADED_STATUSES,
            collect_docker_stack,
            is_container_ok,
            read_admin_fleet_snapshot,
            read_auto_update_status,
            read_local_deployment_summary,
        )
        from dokimasia.integrity import read_effective_report
        integ = read_effective_report()
        admin_snapshot_stale = False
        admin_snapshot_reason = None
        use_admin_pub = bool(os.environ.get('DOKIMASIA_ADMIN_PUB_DIR', '').strip()) or not Path('/var/run/docker.sock').exists()
        if use_admin_pub:
            containers, docker_ok, admin_snapshot_stale, admin_snapshot_reason = read_admin_fleet_snapshot(
                integrity_report=integ
            )
        else:
            try:
                containers = collect_docker_stack(integrity_report=integ)
                docker_ok = True
            except Exception:
                containers = []
                docker_ok = False
        mailboxes = _mailboxes()
        with ThreadPoolExecutor(max_workers=max(1, len(mailboxes))) as pool:
            mb_results = dict(zip(mailboxes, pool.map(check_mailbox, mailboxes)))
        all_containers_ok = bool(containers) and all(is_container_ok(c) for c in containers)
        all_mb_ok = all(row['ok'] for row in mb_results.values())
        integ_summary = {
            'verdict': integ.get('verdict', 'unproven'),
            'stale': bool(integ.get('stale', True)),
            'generated_at': integ.get('generated_at'),
            'units': {
                k: {'container': v.get('container'), 'state': v.get('state')}
                for k, v in sorted((integ.get('units') or {}).items())
                if isinstance(v, dict)
            },
        }
        auto_update = read_auto_update_status()
        payload = {
            'ok': bool(docker_ok and not admin_snapshot_stale and all_containers_ok and all_mb_ok
                       and (auto_update or {}).get('status') not in AUTO_UPDATE_DEGRADED_STATUSES),
            'version': mg_version,
            'checked_at': int(time.time()),
            'docker_available': docker_ok,
            'admin_snapshot_stale': admin_snapshot_stale,
            'admin_snapshot_reason': admin_snapshot_reason,
            'deployment': read_local_deployment_summary(),
            'integrity': integ_summary,
            'auto_update': auto_update,
            'containers': containers,
            'mailboxes': mb_results,
        }
        self._send(200, payload)

    def log_message(self, format: str, *args) -> None:
        if os.environ.get('DOKIMASIA_STATUS_VERBOSE'):
            super().log_message(format, *args)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    bind = os.environ.get('DOKIMASIA_STATUS_BIND', '0.0.0.0')
    with Server((bind, PORT), Handler) as httpd:
        print(f'dokimasia-status listening on {bind}:{PORT}', flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
