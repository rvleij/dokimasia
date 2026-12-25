"""Disposable PostgreSQL 17 tests for PR 3.4:
- Per-mailbox RESTRICTIVE + PERMISSIVE RLS with real non-superuser logins
  (`dokimasia_mb_alice`, `dokimasia_mb_bob`, `dokimasia_mb_unbound`)
- PG16+ `WITH INHERIT TRUE, SET FALSE, ADMIN FALSE` membership enforcement
- Shared `msg` / `msg_copy` / `msg_recip` isolation and `upsert_mailbox_msg*`
- Parent-FK child tables, `mailbox`, `meta`, views, and SECURITY DEFINER RPCs
- Revocation + active session termination (`migrate.revoke_mailbox_role`)
- Option B IMAP-free `dokimasia_ops` write revocations
- Shared quickstart `dokimasia_worker` behavior and post-restore `reapply_grants`
"""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import psycopg2
import psycopg2.errors

from dokimasia import compose_isolation, init_cli, migrate, runner, service_env, worker_jobs
from tests.test_decisions_pg import DecisionFixture, SOCKET, db, test_db_name

ALICE_MB = "alice-rls@example.test"
BOB_MB = "bob-rls@example.test"
ALICE_PW = "alice-rls-login-pw-1"
BOB_PW = "bob-rls-login-pw-2"
UNBOUND_PW = "unbound-rls-login-pw-3"


def _admin_dsn() -> str:
    sock = str(Path(SOCKET).resolve())
    return f"host={sock} dbname={test_db_name()} user=postgres"


def _login_dsn(role: str, pw: str) -> str:
    sock = str(Path(SOCKET).resolve())
    return service_env.build_pg_uri(
        user=role,
        password=pw,
        host=sock,
        port="5432",
        dbname=test_db_name(),
    )


class WorkerJobsAndIsolationUnitTests(unittest.TestCase):
    def test_worker_jobs_runs_baseline_and_backfill_with_atomic_scheduler_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            calls: list[list[str]] = []

            def fake_run(cmd, **kwargs):
                calls.append(list(cmd))
                self.assertNotIn("PGPASSWORD", kwargs["env"])
                self.assertNotIn("POSTGRES_PASSWORD", kwargs["env"])
                self.assertEqual(kwargs["env"]["DOKIMASIA_DSN"], "postgresql://dokimasia_mb_alice:pw@pg:5432/dokimasia")
                return mock.Mock(returncode=0, stdout="", stderr="")

            state = worker_jobs.run_due_once(
                ALICE_MB,
                "postgresql://dokimasia_mb_alice:pw@pg:5432/dokimasia",
                state_dir=state_dir,
                now_fn=lambda: 7205.0,
                run_fn=fake_run,
                env={"PGPASSWORD": "owner-must-be-stripped", "DOKIMASIA_IMAP_PW_ALICE": "imap-pw"},
            )
            self.assertEqual(len(calls), 2)
            self.assertIn("baseline_update.py", calls[0][1])
            self.assertIn(ALICE_MB, calls[0])
            self.assertIn("backfill_conversation_profiles.py", calls[1][1])
            self.assertIn(ALICE_MB, calls[1])
            self.assertEqual(state["baseline"]["returncode"], 0)
            self.assertEqual(state["baseline"]["slot"], 2)
            self.assertEqual(state["profile-backfill"]["returncode"], 0)

            sched_file = state_dir / "worker-scheduler.json"
            self.assertEqual(sched_file.stat().st_mode & 0o777, 0o644)
            data = json.loads(sched_file.read_text(encoding="utf-8"))
            self.assertEqual(data["jobs"]["baseline"]["returncode"], 0)
            self.assertEqual(data["jobs"]["profile-backfill"]["returncode"], 0)

            # Same hourly slot + within 900s interval -> zero re-runs
            calls.clear()
            worker_jobs.run_due_once(
                ALICE_MB,
                "postgresql://dokimasia_mb_alice:pw@pg:5432/dokimasia",
                state_dir=state_dir,
                now_fn=lambda: 7250.0,
                run_fn=fake_run,
                env={},
            )
            self.assertEqual(calls, [])

    def test_compose_isolation_generates_per_mailbox_services_and_passes_validate_rendered(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_cli.initialize_workspace(root, portal_host_ip="192.0.2.10")
            cfg_dir = root / "config"
            first = cfg_dir / "mailboxes/primary.toml"
            second = cfg_dir / "mailboxes/second.toml"
            second.write_text(
                first.read_text(encoding="utf-8")
                .replace("DOKIMASIA_IMAP_PW_PRIMARY", "DOKIMASIA_IMAP_PW_SECOND")
                .replace("OPENAI_API_KEY", "SECOND_LLM_KEY")
                .replace("you@", "second@"),
                encoding="utf-8",
            )
            with (cfg_dir / "instance.toml").open("a", encoding="utf-8") as fh:
                fh.write('\n[mailboxes.second]\naddress = "second@example.com"\nconfig = "mailboxes/second.toml"\n')

            out_yaml = root / "compose.isolated.yaml"
            res = compose_isolation.generate_isolated_overlay(
                cfg_dir,
                output_path=out_yaml,
                env_file=root / ".env",
                write_env=True,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(sorted(m["label"] for m in res["mailboxes"]), ["primary", "second"])
            self.assertEqual(
                sorted(res["added_env_keys"]),
                ["DOKIMASIA_MB_PRIMARY_PGPASSWORD", "DOKIMASIA_MB_SECOND_PGPASSWORD"],
            )
            # Login discovery runs in the migration image, where psycopg2 is installed.
            env = {
                "DOKIMASIA_INSTANCE_CONFIG": str(cfg_dir / "instance.toml"),
                "DOKIMASIA_VERIFY_MAILBOX_ROLES": "1",
                "DOKIMASIA_MB_PRIMARY_PGPASSWORD": "primary-fixture",
                "DOKIMASIA_MB_SECOND_PGPASSWORD": "second-fixture",
            }
            specs = migrate._configured_mailbox_role_specs(env)
            self.assertEqual([x[0] for x in specs], ["primary", "second"])
            del env["DOKIMASIA_MB_SECOND_PGPASSWORD"]
            with self.assertRaises(RuntimeError):
                migrate._configured_mailbox_role_specs(env)
            yaml_text = out_yaml.read_text(encoding="utf-8")
            self.assertIn('profiles: ["shared-disabled"]', yaml_text)
            self.assertIn("dokimasia-primary:", yaml_text)
            self.assertIn("dokimasia-second:", yaml_text)
            self.assertIn('"dokimasia_mb_primary"', yaml_text)
            self.assertIn('"dokimasia_mb_second"', yaml_text)
            self.assertIn("dokimasia_state_primary:", yaml_text)
            self.assertIn("dokimasia_state_second:", yaml_text)

            # Non-secret manifests written mode 0644 and contain zero passwords
            ops_mf = cfg_dir / ".ops-manifest.json"
            portal_mf = cfg_dir / ".portal-manifest.json"
            self.assertEqual(ops_mf.stat().st_mode & 0o777, 0o644)
            self.assertEqual(portal_mf.stat().st_mode & 0o777, 0o644)
            self.assertNotIn("PGPASSWORD", ops_mf.read_text(encoding="utf-8"))
            self.assertNotIn("DOKIMASIA_IMAP_PW", ops_mf.read_text(encoding="utf-8"))

            # runner.resolve_mailboxes(--mailbox second) resolves ONLY second even if primary.toml is removed
            orig_first = first.read_text(encoding="utf-8")
            first.unlink()
            resolved = runner.resolve_mailboxes(instance_path=cfg_dir / "instance.toml", mailbox_label="second")
            self.assertEqual(len(resolved), 1)
            self.assertEqual(resolved[0][0], "second")

            # validate_rendered catches sibling IMAP leak & sibling TOML mount on dokimasia-second
            first.write_text(orig_first, encoding="utf-8")
            rendered_ok = {
                "services": {
                    "dokimasia-second": {
                        "environment": {
                            "DOKIMASIA_IMAP_PW_SECOND": "pw2",
                            "SECOND_LLM_KEY": "k2",
                            "DOKIMASIA_WORKER_PGUSER": "dokimasia_mb_second",
                            "DOKIMASIA_WORKER_PGPASSWORD": "mb2",
                        },
                        "volumes": [
                            {"source": str(cfg_dir / "instance.toml"), "target": "/config/instance.toml", "read_only": True},
                            {"source": str(second), "target": "/config/mailboxes/second.toml", "read_only": True},
                        ],
                    },
                    "ops": {
                        "environment": {
                            "DOKIMASIA_OPS_PGUSER": "dokimasia_ops",
                            "DOKIMASIA_OPS_PGPASSWORD": "opw",
                        },
                        "volumes": [
                            {"source": str(cfg_dir / "instance.toml"), "target": "/config/instance.toml", "read_only": True},
                        ],
                    },
                }
            }
            service_env.validate_rendered(cfg_dir, rendered_ok)

            # Sibling IMAP credential on dokimasia-second must fail closed
            bad_sibling_cred = json.loads(json.dumps(rendered_ok))
            bad_sibling_cred["services"]["dokimasia-second"]["environment"]["DOKIMASIA_IMAP_PW_PRIMARY"] = "leaked"
            with self.assertRaises(ValueError):
                service_env.validate_rendered(cfg_dir, bad_sibling_cred)

            # Sibling TOML mount on dokimasia-second must fail closed
            bad_sibling_mount = json.loads(json.dumps(rendered_ok))
            bad_sibling_mount["services"]["dokimasia-second"]["volumes"].append(
                {"source": str(first), "target": "/config/mailboxes/primary.toml", "read_only": True}
            )
            with self.assertRaises(ValueError):
                service_env.validate_rendered(cfg_dir, bad_sibling_mount)

            # IMAP credential on ops must fail closed (Option B)
            bad_ops_imap = json.loads(json.dumps(rendered_ok))
            bad_ops_imap["services"]["ops"]["environment"]["DOKIMASIA_IMAP_PW_SECOND"] = "leaked"
            with self.assertRaises(ValueError):
                service_env.validate_rendered(cfg_dir, bad_ops_imap)

            # Per-mailbox DB password on ops must fail closed
            bad_ops_mbdb = json.loads(json.dumps(rendered_ok))
            bad_ops_mbdb["services"]["ops"]["environment"]["DOKIMASIA_MB_PRIMARY_PGPASSWORD"] = "leaked"
            with self.assertRaises(ValueError):
                service_env.validate_rendered(cfg_dir, bad_ops_mbdb)

            # Verify generated compose.isolated.yaml sets migrate instance config, uses worker-common, and omits nocopy
            text = out_yaml.read_text(encoding="utf-8")
            self.assertIn("DOKIMASIA_INSTANCE_CONFIG: /config/instance.toml", text)
            self.assertIn("./deploy/env/worker-common", text)
            self.assertNotIn("./deploy/env/shared", text)
            self.assertNotIn("nocopy: true", text)
            self.assertNotIn(":/state-primary", text)


@unittest.skipUnless(SOCKET, "PostgreSQL test server not running")
class MailboxRlsIsolationPgTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        self._created_roles = ["dokimasia_mb_alice", "dokimasia_mb_bob", "dokimasia_mb_unbound"]
        self.addCleanup(self._cleanup_roles)
        with closing(psycopg2.connect(_admin_dsn(), options="-c search_path=dokimasia,public")) as conn:
            migrate.provision_mailbox_roles(
                conn,
                [
                    ("alice", ALICE_MB, ALICE_PW),
                    ("bob", BOB_MB, BOB_PW),
                ],
            )
            with conn, conn.cursor() as cur:
                # Create an unbound login inheriting dokimasia_mailbox_worker_base with NO binding row
                cur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_mb_unbound'")
                if cur.fetchone() is None:
                    cur.execute(
                        "CREATE ROLE dokimasia_mb_unbound LOGIN NOSUPERUSER NOCREATEDB "
                        "NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %s",
                        (UNBOUND_PW,),
                    )
                else:
                    cur.execute("ALTER ROLE dokimasia_mb_unbound LOGIN PASSWORD %s", (UNBOUND_PW,))
                cur.execute("ALTER ROLE dokimasia_mb_unbound SET search_path = dokimasia, public")
                cur.execute(
                    "GRANT dokimasia_mailbox_worker_base TO dokimasia_mb_unbound "
                    "WITH INHERIT TRUE, SET FALSE, ADMIN FALSE"
                )
                cur.execute("DELETE FROM dokimasia.mailbox_role_binding WHERE role_name = 'dokimasia_mb_unbound'")

                # Seed Alice & Bob rows across direct, shared msg, parent-FK child, and meta tables
                for mb, uid, mid, sender, iban in (
                    (ALICE_MB, 101, "<alice-1@example.test>", "sender-a@example.test", "XX00TEST0000000001"),
                    (BOB_MB, 202, "<bob-1@example.test>", "sender-b@example.test", "XX00TEST0000000002"),
                ):
                    cur.execute(
                        """INSERT INTO dokimasia.mail(
                               mailbox, uidvalidity, uid, message_id, first_seen,
                               from_addr, from_domain, verdict, status
                           ) VALUES (%s, 1, %s, %s, 1000, %s, 'example.test', 'review', 'classified')
                           ON CONFLICT DO NOTHING""",
                        (mb, uid, mid, sender),
                    )
                    from psycopg2.extras import RealDictCursor
                    from dokimasia import profile_actions
                    with conn.cursor(cursor_factory=RealDictCursor) as rcur:
                        dec_id = profile_actions.intake(
                            rcur,
                            mailbox=mb,
                            uv=1,
                            uid=uid,
                            snapshot=("a" * 64),
                            dossier={"sender_unique": True, "hard": False, "covered_hard": False, "protected": False},
                            action="flag_only",
                            colour="yellow",
                            weak=False,
                            delta=False,
                            want_card=True,
                            may_flag=True,
                            may_move=False,
                        )
                    cur.execute(
                        """INSERT INTO dokimasia.contact(mailbox, addr, dom, kind, kind_source)
                           VALUES (%s, %s, 'example.test', 'bekend', 'harvest')
                           ON CONFLICT DO NOTHING""",
                        (mb, sender),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.payment_anchors(
                               mailbox, from_addr, iban, verified_by, source_message_id, verified_at
                           ) VALUES (%s, %s, %s, 'test', %s, 1000)
                           ON CONFLICT DO NOTHING""",
                        (mb, sender, iban, mid),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.msg(mid, sent_at, from_addr, from_dom, direction)
                           VALUES (%s, now(), %s, 'example.test', 'i')
                           ON CONFLICT (mid) DO NOTHING""",
                        (mid, sender),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.msg_copy(mailbox, folder, uidvalidity, uid, mid, folder_class, direction)
                           VALUES (%s, 'INBOX', 1, %s, %s, 'inbox', 'i')
                           ON CONFLICT DO NOTHING""",
                        (mb, uid, mid),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.msg_recip(mailbox, mid, addr, kind)
                           VALUES (%s, %s, %s, 'to')
                           ON CONFLICT DO NOTHING""",
                        (mb, mid, mb),
                    )
                    cur.execute(
                        "SELECT action_id FROM dokimasia.profile_action_outbox WHERE mailbox = %s AND decision_id = %s ORDER BY action_id DESC LIMIT 1",
                        (mb, dec_id),
                    )
                    act_id = cur.fetchone()[0]
                    cur.execute(
                        """INSERT INTO dokimasia.profile_action_receipt(action_id, status, reason, proof)
                           VALUES (%s, 'uncertain', 'timeout', '{}'::jsonb)
                           ON CONFLICT DO NOTHING""",
                        (act_id,),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.profile_action_event(action_id, event, details)
                           VALUES (%s, 'enqueued', '{}'::jsonb)""",
                        (act_id,),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.escalations(created_at, mailbox, uidvalidity, uid, message_id, from_addr, status)
                           VALUES (1000, %s, 1, %s, %s, %s, 'queued')""",
                        (mb, uid, mid, sender),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.meta(k, v) VALUES (%s, %s)
                           ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v""",
                        (f"last_uid:{mb}", str(uid)),
                    )
                cur.execute(
                    "INSERT INTO dokimasia.meta(k, v) VALUES ('cache_generation', '7'), ('digest_last_run', '2026-12-24') "
                    "ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v"
                )

    def _cleanup_roles(self):
        with closing(psycopg2.connect(_admin_dsn())) as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                for role in self._created_roles:
                    cur.execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                        "WHERE usename = %s AND pid <> pg_backend_pid()",
                        (role,),
                    )
                    cur.execute("DELETE FROM dokimasia.mailbox_role_binding WHERE role_name = %s", (role,))
                    cur.execute(f"DROP ROLE IF EXISTS {role}")

    def test_verify_logins_checks_each_mailbox_and_expected_binding(self):
        specs = [("alice", ALICE_MB, ALICE_PW), ("bob", BOB_MB, BOB_PW)]
        result = migrate.verify_role_logins(_admin_dsn(), role_passwords={}, mailbox_specs=specs)
        self.assertTrue(result["ok"], result)
        self.assertEqual([x["role"] for x in result["verified"]], self._created_roles[:2])
        for bad in [("alice", BOB_MB, ALICE_PW), ("unbound", ALICE_MB, UNBOUND_PW),
                    ("alice", ALICE_MB, None)]:
            result = migrate.verify_role_logins(_admin_dsn(), role_passwords={}, mailbox_specs=[bad])
            self.assertFalse(result["ok"])
            self.assertNotIn(ALICE_PW, str(result))

    def test_enrolled_collection_and_publication_with_worker_permissions(self):
        from datetime import datetime, timezone
        from psycopg2.extras import Json
        from dokimasia import relation_facts as facts

        with closing(db()) as admin, admin, admin.cursor() as cur:
            cur.execute("TRUNCATE relation_scope_v2, relation_run_v2 CASCADE")
            for address in (ALICE_MB, BOB_MB):
                cur.execute("""INSERT INTO relation_scope_v2(mailbox, sent_folder, collect)
                    VALUES (%s, 'Sent', true) ON CONFLICT(mailbox) DO UPDATE SET collect=true""", (address,))
            cur.execute("ALTER ROLE dokimasia_worker LOGIN PASSWORD 'shared-worker-fixture'")
        def reset_login():
            with closing(db()) as admin, admin, admin.cursor() as cur:
                cur.execute("ALTER ROLE dokimasia_worker NOLOGIN PASSWORD NULL")
        self.addCleanup(reset_login)
        for login, pw, folder in (("dokimasia_mb_alice", ALICE_PW, "INBOX"),
                                  ("dokimasia_worker", "shared-worker-fixture", "Sent")):
            with closing(psycopg2.connect(_login_dsn(login, pw))) as conn, conn.cursor() as cur:
                if login == "dokimasia_mb_alice":
                    self.assertIsNone(facts.collection_scope(cur, BOB_MB, exclusive=True))
                self.assertEqual(facts.collection_scope(cur, ALICE_MB)[1], "Sent")
                stamp = datetime.now(timezone.utc)
                args = (cur, ALICE_MB, folder, folder.lower(), stamp, 777)
                self.assertEqual(facts.start(*args, 1, [], None)[1], "anchor")
                previous = facts.latest(cur, ALICE_MB, folder)
                run, state = facts.start(*args, 2, [2], previous)
                self.assertEqual(state, "open")
                self.assertEqual(facts.latest(cur, ALICE_MB, folder)[8], [2])
                row = (2, "message", stamp, "peer@example.test", None, True, None, "digest",
                       Json({}), "pending", None, None, None)
                facts.record(cur, ALICE_MB, folder, 777, run, [row])
                facts.finish(cur, ALICE_MB, run)
                self.assertEqual(facts.latest(cur, ALICE_MB, folder)[5], "complete")
                cur.execute("SELECT item FROM relation_work_v2 WHERE mailbox=%s AND lane='label'", (ALICE_MB,))
                self.assertIn(("message",), cur.fetchall())
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    facts.record(cur, ALICE_MB, folder, 777, run, [row])

    def test_stale_round_cannot_append_or_publish_after_reenrollment(self):
        from dokimasia import relation_facts as facts
        from psycopg2.extras import Json
        with closing(db()) as admin, admin, admin.cursor() as cur:
            cur.execute("TRUNCATE relation_scope_v2, relation_run_v2 CASCADE")
            cur.execute("INSERT INTO relation_scope_v2(mailbox,sent_folder,collect) VALUES (%s,'Sent',true)",
                        (ALICE_MB,))
        with closing(psycopg2.connect(_login_dsn("dokimasia_mb_alice", ALICE_PW))) as conn:
            with conn, conn.cursor() as cur:
                ids = []
                for uid in (12, 13):
                    cur.execute("""INSERT INTO relation_run_v2(mailbox,folder,source,period,uidvalidity,
                                floor_uid,ceiling_uid,scan_start,measure_start,state,candidates,candidate_uids)
                                VALUES (%s,'INBOX','inbox',1,1,1,13,now(),now(),'open',1,ARRAY[%s]) RETURNING id""",
                                (ALICE_MB,uid))
                    ids.append(cur.fetchone()[0])
            row = (13, "fixture", None, None, None, True, None, "digest", Json({}), "pending", None, None, None)
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege), conn, conn.cursor() as cur:
                facts.record(cur, ALICE_MB, "INBOX", 1, ids[0], [row])
            with conn, conn.cursor() as cur:
                facts.record(cur, ALICE_MB, "INBOX", 1, ids[1], [row])
            with closing(db()) as admin, admin, admin.cursor() as cur:
                cur.execute("UPDATE relation_scope_v2 SET sent_folder='New Sent' WHERE mailbox=%s", (ALICE_MB,))
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege), conn, conn.cursor() as cur:
                facts.record(cur, ALICE_MB, "INBOX", 1, ids[1], [row])
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege), conn, conn.cursor() as cur:
                facts.finish(cur, ALICE_MB, ids[1])
            with conn, conn.cursor() as cur:
                cur.execute("UPDATE relation_run_v2 SET state='gap',ended_at=now() WHERE id=ANY(%s)", (ids,))
                self.assertEqual(cur.rowcount, 2)

    def test_real_login_mailbox_a_cannot_see_or_mutate_mailbox_b_across_tables_views_and_rpcs(self):
        with closing(psycopg2.connect(_login_dsn("dokimasia_mb_alice", ALICE_PW))) as aconn:
            with aconn.cursor() as cur:
                cur.execute("SELECT session_user, current_user")
                self.assertEqual(cur.fetchone(), ("dokimasia_mb_alice", "dokimasia_mb_alice"))

                # Direct mailbox-scoped tables + decision (even with 022's permissive policy!)
                for tbl in ("decision", "mail", "contact", "payment_anchors", "msg_copy", "profile_action_outbox", "escalations"):
                    cur.execute(f"SELECT DISTINCT mailbox FROM dokimasia.{tbl}")
                    self.assertEqual(cur.fetchall(), [(ALICE_MB,)], f"cross-mailbox leak in {tbl}")

                # mailbox table
                cur.execute("SELECT addr FROM dokimasia.mailbox")
                self.assertEqual(cur.fetchall(), [(ALICE_MB,)])

                # Shared msg & msg_recip filtered via msg_copy EXISTS RLS
                cur.execute("SELECT mid FROM dokimasia.msg ORDER BY mid")
                self.assertEqual(cur.fetchall(), [("<alice-1@example.test>",)])
                cur.execute("SELECT mid, addr FROM dokimasia.msg_recip ORDER BY mid")
                self.assertEqual(cur.fetchall(), [("<alice-1@example.test>", ALICE_MB)])

                # Parent-FK child tables
                cur.execute(
                    "SELECT r.action_id, o.mailbox FROM dokimasia.profile_action_receipt r "
                    "JOIN dokimasia.profile_action_outbox o USING (action_id)"
                )
                rows = cur.fetchall()
                self.assertTrue(rows)
                self.assertEqual({r[1] for r in rows}, {ALICE_MB})

                # Views enforce RLS
                cur.execute("SELECT DISTINCT mailbox FROM dokimasia.decision_review_source")
                self.assertEqual(cur.fetchall(), [(ALICE_MB,)])
                cur.execute("SELECT count(*) FROM dokimasia.profile_action_receipt_effective")
                self.assertEqual(cur.fetchone()[0], 1)

                # meta keys: own mailbox + cache_generation visible; Bob's last_uid & digest_last_run hidden
                cur.execute("SELECT k FROM dokimasia.meta ORDER BY k")
                meta_keys = {r[0] for r in cur.fetchall()}
                self.assertIn(f"last_uid:{ALICE_MB}", meta_keys)
                self.assertIn("cache_generation", meta_keys)
                self.assertNotIn(f"last_uid:{BOB_MB}", meta_keys)
                self.assertNotIn("digest_last_run", meta_keys)

            # Denied cross-mailbox writes (RLS violation)
            for sql_stmt, params in (
                (
                    "INSERT INTO dokimasia.mail(mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain, verdict, status) "
                    "VALUES (%s, 1, 999, '<evil@x>', 1, 'x@y', 'y', 'safe', 'classified')",
                    (BOB_MB,),
                ),
                (
                    "INSERT INTO dokimasia.meta(k, v) VALUES (%s, '999')",
                    (f"last_uid:{BOB_MB}",),
                ),
                (
                    "INSERT INTO dokimasia.payment_anchors(mailbox, from_addr, iban, verified_by) "
                    "VALUES (%s, 'attacker@x', 'NL00EVIL0000000000', 'evil')",
                    (BOB_MB,),
                ),
            ):
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    with aconn, aconn.cursor() as cur:
                        cur.execute(sql_stmt, params)

            # Denied direct msg/msg_copy/msg_recip writes
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with aconn, aconn.cursor() as cur:
                    cur.execute("INSERT INTO dokimasia.msg(mid, from_addr) VALUES ('<direct@x>', 'a@b')")
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with aconn, aconn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO dokimasia.msg_copy(mailbox, folder, uidvalidity, uid, mid, folder_class, direction) "
                        "VALUES (%s, 'INBOX', 1, 888, '<bob-1@example.test>', 'inbox', 'i')",
                        (ALICE_MB,),
                    )
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with aconn, aconn.cursor() as cur:
                    cur.execute("INSERT INTO dokimasia.msg_recip(mid, addr, kind) VALUES ('<bob-1@example.test>', 'x@y', 'to')")

            # Cross-mailbox mid exfiltration oracle: Alice cannot link onto Bob's mid with forged metadata!
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with aconn, aconn.cursor() as cur:
                    cur.execute(
                        """SELECT dokimasia.upsert_mailbox_msg(
                               %s, 'INBOX', 1, 555, '<bob-1@example.test>', 'inbox', 'i',
                               now(), 'tampered@evil.test', 'evil.test', NULL, NULL, NULL,
                               false, false, 123, NULL, true
                           )""",
                        (ALICE_MB,),
                    )

            # Legitimate CC'd mail (matching sender + sent_at provenance): Alice can attach her own copy
            # without overwriting Bob's msg row, and CANNOT poison Bob's msg_recip with forged recipients!
            with closing(psycopg2.connect(_admin_dsn())) as admin_conn, admin_conn.cursor() as acur:
                acur.execute("SELECT sent_at FROM dokimasia.msg WHERE mid = '<bob-1@example.test>'")
                bob_sent_at = acur.fetchone()[0]
            with aconn, aconn.cursor() as cur:
                cur.execute(
                    """SELECT dokimasia.upsert_mailbox_msg(
                           %s, 'INBOX', 1, 555, '<bob-1@example.test>', 'inbox', 'i',
                           %s, 'sender-b@example.test', 'example.test', NULL, NULL, NULL,
                           false, false, 123, NULL, true
                       )""",
                    (ALICE_MB, bob_sent_at),
                )
            with closing(psycopg2.connect(_admin_dsn())) as admin_conn, admin_conn.cursor() as acur:
                acur.execute("SELECT from_addr FROM dokimasia.msg WHERE mid = '<bob-1@example.test>'")
                self.assertEqual(acur.fetchone()[0], "sender-b@example.test")
            with aconn, aconn.cursor() as cur:
                cur.execute(
                    "SELECT dokimasia.upsert_mailbox_msg_recip(%s, '<bob-1@example.test>', 'forged@evil.test', 'to')",
                    (ALICE_MB,),
                )
                self.assertTrue(cur.fetchone()[0])
            with closing(psycopg2.connect(_login_dsn("dokimasia_mb_bob", BOB_PW))) as bob, bob.cursor() as cur:
                cur.execute("SELECT addr FROM dokimasia.msg_recip WHERE mid = '<bob-1@example.test>'")
                self.assertEqual(cur.fetchall(), [(BOB_MB,)])
            # Alice CAN record her own address on a shared CC'd message
            with aconn, aconn.cursor() as cur:
                cur.execute(
                    "SELECT dokimasia.upsert_mailbox_msg_recip(%s, '<bob-1@example.test>', %s, 'cc')",
                    (ALICE_MB, ALICE_MB),
                )
                self.assertTrue(cur.fetchone()[0])

            # Cross-mailbox decision_notice_batch isolation: Alice cannot read or cancel Bob's or mixed batches
            with closing(psycopg2.connect(_admin_dsn())) as admin_conn:
                with admin_conn, admin_conn.cursor() as acur:
                    acur.execute("SELECT id FROM dokimasia.decision WHERE mailbox = %s LIMIT 1", (ALICE_MB,))
                    alice_dec_id = acur.fetchone()[0]
                    acur.execute("SELECT id FROM dokimasia.decision WHERE mailbox = %s LIMIT 1", (BOB_MB,))
                    bob_dec_id = acur.fetchone()[0]
                    acur.execute(
                        """INSERT INTO dokimasia.decision_notice_batch(id, recipient, kind, state, body, room)
                           VALUES ('11111111-1111-4111-8111-111111111111', 'bob', 'mail', 'pending', 'bob-secret-alert', '!bob:room')
                           RETURNING id"""
                    )
                    bob_batch_id = acur.fetchone()[0]
                    acur.execute(
                        "INSERT INTO dokimasia.decision_notice_member(batch_id, decision_id, recipient) VALUES (%s, %s, 'bob')",
                        (bob_batch_id, bob_dec_id),
                    )
                    acur.execute(
                        """INSERT INTO dokimasia.decision_notice_batch(id, recipient, kind, state, body, room, quiet_until)
                           VALUES ('22222222-2222-4222-8222-222222222222', 'household', 'night', 'pending', 'mixed-digest', '!shared:room', now() + interval '1 hour')
                           RETURNING id"""
                    )
                    mixed_batch_id = acur.fetchone()[0]
                    acur.execute(
                        "INSERT INTO dokimasia.decision_notice_member(batch_id, decision_id, recipient) VALUES (%s, %s, 'household'), (%s, %s, 'household')",
                        (mixed_batch_id, alice_dec_id, mixed_batch_id, bob_dec_id),
                    )
                    acur.execute(
                        """INSERT INTO dokimasia.decision_notice_batch(id, recipient, kind, state, body, room)
                           VALUES ('33333333-3333-4333-8333-333333333333', 'alice', 'mail', 'pending', 'alice-only-alert', '!alice:room')
                           RETURNING id"""
                    )
                    alice_batch_id = acur.fetchone()[0]
                    acur.execute(
                        "INSERT INTO dokimasia.decision_notice_member(batch_id, decision_id, recipient) VALUES (%s, %s, 'alice')",
                        (alice_batch_id, alice_dec_id),
                    )
            with aconn, aconn.cursor() as cur:
                cur.execute("SELECT id, body FROM dokimasia.decision_notice_batch ORDER BY id")
                visible_batches = cur.fetchall()
                self.assertEqual(visible_batches, [(alice_batch_id, "alice-only-alert")])
                cur.execute("UPDATE dokimasia.decision_notice_batch SET state = 'cancelled' WHERE id IN (%s, %s)", (bob_batch_id, mixed_batch_id))
                self.assertEqual(cur.rowcount, 0)
            with closing(psycopg2.connect(_admin_dsn())) as admin_conn, admin_conn.cursor() as acur:
                acur.execute("SELECT state FROM dokimasia.decision_notice_batch WHERE id IN (%s, %s)", (bob_batch_id, mixed_batch_id))
                self.assertEqual([r[0] for r in acur.fetchall()], ["pending", "pending"])

            # Denied SECURITY DEFINER RPCs targeting Bob
            for rpc_sql, params in (
                ("SELECT dokimasia.worker_pause_mailbox_writes(%s, 'forged')", (BOB_MB,)),
                ("SELECT * FROM dokimasia.lock_decision_mail(%s, 1, 202)", (BOB_MB,)),
                ("SELECT dokimasia.research_has_review_question(%s, 1)", (BOB_MB,)),
                (
                    "SELECT dokimasia.upsert_mailbox_msg(%s, 'INBOX', 1, 777, '<forged@x>', 'inbox', 'i')",
                    (BOB_MB,),
                ),
                (
                    "SELECT dokimasia.upsert_mailbox_msg_recip(%s, '<bob-1@example.test>', 'x@y', 'to')",
                    (BOB_MB,),
                ),
            ):
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    with aconn, aconn.cursor() as cur:
                        cur.execute(rpc_sql, params)

            # Allowed SECURITY DEFINER RPCs targeting Alice
            with aconn, aconn.cursor() as cur:
                cur.execute("SELECT * FROM dokimasia.lock_decision_mail(%s, 1, 101)", (ALICE_MB,))
                self.assertEqual(len(cur.fetchall()), 1)

            # PG16+ WITH SET FALSE blocks SET ROLE dokimasia_mailbox_worker_base
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with aconn, aconn.cursor() as cur:
                    cur.execute("SET ROLE dokimasia_mailbox_worker_base")

            # Denied mailbox_role_binding, portal-only views, and legacy unscoped tables
            for denied_rel in (
                "mailbox_role_binding",
                "mailbox_action_status",
                "mailbox_recovery_state",
                "bills",
                "correspondents",
                "own_domain_floor",
                "reputation",
            ):
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    with aconn, aconn.cursor() as cur:
                        cur.execute(f"SELECT count(*) FROM dokimasia.{denied_rel}")

    def test_unbound_role_fails_closed_and_revocation_terminates_active_session(self):
        # Distinct slug hashing prevents collisions between hyphenated and underscored labels
        self.assertNotEqual(service_env._mailbox_slug("alice-work"), service_env._mailbox_slug("alice_work"))
        self.assertNotEqual(service_env.mailbox_db_role("alice-work"), service_env.mailbox_db_role("alice_work"))

        # Seed an in-flight live relation_call_v2 reservation to verify unbound role cannot read/burn/mutate it
        with closing(psycopg2.connect(_admin_dsn())) as admin_conn:
            with admin_conn, admin_conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO dokimasia.relation_call_v2(lane, live_key, result) "
                    "VALUES ('live', 'inflight-unbound-guard-key', NULL) RETURNING id"
                )
                inflight_call_id = cur.fetchone()[0]

        # Unbound role sees 0 rows everywhere (including relation_call_v2, relation_corpus_v2, profile_manual_portal)
        # and cannot write meta or burn/finish relation_call_v2 live budget
        with closing(psycopg2.connect(_login_dsn("dokimasia_mb_unbound", UNBOUND_PW))) as uconn:
            with uconn.cursor() as cur:
                for tbl in (
                    "decision",
                    "mail",
                    "msg",
                    "msg_copy",
                    "meta",
                    "mailbox",
                    "decision_notice_batch",
                    "relation_call_v2",
                    "relation_corpus_v2",
                    "profile_manual_portal",
                ):
                    cur.execute(f"SELECT count(*) FROM dokimasia.{tbl}")
                    self.assertEqual(cur.fetchone()[0], 0, f"unbound role saw rows in {tbl}")
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with uconn, uconn.cursor() as cur:
                    cur.execute("INSERT INTO dokimasia.meta(k, v) VALUES ('cache_generation', '99')")
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with uconn, uconn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO dokimasia.relation_call_v2(lane, live_key) "
                        "VALUES ('live', 'unbound-should-be-denied')"
                    )
            with uconn, uconn.cursor() as cur:
                cur.execute(
                    "UPDATE dokimasia.relation_call_v2 SET result = 'failed' WHERE id = %s",
                    (inflight_call_id,),
                )
                self.assertEqual(cur.rowcount, 0)
        with closing(psycopg2.connect(_admin_dsn())) as admin_conn:
            with admin_conn, admin_conn.cursor() as cur:
                cur.execute("SELECT result FROM dokimasia.relation_call_v2 WHERE id = %s", (inflight_call_id,))
                self.assertEqual(cur.fetchone(), (None,))
                cur.execute("DELETE FROM dokimasia.relation_call_v2 WHERE id = %s", (inflight_call_id,))

        # Open an active session as Alice, then revoke Alice -> active session terminated & relogin fails
        active_alice = psycopg2.connect(_login_dsn("dokimasia_mb_alice", ALICE_PW))
        try:
            with active_alice.cursor() as cur:
                cur.execute("SELECT count(*) FROM dokimasia.mail")
                self.assertEqual(cur.fetchone()[0], 1)

            with closing(psycopg2.connect(_admin_dsn())) as admin_conn:
                rev = migrate.revoke_mailbox_role(admin_conn, "alice")
                self.assertTrue(rev["ok"])
                self.assertEqual(rev["role"], "dokimasia_mb_alice")
                self.assertEqual(rev["binding_updated"], 1)
                self.assertTrue(rev["role_disabled"])
                self.assertGreaterEqual(rev["terminated_sessions"], 1)

                # Routine re-provisioning preserves revoked state unless reactivate=True
                reprov = migrate.provision_mailbox_roles(admin_conn, [("alice", ALICE_MB, ALICE_PW)])
                self.assertEqual(reprov["provisioned_roles"], [])
                self.assertEqual(reprov["skipped_revoked"], ["dokimasia_mb_alice"])

            # Active session was terminated by pg_terminate_backend
            with self.assertRaises((psycopg2.OperationalError, psycopg2.InterfaceError)):
                with active_alice.cursor() as cur:
                    cur.execute("SELECT 1")

            # New login as revoked role fails closed even after routine re-provisioning
            with self.assertRaises(psycopg2.OperationalError):
                psycopg2.connect(_login_dsn("dokimasia_mb_alice", ALICE_PW))
        finally:
            try:
                active_alice.close()
            except Exception:
                pass

    def test_option_b_ops_denied_imap_ingest_writes_and_reapply_grants_preserves_rls(self):
        # dokimasia_ops must be denied writes on IMAP baseline/backfill tables after 027
        for stmt, params in (
            ("INSERT INTO dokimasia.msg(mid, from_addr) VALUES ('<ops@x>', 'a@b')", ()),
            ("INSERT INTO dokimasia.msg_copy(mailbox, folder, uidvalidity, uid, mid, folder_class, direction) VALUES (%s, 'INBOX', 1, 99, '<ops@x>', 'inbox', 'i')", (ALICE_MB,)),
            ("INSERT INTO dokimasia.payment_anchors(mailbox, from_addr, iban, verified_by) VALUES (%s, 'a@b', 'XX00TEST0000000009', 'ops')", (ALICE_MB,)),
            ("UPDATE dokimasia.contact SET kind = 'spam' WHERE mailbox = %s", (ALICE_MB,)),
            ("DELETE FROM dokimasia.contact_harvest_cleanup WHERE mailbox = %s", (ALICE_MB,)),
            ("INSERT INTO dokimasia.cursor(mailbox, folder, uidvalidity, last_uid) VALUES (%s, 'INBOX', 1, 1)", (ALICE_MB,)),
            ("INSERT INTO dokimasia.profile_backfill_state(mailbox, folder, backfill_version, uidvalidity, last_uid, target_days, status) VALUES (%s, 'INBOX', 1, 1, 1, 90, 'pending')", (ALICE_MB,)),
        ):
            with closing(db("dokimasia_ops")) as oconn:
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege, msg=f"ops should be denied: {stmt}"):
                    with oconn, oconn.cursor() as cur:
                        cur.execute(stmt, params)

        # Isolated worker can prune its own empty harvest contact via contact_harvest_cleanup,
        # but CANNOT see or delete another mailbox's empty harvest contact.
        with closing(psycopg2.connect(_admin_dsn())) as admin_conn:
            with admin_conn, admin_conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO dokimasia.contact(mailbox, addr, kind, kind_source, in_n, out_n, in_junk, in_trash)
                       VALUES (%s, 'empty-a@example.test', 'onbekend', 'harvest', 0, 0, 0, 0),
                              (%s, 'empty-b@example.test', 'onbekend', 'harvest', 0, 0, 0, 0)
                       ON CONFLICT DO NOTHING""",
                    (ALICE_MB, BOB_MB),
                )
        with closing(psycopg2.connect(_login_dsn("dokimasia_mb_alice", ALICE_PW))) as aconn:
            with aconn, aconn.cursor() as cur:
                cur.execute("DELETE FROM dokimasia.contact_harvest_cleanup WHERE mailbox = %s RETURNING addr", (BOB_MB,))
                self.assertEqual(cur.fetchall(), [])
                cur.execute("DELETE FROM dokimasia.contact_harvest_cleanup WHERE mailbox = %s RETURNING addr", (ALICE_MB,))
                self.assertEqual(cur.fetchall(), [("empty-a@example.test",)])
        with closing(psycopg2.connect(_admin_dsn())) as admin_conn, admin_conn.cursor() as cur:
            cur.execute("SELECT addr FROM dokimasia.contact WHERE mailbox = %s AND addr = 'empty-b@example.test'", (BOB_MB,))
            self.assertEqual(cur.fetchall(), [("empty-b@example.test",)])

        # Shared quickstart dokimasia_worker (unbound) still sees both mailboxes
        with closing(db("dokimasia_worker")) as wconn, wconn.cursor() as cur:
            cur.execute("SELECT DISTINCT mailbox FROM dokimasia.mail ORDER BY mailbox")
            self.assertEqual(cur.fetchall(), [(ALICE_MB,), (BOB_MB,)])

        # Post-restore reapply_grants preserves 028/029 RLS idempotently
        with closing(psycopg2.connect(_admin_dsn())) as admin_conn:
            res = migrate.reapply_grants(admin_conn)
            self.assertTrue(res["ok"], res)
        with closing(psycopg2.connect(_login_dsn("dokimasia_mb_bob", BOB_PW))) as bconn, bconn.cursor() as cur:
            cur.execute("SELECT DISTINCT mailbox FROM dokimasia.decision")
            self.assertEqual(cur.fetchall(), [(BOB_MB,)])

    def test_bound_mailbox_worker_live_relation_isolation_and_shared_budget(self):
        from datetime import datetime, timedelta, timezone
        from email.message import EmailMessage
        import os

        from dokimasia import relation_embeddings as emb
        from dokimasia import relation_facts as rf
        from dokimasia import relation_live

        now = datetime.now(timezone.utc)
        activated = now - timedelta(hours=2)
        scan_start = now - timedelta(minutes=30)
        measure_start = now - timedelta(days=30)
        published_at = now - timedelta(minutes=20)
        vec_lit = "[" + ",".join(["1.0"] + ["0.0"] * 1023) + "]"

        with closing(psycopg2.connect(_admin_dsn())) as admin_conn:
            with admin_conn, admin_conn.cursor() as cur:
                cur.execute("DELETE FROM dokimasia.relation_call_v2")
                cur.execute("DELETE FROM dokimasia.relation_case_v2")
                cur.execute("DELETE FROM dokimasia.relation_corpus_item_v2")
                cur.execute("DELETE FROM dokimasia.relation_corpus_v2")
                cur.execute("DELETE FROM dokimasia.shape_vec_v2")
                cur.execute("DELETE FROM dokimasia.relation_msg_v2")
                cur.execute("DELETE FROM dokimasia.relation_run_v2")
                cur.execute("DELETE FROM dokimasia.relation_scope_v2")

                # Seed live-enabled corpora for BOTH Alice and Bob (6 vectors each).
                for mb, sent_folder, shape in (
                    (ALICE_MB, "Sent-Alice", "order/delivery|a0l0|txt|in"),
                    (BOB_MB, "Sent-Bob", "billing/invoice|a0l0|txt|in"),
                ):
                    cur.execute(
                        """INSERT INTO dokimasia.relation_scope_v2(
                               mailbox, sent_folder, collect, shapes, replies, starts, live_nn, activated_at
                           ) VALUES (%s, %s, true, true, true, true, true, %s)""",
                        (mb, sent_folder, activated),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.relation_run_v2(
                               mailbox, folder, source, period, uidvalidity, floor_uid, ceiling_uid,
                               scan_start, measure_start, ended_at, processed_at, state, candidates, candidate_uids
                           ) VALUES (%s, 'INBOX', 'inbox', 1, 1, 1, 50, %s, %s, %s, %s, 'complete', 6, ARRAY[1,2,3,4,5,6]::bigint[])
                           RETURNING id""",
                        (mb, scan_start, measure_start, scan_start, scan_start),
                    )
                    run_id = cur.fetchone()[0]
                    cur.execute(
                        """INSERT INTO dokimasia.relation_corpus_v2(
                               run_id, recipe_version, published_at, coverage
                           ) VALUES (%s, %s, %s, %s::jsonb)""",
                        (run_id, emb.RECIPE, published_at, json.dumps({"gelabeld": 6, "totaal": 6})),
                    )
                    for idx in range(1, 7):
                        mid_hash = rf.mid(f"<corpus-{mb.split('@')[0]}-{idx}@example.test>")
                        in_digest = rf.digest(f"{mb}:{idx}")
                        cur.execute(
                            """INSERT INTO dokimasia.relation_msg_v2(
                                   mailbox, folder, uidvalidity, uid, run_id, mid, observed_at,
                                   peer, root, fingerprint, features, label_state, intent, shape, provenance
                               ) VALUES (%s, 'INBOX', 1, %s, %s, %s, %s, 'peer@example.test',
                                         true, %s, '{}'::jsonb, 'labeled', 'order/delivery', %s, 'rule')""",
                            (mb, idx, run_id, mid_hash, measure_start, in_digest, shape),
                        )
                        cur.execute(
                            """INSERT INTO dokimasia.shape_vec_v2(
                                   mailbox, recipe_version, mid, input_digest, embedding
                               ) VALUES (%s, %s, %s, %s, %s::vector)""",
                            (mb, emb.RECIPE, mid_hash, in_digest, vec_lit),
                        )
                        cur.execute(
                            """INSERT INTO dokimasia.relation_corpus_item_v2(
                                   run_id, mailbox, recipe_version, mid, input_digest, shape
                               ) VALUES (%s, %s, %s, %s, %s, %s)""",
                            (run_id, mb, emb.RECIPE, mid_hash, in_digest, shape),
                        )
                # Seed an offline 'embed' call to verify isolated worker cannot see offline lanes.
                cur.execute(
                    "INSERT INTO dokimasia.relation_call_v2(lane, live_key, result) VALUES ('embed', NULL, 'ok')"
                )

        # Bound Alice login sees ONLY Alice's relation_* rows (including parent-FK relation_corpus_v2)
        with closing(psycopg2.connect(_login_dsn("dokimasia_mb_alice", ALICE_PW))) as aconn, aconn.cursor() as cur:
            cur.execute("SELECT mailbox FROM dokimasia.relation_scope_v2")
            self.assertEqual(cur.fetchall(), [(ALICE_MB,)])
            cur.execute("SELECT mailbox FROM dokimasia.relation_run_v2")
            self.assertEqual(cur.fetchall(), [(ALICE_MB,)])
            cur.execute("SELECT count(*) FROM dokimasia.relation_corpus_v2")
            self.assertEqual(cur.fetchone()[0], 1)
            cur.execute("SELECT DISTINCT mailbox FROM dokimasia.relation_corpus_item_v2")
            self.assertEqual(cur.fetchall(), [(ALICE_MB,)])
            cur.execute("SELECT DISTINCT mailbox FROM dokimasia.shape_vec_v2")
            self.assertEqual(cur.fetchall(), [(ALICE_MB,)])
            cur.execute("SELECT DISTINCT lane FROM dokimasia.relation_call_v2")
            self.assertEqual(cur.fetchall(), [])

        # Restricted columns & cross-mailbox relation_case_v2 inserts must fail closed
        for sql, params in (
            ("SELECT sent_folder FROM dokimasia.relation_scope_v2", ()),
            ("SELECT peer FROM dokimasia.relation_msg_v2", ()),
            ("SELECT claim FROM dokimasia.relation_case_v2", ()),
            ("INSERT INTO dokimasia.relation_call_v2(lane) VALUES ('embed')", ()),
            (
                "INSERT INTO dokimasia.relation_case_v2(mailbox, uidvalidity, uid, definition_version, source_digest, claim) "
                "VALUES (%s, 1, 202, %s, 'x', '{}'::jsonb)",
                (BOB_MB, rf.DEFINITION),
            ),
        ):
            with closing(psycopg2.connect(_login_dsn("dokimasia_mb_alice", ALICE_PW))) as aconn:
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege, msg=f"alice should be denied: {sql}"):
                    with aconn, aconn.cursor() as cur:
                        cur.execute(sql, params)

        # Run real relation_live.capture() as bound Alice and bound Bob under shared hourly budget = 1
        transport_calls = []

        def fake_transport(url, key, payload, timeout):
            transport_calls.append(payload)
            return {"data": [{"index": 0, "embedding": [1.0] + [0.0] * 1023}]}

        alice_msg = EmailMessage()
        alice_msg["Subject"] = "Your order confirmation #101"
        alice_msg["From"] = "orders@shop.example.test"
        alice_msg["Content-Type"] = "text/plain; charset=utf-8"

        bob_msg = EmailMessage()
        bob_msg["Subject"] = "Your order confirmation #202"
        bob_msg["From"] = "orders@shop.example.test"
        bob_msg["Content-Type"] = "text/plain; charset=utf-8"

        with mock.patch.dict(os.environ, {"DOKIMASIA_RELATION_LIVE_LIMIT_HOUR": "1"}):
            alice_claim = relation_live.capture(
                _login_dsn("dokimasia_mb_alice", ALICE_PW),
                ALICE_MB,
                1,
                101,
                "<alice-1@example.test>",
                now,
                alice_msg,
                {"from_addr": "orders@shop.example.test", "registrable_domain": "shop.example.test"},
                key="TEST-KEY",
                transport=fake_transport,
            )
            self.assertIsNotNone(alice_claim)
            self.assertEqual(alice_claim["status"], "actueel")
            self.assertEqual(alice_claim["value"], "order/delivery|a0l0|txt|in")
            self.assertEqual(len(transport_calls), 1)

            # Bob shares the same single live provider budget -> hits embeddingbudget_op with 0 extra calls
            bob_claim = relation_live.capture(
                _login_dsn("dokimasia_mb_bob", BOB_PW),
                BOB_MB,
                1,
                202,
                "<bob-1@example.test>",
                now,
                bob_msg,
                {"from_addr": "orders@shop.example.test", "registrable_domain": "shop.example.test"},
                key="TEST-KEY",
                transport=fake_transport,
            )
            self.assertIsNotNone(bob_claim)
            self.assertEqual(bob_claim["status"], "niet_beschikbaar")
            self.assertEqual(bob_claim["reason"], "embeddingbudget_op")
            self.assertEqual(len(transport_calls), 1)

        # Verify persisted cases are strictly isolated per mailbox
        with closing(psycopg2.connect(_admin_dsn())) as admin_conn, admin_conn.cursor() as cur:
            cur.execute(
                "SELECT mailbox, claim->>'status', claim->>'value', claim->>'reason' "
                "FROM dokimasia.relation_case_v2 ORDER BY mailbox"
            )
            self.assertEqual(
                cur.fetchall(),
                [
                    (ALICE_MB, "actueel", "order/delivery|a0l0|txt|in", None),
                    (BOB_MB, "niet_beschikbaar", None, "embeddingbudget_op"),
                ],
            )
        with closing(psycopg2.connect(_login_dsn("dokimasia_mb_alice", ALICE_PW))) as aconn, aconn.cursor() as cur:
            cur.execute("SELECT mailbox, uid FROM dokimasia.relation_case_v2")
            self.assertEqual(cur.fetchall(), [(ALICE_MB, 101)])

    def test_review_feedback_latest_rule_v4_profile_manual_portal_under_worker_and_bound_logins(self):
        from psycopg2.extras import RealDictCursor

        from dokimasia import review_feedback

        profile = {
            "version": 1,
            "pattern_key": "pat-v4-test",
            "isolated": True,
            "veto": False,
        }
        comparison = {"veto": False, "domain": "example.test"}

        with closing(psycopg2.connect(_admin_dsn())) as admin_conn:
            with admin_conn, admin_conn.cursor() as cur:
                for mb, uid, sender, mid, digest_hex, eff_ref in (
                    (ALICE_MB, 101, "spam-a@example.test", "<alice-1@example.test>", "1" * 64, "eff-a-1"),
                    (BOB_MB, 202, "spam-b@example.test", "<bob-1@example.test>", "2" * 64, "eff-b-1"),
                ):
                    cur.execute(
                        "SELECT id FROM dokimasia.decision WHERE mailbox = %s ORDER BY id DESC LIMIT 1",
                        (mb,),
                    )
                    dec_id = cur.fetchone()[0]
                    cur.execute(
                        """INSERT INTO dokimasia.card_action(
                               nonce, action, mailbox, addr, mid, minted_at, used_at, applied_at, result
                           ) VALUES (%s, 'review_spam', %s, %s, %s, now(), now(), now(), 'review_saved')
                           ON CONFLICT (nonce) DO NOTHING""",
                        (eff_ref, mb, sender, mid),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.decision_review_result(
                               decision_id, mailbox, answer_contract, choice, effect_ref,
                               outcome, reason, label, effect_text, sender, profile_v, pattern_key, comparison
                           ) VALUES (
                               %s, %s, 'review_v4', 'review_spam', %s,
                               'learned', 'explicit', 'Spam', 'Move to Junk', %s, 1, %s, %s::jsonb
                           ) ON CONFLICT (decision_id) DO NOTHING""",
                        (dec_id, mb, eff_ref, sender, profile["pattern_key"], json.dumps(comparison)),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.profile_action_outbox(
                               mailbox, decision_id, version, effective_action, status, reason, proof,
                               manual_folder, manual_uidvalidity, manual_uid, manual_digest,
                               manual_sender, manual_mid, manual_version, manual_effect_ref, manual_cohort
                           ) VALUES (
                               %s, %s, 'profile_manual_v1', 'spam_to_junk', 'succeeded', 'manual_spam',
                               '{"secret_proof":"redact-me"}'::jsonb,
                               'INBOX', 1, %s, %s, %s, %s, 1, %s, 1
                           ) RETURNING action_id""",
                        (mb, dec_id, uid, digest_hex, sender, mid, eff_ref),
                    )
                    act_id = cur.fetchone()[0]
                    cur.execute(
                        """INSERT INTO dokimasia.profile_action_receipt(action_id, status, reason, proof)
                           VALUES (%s, 'succeeded', 'moved', '{"copy_verified":true}'::jsonb)
                           ON CONFLICT DO NOTHING""",
                        (act_id,),
                    )

        # 1. Shared worker (dokimasia_worker) can execute LATEST_RULE_V4 for Alice & Bob
        with closing(db("dokimasia_worker")) as wconn, wconn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                review_feedback.LATEST_RULE_V4,
                review_feedback.rule_params(ALICE_MB, "spam-a@example.test", profile, v4=True),
            )
            row = cur.fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["answer_contract"], "review_v4")
            self.assertEqual(row["choice"], "review_spam")

        # 2. Bound mailbox worker (dokimasia_mb_alice) gets Alice's rule, gets None for Bob,
        #    and sees ONLY Alice's rows in profile_manual_portal.
        with closing(psycopg2.connect(_login_dsn("dokimasia_mb_alice", ALICE_PW))) as aconn:
            with aconn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    review_feedback.LATEST_RULE_V4,
                    review_feedback.rule_params(ALICE_MB, "spam-a@example.test", profile, v4=True),
                )
                row = cur.fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row["choice"], "review_spam")

                cur.execute(
                    review_feedback.LATEST_RULE_V4,
                    review_feedback.rule_params(BOB_MB, "spam-b@example.test", profile, v4=True),
                )
                self.assertIsNone(cur.fetchone())

                cur.execute("SELECT DISTINCT mailbox FROM dokimasia.profile_manual_portal")
                self.assertEqual([r["mailbox"] for r in cur.fetchall()], [ALICE_MB])

        # 3. Proof/reason/recorded_at/cohort/mode columns on profile_manual_portal are DENIED
        #    to BOTH shared and bound worker roles, while Portal (dokimasia_cards) retains full SELECT.
        for col in ("proof", "reason", "recorded_at", "cohort", "mode"):
            with closing(db("dokimasia_worker")) as wconn:
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    with wconn, wconn.cursor() as cur:
                        cur.execute(f"SELECT {col} FROM dokimasia.profile_manual_portal LIMIT 1")
            with closing(psycopg2.connect(_login_dsn("dokimasia_mb_alice", ALICE_PW))) as aconn:
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    with aconn, aconn.cursor() as cur:
                        cur.execute(f"SELECT {col} FROM dokimasia.profile_manual_portal LIMIT 1")

        with closing(db("dokimasia_cards")) as cconn, cconn.cursor() as cur:
            cur.execute("SELECT count(DISTINCT mailbox), count(proof) FROM dokimasia.profile_manual_portal")
            self.assertEqual(cur.fetchone(), (2, 2))

    def test_worker_review_verify_rls_and_ops_read(self):
        import types
        from dokimasia import worker_jobs as wj

        with closing(psycopg2.connect(_admin_dsn())) as admin_conn:
            with admin_conn, admin_conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO dokimasia.mail(
                           mailbox, uidvalidity, uid, message_id, status, first_seen, decision_evidence
                       ) VALUES (%s, 1, 901, '<alice-moved@example.test>', 'classified', 200, %s)
                       ON CONFLICT DO NOTHING""",
                    (ALICE_MB, json.dumps({"result": {"copied": True, "moved": True, "folder": "AI Reviewed"}})),
                )

        class _FakeConn:
            def uid(self, _cmd, _unused, _hdr, _field, mid):
                return ("OK", [b"777"]) if mid == "<alice-moved@example.test>" else ("OK", [b""])

        class _FakeBox:
            def __init__(self):
                self.conn = _FakeConn()

            def connect(self):
                pass

            def select(self, _folder, readonly=False):
                assert readonly is True

            def close(self):
                pass

        cfg = types.SimpleNamespace(
            imap=types.SimpleNamespace(host="imap.example", port=993, mailbox=ALICE_MB, password="pw"),
            folders=types.SimpleNamespace(review="AI Reviewed"),
        )
        alice_dsn = _login_dsn("dokimasia_mb_alice", ALICE_PW)
        res = wj.verify_moved_reviews_once(cfg, alice_dsn, now=1_750_000_000.0, mailbox_factory=lambda _c: _FakeBox())
        self.assertTrue(res["ok"])
        self.assertEqual(res["checked"], 1)

        # Bound Alice worker CANNOT write Bob's review_verify key.
        bob_cfg = types.SimpleNamespace(
            imap=types.SimpleNamespace(host="imap.example", port=993, mailbox=BOB_MB, password="pw"),
            folders=types.SimpleNamespace(review="AI Reviewed"),
        )
        with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
            wj.verify_moved_reviews_once(bob_cfg, alice_dsn, now=1_750_000_000.0, mailbox_factory=lambda _c: _FakeBox())

        # dokimasia_ops CAN read Alice's review_verify receipt cleanly (zero IMAP on ops).
        with closing(db("dokimasia_ops")) as oconn, oconn.cursor() as cur:
            cur.execute("SELECT v FROM dokimasia.meta WHERE k=%s", (f"review_verify:{ALICE_MB}",))
            row = cur.fetchone()
            self.assertIsNotNone(row)
            doc = json.loads(row[0])
            self.assertEqual(doc["items"]["1:901"]["outcome"], "review_verified")
            self.assertNotIn("<alice-moved@example.test>", row[0])


