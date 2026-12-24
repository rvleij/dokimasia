"""Unit and disposable-PG tests for least-privilege runtime DB roles (PR 1.4)."""
from __future__ import annotations

import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import psycopg2
import psycopg2.errors

from dokimasia import baseline, init_cli, ops, profile_actions, runner, service_env
from tests.test_decisions_pg import DecisionFixture, SOCKET, db

BOX = "worker-role-test@example.org"


class RuntimeRoleDsnUnitTests(unittest.TestCase):
    def test_resolve_role_dsn_precedence_and_quoting(self):
        env_direct = {
            "DOKIMASIA_WORKER_DSN": "postgresql://direct_user:pw@db:5432/dokimasia",
            "DOKIMASIA_WORKER_PGPASSWORD": "ignored",
            "PGHOST": "postgres",
            "PGPASSWORD": "owner",
        }
        self.assertEqual(
            baseline.resolve_role_dsn("worker", env=env_direct),
            "postgresql://direct_user:pw@db:5432/dokimasia",
        )

        env_pw = {
            "DOKIMASIA_WORKER_PGPASSWORD": "p@ss/w:rd#1",
            "PGHOST": "postgres",
            "PGPORT": "5432",
            "PGDATABASE": "dokimasia",
            "PGUSER": "dokimasia",
            "PGPASSWORD": "owner-password",
        }
        self.assertEqual(
            baseline.resolve_role_dsn("worker", env=env_pw),
            "postgresql://dokimasia_worker:p%40ss%2Fw%3Ard%231@postgres:5432/dokimasia",
        )

        env_sock = {
            "DOKIMASIA_MONITOR_PGPASSWORD": "mon+pw",
            "DOKIMASIA_MONITOR_PGHOST": "/run/postgresql",
            "DOKIMASIA_MONITOR_PGDATABASE": "dokimasia",
        }
        self.assertEqual(
            baseline.resolve_role_dsn("monitor", env=env_sock),
            "postgresql://dokimasia_monitor:mon%2Bpw@/dokimasia?host=%2Frun%2Fpostgresql&port=5432",
        )

        # Never silently fall back to owner PG* credentials when role password is not configured.
        env_fallback = {
            "PGHOST": "postgres",
            "PGPORT": "5432",
            "PGDATABASE": "dokimasia",
            "PGUSER": "dokimasia",
            "PGPASSWORD": "owner-password",
        }
        self.assertIsNone(baseline.resolve_role_dsn("ops", env=env_fallback))

        # Custom DSN pointing at schema owner or postgres superuser must fail closed.
        with self.assertRaises(RuntimeError):
            baseline.resolve_role_dsn(
                "worker",
                env={"DOKIMASIA_WORKER_DSN": "postgresql://dokimasia:owner@postgres:5432/dokimasia"},
            )
        with self.assertRaises(RuntimeError):
            baseline.resolve_role_dsn(
                "ops",
                env={"DOKIMASIA_OPS_DSN": "host=postgres dbname=dokimasia user=postgres password=pw"},
            )

        with self.assertRaises(ValueError):
            baseline.resolve_role_dsn("admin", env={})

        # Fail closed when role password is set without host coordinates (never silently fall back to owner).
        with self.assertRaises(RuntimeError):
            baseline.resolve_role_dsn(
                "worker",
                env={
                    "DOKIMASIA_WORKER_PGPASSWORD": "worker-secret",
                    "DOKIMASIA_DSN": "postgresql://dokimasia:owner@postgres:5432/dokimasia",
                },
            )

    def test_runner_child_env_prefers_worker_role_and_strips_owner_password(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_cli.initialize_workspace(root)
            inst = root / "config/instance.toml"
            mb = root / "config/mailboxes/primary.toml"
            base_env = {
                "OPENAI_API_KEY": "llm-key",
                "DOKIMASIA_IMAP_PW_PRIMARY": "imap-pw",
                "PGHOST": "postgres",
                "PGPORT": "5432",
                "PGDATABASE": "dokimasia",
                "PGUSER": "dokimasia",
                "PGPASSWORD": "owner-secret",
                "DOKIMASIA_WORKER_PGPASSWORD": "worker-secret",
            }
            sup = runner.Runner([("primary", mb)], instance_path=inst, env=base_env)
            child = sup.child_env("primary")
            self.assertEqual(
                child["DOKIMASIA_DSN"],
                "postgresql://dokimasia_worker:worker-secret@postgres:5432/dokimasia",
            )
            self.assertNotIn("PGUSER", child)
            self.assertNotIn("PGPASSWORD", child)
            self.assertNotIn("DOKIMASIA_WORKER_PGPASSWORD", child)

            # Without worker password, owner PG* credentials are stripped and NEVER used as fallback.
            legacy_env = dict(base_env)
            legacy_env.pop("DOKIMASIA_WORKER_PGPASSWORD")
            sup_legacy = runner.Runner([("primary", mb)], instance_path=inst, env=legacy_env)
            child_legacy = sup_legacy.child_env("primary")
            self.assertNotIn("DOKIMASIA_DSN", child_legacy)
            self.assertNotIn("PGPASSWORD", child_legacy)
            self.assertNotIn("PGUSER", child_legacy)

    def test_ops_job_env_prefers_ops_role_and_strips_owner_password(self):
        base = {
            "PGHOST": "postgres",
            "PGPORT": "5432",
            "PGDATABASE": "dokimasia",
            "PGUSER": "dokimasia",
            "PGPASSWORD": "owner-secret",
            "DOKIMASIA_OPS_PGPASSWORD": "ops-secret",
        }
        child = ops._job_env(base)
        self.assertEqual(
            child["DOKIMASIA_DSN"],
            "postgresql://dokimasia_ops:ops-secret@postgres:5432/dokimasia",
        )
        self.assertNotIn("PGUSER", child)
        self.assertNotIn("PGPASSWORD", child)
        self.assertNotIn("DOKIMASIA_OPS_PGPASSWORD", child)

    def test_service_env_rejects_cross_role_db_passwords_and_init_generates_distinct_values(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_cli.initialize_workspace(root)
            env_lines = dict(
                line.split("=", 1)
                for line in (root / ".env").read_text(encoding="utf-8").splitlines()
                if "=" in line and not line.startswith("#")
            )
            pws = [
                env_lines["PGPASSWORD"],
                env_lines["DOKIMASIA_CARDS_PGPASSWORD"],
                env_lines["DOKIMASIA_WORKER_PGPASSWORD"],
                env_lines["DOKIMASIA_OPS_PGPASSWORD"],
                env_lines["DOKIMASIA_MONITOR_PGPASSWORD"],
            ]
            self.assertEqual(len(set(pws)), 5)

            cfg_dir = root / "config"
            base_rendered = {
                "services": {
                    "dokimasia": {"environment": {"DOKIMASIA_IMAP_PW_PRIMARY": "x", "OPENAI_API_KEY": "y", "DOKIMASIA_WORKER_PGPASSWORD": "w"}},
                    "ops": {"environment": {"DOKIMASIA_OPS_PGPASSWORD": "o"}},
                    "watchdog": {"environment": {"DOKIMASIA_MONITOR_PGPASSWORD": "m"}},
                    "portal": {"environment": {"DOKIMASIA_CARD_SECRET": "c", "DOKIMASIA_CARDS_PGPASSWORD": "cp", "DOKIMASIA_PORTAL_PW_ADMIN": "h"}},
                    "postgres": {"environment": {"POSTGRES_PASSWORD": "p"}},
                }
            }
            service_env.validate_rendered(cfg_dir, base_rendered)

            for svc, forbidden_key in (
                ("dokimasia", "DOKIMASIA_OPS_PGPASSWORD"),
                ("dokimasia", "DOKIMASIA_CARDS_PGPASSWORD"),
                ("ops", "DOKIMASIA_WORKER_PGPASSWORD"),
                ("portal", "DOKIMASIA_WORKER_PGPASSWORD"),
                ("watchdog", "DOKIMASIA_WORKER_PGPASSWORD"),
                ("postgres", "DOKIMASIA_WORKER_PGPASSWORD"),
            ):
                mutated = {
                    "services": {
                        k: {"environment": dict(v["environment"])}
                        for k, v in base_rendered["services"].items()
                    }
                }
                mutated["services"][svc]["environment"][forbidden_key] = "leaked"
                with self.assertRaises(ValueError, msg=f"{svc} must reject {forbidden_key}"):
                    service_env.validate_rendered(cfg_dir, mutated)


@unittest.skipUnless(SOCKET, "requires disposable PostgreSQL socket")
class RuntimeDbRolesPrivilegePgTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        self.query("INSERT INTO dokimasia.mailbox(addr) VALUES (%s) ON CONFLICT DO NOTHING", (BOX,))
        self.query(
            "DELETE FROM dokimasia.profile_action_policy WHERE mailbox = %s",
            (BOX,),
        )
        self.query(
            "DELETE FROM dokimasia.card_action WHERE mailbox = %s",
            (BOX,),
        )

    def _assert_denied(self, role: str, sql: str, params=()):
        with closing(db(role)) as conn:
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege, msg=f"{role} must be denied: {sql}"):
                with conn, conn.cursor() as cur:
                    cur.execute(sql, params)

    def test_runtime_function_privileges(self):
        # Direct application calls. Trigger functions run through their table triggers.
        worker = "dokimasia_worker"
        cards = "dokimasia_cards"
        ops = "dokimasia_ops"
        publisher = "dokimasia_research_ready"
        roles = {worker, cards, ops, publisher, "dokimasia_monitor", "public"}
        expected = {
            "lock_decision_mail(text,bigint,bigint)": {worker, cards},
            "research_has_review_question(text,bigint)": {worker, cards, publisher},
            "lock_decision_research(text,bigint)": {cards, publisher},
            "legacy_research_answered(text,bigint)": {publisher},
            "worker_pause_mailbox_writes(text,text)": {worker},
            "expire_decisions()": {ops},
            "dismiss_sent_watch_alert(bigint,text[],text)": {cards},
            "enqueue_profile_manual(bigint,text,integer,text,text,bigint,text)": {cards},
            "manage_payment_anchor(text,text,text,text,text)": {cards},
            "portal_approve_link_host(bigint,text,text,text,text)": {cards},
            "portal_approve_sister_domain(bigint,text,text,text,text)": {cards},
            "portal_catchup_command(text,text,text,integer,boolean,text)": {cards},
            "portal_revoke_link_host(bigint,text,text)": {cards},
            "portal_revoke_sister_domain(bigint,text,text)": {cards},
            "portal_verify_payment_anchor(bigint,text,text,text)": {cards},
            "resolve_verified_iban_receipt(text,bigint,text,text)": {cards},
            "set_mailbox_write_pause(text,boolean,text,text,boolean,bigint,integer,text)": {cards},
        }
        for dropped in (
            "set_mailbox_write_pause(text,boolean,text,text,boolean)",
            "set_mailbox_write_pause(text,boolean,text,text,boolean,bigint[])",
        ):
            with self.subTest(dropped_signature=dropped):
                row = self.query("SELECT to_regprocedure(%s)", ("dokimasia." + dropped,))
                self.assertEqual(row, [(None,)])
        for signature, allowed in expected.items():
            with self.subTest(signature=signature):
                rows = self.query(
                    "SELECT role FROM unnest(%s::text[]) AS role "
                    "WHERE has_function_privilege(role, %s, 'EXECUTE')",
                    (list(roles), "dokimasia." + signature),
                )
                self.assertEqual({role for role, in rows}, allowed)
        # Ops also uses these existing shared clock helpers for quiet hours.
        with closing(db(ops)) as conn, conn.cursor() as cur:
            cur.execute("SELECT decision_notice_quiet_end(decision_notice_clock())")

    def test_all_three_runtime_roles_denied_ddl_and_governance_tables(self):
        for role in ("dokimasia_worker", "dokimasia_ops", "dokimasia_monitor"):
            self._assert_denied(role, "CREATE TABLE dokimasia.evil_runtime_tbl (x int)")
            self._assert_denied(role, "CREATE TABLE public.evil_public_tbl (x int)")
            self._assert_denied(role, "ALTER TABLE dokimasia.mail ADD COLUMN evil_col text")
            self._assert_denied(
                role,
                "INSERT INTO dokimasia.schema_migration(version, name, sha256, commit) "
                "VALUES (999, '999-evil.sql', '0', 'evil')",
            )
            self._assert_denied(
                role,
                "INSERT INTO dokimasia.profile_action_policy(mailbox, mode, actor, reason) "
                "VALUES (%s, 'active', 'attacker', 'bypass')",
                (BOX,),
            )
            self._assert_denied(
                role,
                "INSERT INTO dokimasia.profile_action_recovery_ack(action_id, mailbox, actor, reason) "
                "VALUES (999999, %s, 'attacker', 'forge')",
                (BOX,),
            )
            self._assert_denied(
                role,
                "SELECT dokimasia.set_mailbox_write_pause(%s, false, 'attacker', 'resume', true, 0, 1, repeat('a', 64))",
                (BOX,),
            )

    def test_worker_role_allowed_dml_column_scoped_card_action_and_auto_pause(self):
        # Owner seeds a card_action row (as portal would via SECURITY DEFINER).
        nonce = "tok-worker-role"
        self.query(
            "INSERT INTO dokimasia.card_action(nonce, action, mailbox, addr, mid, minted_at, used_at, result) "
            "VALUES (%s, 'unflag_restore', %s, 'sender@example.org', '<m@example.org>', now(), now(), 'wacht')",
            (nonce, BOX),
        )

        with closing(db("dokimasia_worker")) as conn:
            with conn, conn.cursor() as cur:
                # Worker can write routine mail/meta rows.
                cur.execute(
                    "INSERT INTO dokimasia.meta(k, v) VALUES ('worker_test', '1') "
                    "ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v"
                )
                # Worker can lock pending intents (SELECT ... FOR UPDATE) and update delivery columns.
                cur.execute(
                    "SELECT nonce, action, mailbox, addr, mid, source_folder, uid, uidvalidity, attempts "
                    "FROM dokimasia.card_action "
                    "WHERE nonce = %s AND applied_at IS NULL AND result = 'wacht' FOR UPDATE",
                    (nonce,),
                )
                self.assertEqual(cur.fetchone()[0], nonce)
                cur.execute(
                    "UPDATE dokimasia.card_action "
                    "SET applied_at = now(), result = 'ok', skip_reason = NULL, attempts = attempts + 1 "
                    "WHERE nonce = %s",
                    (nonce,),
                )
                # Worker can invoke narrow SECURITY DEFINER auto-pause helper (card_only only).
                cur.execute("SELECT dokimasia.worker_pause_mailbox_writes(%s, 'uncertain_action')", (BOX,))
                res1 = cur.fetchone()[0]
                self.assertEqual(res1["status"], "paused")
                self.assertEqual(res1["mode"], "card_only")

                cur.execute("SELECT dokimasia.worker_pause_mailbox_writes(%s, 'uncertain_action')", (BOX,))
                res2 = cur.fetchone()[0]
                self.assertEqual(res2["status"], "already_paused")

        # Verify persisted policy row has hardcoded system:profile-outbox actor and card_only mode.
        pol = self.query(
            "SELECT mode, actor, reason FROM dokimasia.profile_action_policy "
            "WHERE mailbox = %s ORDER BY policy_id DESC LIMIT 1",
            (BOX,),
        )
        self.assertEqual(pol, [("card_only", "system:profile-outbox", "uncertain_action")])

        # Worker is DENIED forging/deleting/mutating intent columns on card_action.
        self._assert_denied(
            "dokimasia_worker",
            "INSERT INTO dokimasia.card_action(nonce, action, mailbox, addr, mid, minted_at) "
            "VALUES ('forged', 'unflag_restore', %s, 'evil@example.org', '<f@example.org>', now())",
            (BOX,),
        )
        self._assert_denied(
            "dokimasia_worker",
            "DELETE FROM dokimasia.card_action WHERE nonce = %s",
            (nonce,),
        )
        self._assert_denied(
            "dokimasia_worker",
            "UPDATE dokimasia.card_action SET action = 'deep_investigate' WHERE nonce = %s",
            (nonce,),
        )

    def test_ops_role_allowed_routine_dml_but_denied_card_action_and_auto_pause(self):
        nonce = "tok-ops-role"
        self.query(
            "INSERT INTO dokimasia.card_action(nonce, action, mailbox, addr, mid, minted_at, used_at, result) "
            "VALUES (%s, 'unflag_restore', %s, 'sender@example.org', '<m2@example.org>', now(), now(), 'wacht')",
            (nonce, BOX),
        )

        with closing(db("dokimasia_ops")) as conn:
            with conn, conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO dokimasia.meta(k, v) VALUES ('ops_test', '1') "
                    "ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v"
                )
                cur.execute("SELECT count(*) FROM dokimasia.card_action WHERE nonce = %s", (nonce,))
                self.assertEqual(cur.fetchone()[0], 1)

        self._assert_denied(
            "dokimasia_ops",
            "UPDATE dokimasia.card_action SET result = 'ok' WHERE nonce = %s",
            (nonce,),
        )
        self._assert_denied(
            "dokimasia_ops",
            "DELETE FROM dokimasia.card_action WHERE nonce = %s",
            (nonce,),
        )
        self._assert_denied(
            "dokimasia_ops",
            "SELECT dokimasia.worker_pause_mailbox_writes(%s, 'uncertain_action')",
            (BOX,),
        )

    def test_monitor_role_is_strictly_select_only(self):
        with closing(db("dokimasia_monitor")) as conn:
            with conn, conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM dokimasia.monitor_health_summary")
                cur.execute("SELECT count(*) FROM dokimasia.monitor_migration_ledger")
                cur.execute("SELECT count(*) FROM dokimasia.monitor_alert_delivery")
                cur.execute("SELECT count(*) FROM dokimasia.mailbox_action_status")
                cur.execute("SELECT count(*) FROM dokimasia.mailbox_recovery_state")

        self._assert_denied("dokimasia_monitor", "SELECT count(*) FROM dokimasia.meta")
        self._assert_denied("dokimasia_monitor", "SELECT count(*) FROM dokimasia.mail")
        self._assert_denied("dokimasia_monitor", "SELECT count(*) FROM dokimasia.schema_migration")
        self._assert_denied("dokimasia_monitor", "INSERT INTO dokimasia.meta(k, v) VALUES ('m', '1')")
        self._assert_denied("dokimasia_monitor", "UPDATE dokimasia.meta SET v = '2'")
        self._assert_denied("dokimasia_monitor", "DELETE FROM dokimasia.meta")
        self._assert_denied(
            "dokimasia_monitor",
            "SELECT dokimasia.worker_pause_mailbox_writes(%s, 'uncertain_action')",
            (BOX,),
        )

    def test_profile_actions_worker_pause_helper_manual_uidvalidity_and_reason_clamp(self):
        import psycopg2.extras

        # 1. Manual/auto uncertain pause via RealDictCursor (matches drain() / _run_manual()).
        with closing(db("dokimasia_worker")) as conn:
            with conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                profile_actions.worker_pause_mailbox(cur, BOX, "uncertain_action")
        pol1 = self.query(
            "SELECT mode, actor, reason FROM dokimasia.profile_action_policy "
            "WHERE mailbox = %s ORDER BY policy_id DESC LIMIT 1",
            (BOX,),
        )
        self.assertEqual(pol1, [("card_only", "system:profile-outbox", "uncertain_action")])

        # 2. UIDVALIDITY change pause via plain cursor (matches main._set_inbox_generation()).
        self.query("DELETE FROM dokimasia.profile_action_policy WHERE mailbox = %s", (BOX,))
        with closing(db("dokimasia_worker")) as conn:
            with conn, conn.cursor() as cur:
                profile_actions.worker_pause_mailbox(
                    cur, BOX, "uidvalidity_changed", fallback_actor="system:uidvalidity",
                )
        pol2 = self.query(
            "SELECT mode, actor, reason FROM dokimasia.profile_action_policy "
            "WHERE mailbox = %s ORDER BY policy_id DESC LIMIT 1",
            (BOX,),
        )
        self.assertEqual(pol2, [("card_only", "system:uidvalidity", "uidvalidity_changed")])

        # 3. Overlong reason is clamped to 120 characters.
        self.query("DELETE FROM dokimasia.profile_action_policy WHERE mailbox = %s", (BOX,))
        with closing(db("dokimasia_worker")) as conn:
            with conn, conn.cursor() as cur:
                profile_actions.worker_pause_mailbox(cur, BOX, "x" * 300)
        pol3 = self.query(
            "SELECT length(reason) FROM dokimasia.profile_action_policy "
            "WHERE mailbox = %s ORDER BY policy_id DESC LIMIT 1",
            (BOX,),
        )
        self.assertEqual(pol3, [(120,)])

    def test_decision_rls_and_expire_decisions_permissions_across_runtime_roles(self):
        # Clean up any leftover fixture rows for BOX so the test is self-contained.
        self.query("DELETE FROM dokimasia.decision_audit WHERE mailbox = %s", (BOX,))
        self.query("DELETE FROM dokimasia.decision WHERE mailbox = %s", (BOX,))
        self.query("DELETE FROM dokimasia.alerts WHERE mailbox = %s", (BOX,))

        alert_rows = self.query(
            "INSERT INTO dokimasia.alerts(created_at, kind, text, mailbox, decision_candidate) "
            "VALUES (1700000000, 'review', 'test-rls-alert', %s, true) RETURNING id",
            (BOX,),
        )
        alert_id = alert_rows[0][0]

        # Worker can INSERT, SELECT, and UPDATE dokimasia.decision under RLS.
        with closing(db("dokimasia_worker")) as conn:
            with conn, conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO dokimasia.decision("
                    "mailbox, kind, source_id, source_version, source_digest, alert_id, "
                    "source_folder, published_at, deadline"
                    ") VALUES ("
                    "%s, 'mail', 'rls-test-src', 1, 'digest', %s, 'INBOX', "
                    "now() - interval '2 hours', now() - interval '1 hour'"
                    ") RETURNING id",
                    (BOX, alert_id),
                )
                dec_id = cur.fetchone()[0]
                cur.execute("SELECT status FROM dokimasia.decision WHERE id = %s", (dec_id,))
                self.assertEqual(cur.fetchone(), ("open",))
                cur.execute(
                    "UPDATE dokimasia.decision SET suppress_push = true WHERE id = %s RETURNING suppress_push",
                    (dec_id,),
                )
                self.assertEqual(cur.fetchone(), (True,))

        # Monitor is denied raw dokimasia.decision access as well as all writes and expire_decisions().
        self._assert_denied("dokimasia_monitor", "SELECT id, status FROM dokimasia.decision WHERE id = %s", (dec_id,))
        self._assert_denied(
            "dokimasia_monitor",
            "INSERT INTO dokimasia.decision("
            "mailbox, kind, source_id, source_version, source_digest, alert_id, "
            "source_folder, published_at, deadline"
            ") VALUES (%s, 'mail', 'rls-mon-ins', 1, 'digest', %s, 'INBOX', "
            "now() - interval '2 hours', now() - interval '1 hour')",
            (BOX, alert_id),
        )
        self._assert_denied(
            "dokimasia_monitor",
            "UPDATE dokimasia.decision SET suppress_push = false WHERE id = %s",
            (dec_id,),
        )
        self._assert_denied(
            "dokimasia_monitor",
            "DELETE FROM dokimasia.decision WHERE id = %s",
            (dec_id,),
        )
        self._assert_denied("dokimasia_monitor", "SELECT dokimasia.expire_decisions()")
        self._assert_denied("dokimasia_worker", "SELECT dokimasia.expire_decisions()")

        # Ops can SELECT dokimasia.decision and expire via SECURITY DEFINER expire_decisions(),
        # while direct UPDATE/INSERT on dokimasia.decision is denied.
        self._assert_denied(
            "dokimasia_ops",
            "UPDATE dokimasia.decision SET suppress_push = false WHERE id = %s",
            (dec_id,),
        )
        with closing(db("dokimasia_ops")) as conn:
            with conn, conn.cursor() as cur:
                cur.execute("SELECT id, status FROM dokimasia.decision WHERE id = %s", (dec_id,))
                self.assertEqual(cur.fetchone(), (dec_id, "open"))
                cur.execute("SELECT dokimasia.expire_decisions()")
                expired_count = cur.fetchone()[0]
                self.assertGreaterEqual(expired_count, 1)
                cur.execute("SELECT status FROM dokimasia.decision WHERE id = %s", (dec_id,))
                self.assertEqual(cur.fetchone(), ("expired",))


if __name__ == "__main__":
    unittest.main()
