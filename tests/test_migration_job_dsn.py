"""Attested migration DSN handling, verified against libpq without opening a socket."""
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

from psycopg2.extensions import parse_dsn

from dokimasia import auto_update, migrate, service_env

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'dokimasia-deploy.py'
spec = importlib.util.spec_from_file_location('deploy_for_migration_dsn', SCRIPT)
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)


class MigrationJobDsnTests(unittest.TestCase):
    def test_remote_network_address_is_authoritative(self):
        for raw in (
            'postgresql:///sample?hostaddr=192.0.2.1&port=6000&password=a+b',
            'postgresql://localhost/sample?hostaddr=2001%3Adb8%3A%3A1',
            "hostaddr = '192.0.2.1' port=6000 dbname=sample",
            'host=127.0.0.1 hostaddr=2001:db8::1 dbname=sample',
            'postgresql://localhost/sample?host=db.example.test',
        ):
            with self.subTest(raw=raw):
                self.assertEqual(deploy._container_dsn_for_migrate(raw), raw)

    def test_local_rewrite_preserves_libpq_credentials_and_options(self):
        for raw in (
            'postgresql:///sample?hostaddr=127.0.0.1&password=a+b%2Bc%20d%26e%3Df',
            'postgres://name:p%40ss@%2Fvar%2Frun%2Fpostgresql/sample?application_name=a+b',
            'postgresql://localhost:5544/sample?password=x#y+z&options=-c%20statement_timeout%3D300',
            'postgres://[::1]/sample?host=localhost&port=5400&password=%2B+',
            "hostaddr=::1 user=test password='a+b \\'c' dbname=sample",
        ):
            with self.subTest(raw=raw):
                expected = parse_dsn(raw)
                expected.pop('hostaddr', None)
                expected.update(host='test-db', port='5432')
                actual = deploy._container_dsn_for_migrate(raw, pg_host='test-db')
                self.assertEqual(parse_dsn(actual), expected)

    def test_rejects_unresolved_or_ambiguous_endpoint_without_disclosing_secrets(self):
        for raw in (
            'postgres://localhost,db.example.test/sample?password=PRIVATE',
            'host=localhost,db.example.test password=PRIVATE',
            'hostaddr=127.0.0.1,192.0.2.1 password=PRIVATE',
            'service=sample password=PRIVATE',
            "host=localhost password='PRIVATE",
            'postgresql:///sample?hostaddr=invalid&password=PRIVATE',
            'postgresql:///sample?password=PRIVATE%XX',
            'dbname=sample\nPGPASSWORD=PRIVATE',
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError) as error:
                deploy._container_dsn_for_migrate(raw)
            self.assertNotIn('PRIVATE', str(error.exception))

    def test_rendered_environment_follows_migrate_precedence(self):
        primary = 'postgresql:///sample?hostaddr=192.0.2.2&password=a+b'
        alternate = 'hostaddr=192.0.2.3 dbname=sample'
        pg = {'PGPASSWORD': 'a+b', 'PGHOST': '::1', 'PGPORT': '5544'}
        for source, expected in (
            ({'DOKIMASIA_DSN': primary}, primary),
            ({'DOKIMASIA_PG_DSN': alternate}, alternate),
            ({'DOKIMASIA_DSN': primary, 'DOKIMASIA_PG_DSN': alternate, **pg}, primary),
            ({'DOKIMASIA_DSN': ' ', 'DOKIMASIA_PG_DSN': alternate, **pg}, alternate),
            (pg, 'postgresql://dokimasia:a%2Bb@[::1]:5544/dokimasia'),
        ):
            for parent in ({}, {'DOKIMASIA_DSN': 'host=stale', 'DOKIMASIA_PG_DSN': 'host=stale'}):
                with self.subTest(selected=expected, inherited=bool(parent)):
                    source = dict(source, DOKIMASIA_WORKER_PGPASSWORD='worker', UNRELATED='unused')
                    rendered = {'services': {'migrate': {'environment': source}}}
                    env = service_env.migration_job_environment(parent, rendered)
                    self.assertEqual(migrate.resolve_dsn(env=env, host_side=False), expected)
                    self.assertEqual(env['DOKIMASIA_WORKER_PGPASSWORD'], 'worker')
                    self.assertNotIn('UNRELATED', env)
                    self.assertNotIn('DOKIMASIA_PG_DSN', env)
                    self.assertNotIn('DOKIMASIA_WORKER_PGPASSWORD', parent)
        fallback = {'DOKIMASIA_PG_DSN': alternate}
        self.assertEqual(service_env.migration_job_environment(fallback, {}), fallback)


    def test_compose_uses_service_defaults_while_attested_jobs_rewrite_loopback(self):
        env = dict(PGUSER="owner", PGPASSWORD="fixture", PGHOST="postgres", PGDATABASE="app")
        rendered = {"services": {"migrate": {"environment": env}}}
        env["DOKIMASIA_DSN"] = "dbname=app"
        check = auto_update.project_migration_credentials
        self.assertEqual(check(rendered, attested=False), ("owner", "app", "fixture"))
        env["DOKIMASIA_DSN"] = "host=localhost port=5544 user=owner password=fixture dbname=app"
        with self.assertRaises(ValueError):
            check(rendered, attested=False)
        self.assertEqual(check(rendered, attested=True), ("owner", "app", "fixture"))
        env["PGHOSTADDR"] = "192.0.2.1"
        env["DOKIMASIA_DSN"] = "dbname=app"
        with self.assertRaises(ValueError):
            check(rendered, attested=False)

    def test_discovery_refuses_ambiguous_projects_and_prefers_worker_over_portal(self):
        for result in ("", "pg1\npg2\n"):
            with mock.patch.object(deploy.d, "command", return_value=result) as command:
                with self.assertRaises(ValueError):
                    deploy._discover_postgres_target()
                command.assert_called_once()
        info = ('[{"Config":{"Labels":{"com.docker.compose.service":"postgres"}},'
                '"NetworkSettings":{"Networks":{"app_db_portal_net":{},"app_db_worker_net":{}}}}]')
        with mock.patch.object(deploy.d, "command", side_effect=["pg1", info]):
            self.assertEqual(deploy._discover_postgres_target(), ("app_db_worker_net", "postgres"))
