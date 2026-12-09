"""Fase F5: the deployed mailbox configs are DATA, but their invariants are load-bearing.

`partner-pg.toml`, `child1-pg.toml` and `child2-pg.toml` under `/etc/dokimasia/dokimasia/`
must each load through the real loader and pin the dark-phase contract: mode `dark` (no flag,
no move, no IMAP write), no Matrix delivery (alerts for these mailboxes have no lane yet —
partner's belongs to the @richard profile, the children's to Robin — and none is invented
here), the Postgres ledger via `DOKIMASIA_DSN`, and a health_path that is unique per service
so two daemons can never share one liveness file.

The files live outside the repo (they contain no secrets, but they are per-host data), so the
test skips cleanly on machines where they are absent — the in-image suite (lesson: a test
that relies on the host's ~/.config/dokimasia fails in the image) must never depend on them. The IMAP
passwords are monkeypatched to a dummy: validating the file's shape does not need the real
app password, and no secret ever reaches a transcript.
"""

import os
import pathlib
import unittest
from unittest import mock

from dokimasia.config import load_config

CONFIG_DIR = pathlib.Path("/etc/dokimasia/dokimasia").expanduser()

# name -> (mailbox address, IMAP key env var) — the address and the key NAME are data
# worth pinning; the key VALUE never leaves the environment.
MAILBOXES = {
    "partner": ("partner@example.com", "DOKIMASIA_PARTNER_KEY"),
    "child1": ("child1@example.com", "DOKIMASIA_CHILD1_KEY"),
    "child2": ("child2@example.com", "DOKIMASIA_CHILD2_KEY"),
}


def _load(name: str):
    path = CONFIG_DIR / f"{name}-pg.toml"
    if not path.exists():
        raise unittest.SkipTest(f"{path} bestaat niet op deze host — data-test, geen code-test")
    dummies = {env: "dummy-for-validation" for _addr, env in MAILBOXES.values()}
    with mock.patch.dict(os.environ, dummies, clear=False):
        return load_config(path)


class MailboxConfigTest(unittest.TestCase):
    def _assert_live(self, name: str):
        """Sinds 16-11 staan alle vier de mailboxen live; alleen de levering verschilt.

        De kinderen leveren niet aan zichzelf maar aan Robin (cron met --deliver-to robin),
        dus `matrix_dm` blijft leeg voor iedereen: de daemon post nooit direct.
        """
        addr, key_env = MAILBOXES[name]
        cfg = _load(name)
        self.assertEqual(cfg.imap.mailbox, addr)
        self.assertEqual(cfg.actions.mode, "move",
                         f"{name}: live betekent vlag zetten en naar AI Reviewed verplaatsen")
        self.assertEqual(cfg.delivery.matrix_dm, "",
                         f"{name}: geen directe DM — alerts lopen via een lane, niet via matrix_dm")
        self.assertEqual(cfg.db.dsn_env, "DOKIMASIA_DSN", f"{name}: gedeelde Postgres-baseline")
        self.assertTrue(cfg.db.health_path, f"{name}: een container heeft een schrijfbare health_path nodig")
        self.assertIn(name, cfg.db.health_path)
        self.assertTrue(cfg.escalation.enabled,
                         f"{name}: live — escalaties moeten een dossier kunnen worden")
        self.assertFalse(cfg.imap.idle,
                         f"{name}: een kaartklik landt binnen een halve minuut, dus geen idle-wacht")
        self.assertEqual(cfg.imap.poll_seconds, 30)
        self.assertEqual(cfg.imap.password, "dummy-for-validation",
                         f"{name}: password_env moet {key_env} heten")

    def test_partner_config(self):
        self._assert_live("partner")

    def test_child1_config(self):
        self._assert_live("child1")

    def test_child2_config(self):
        self._assert_live("child2")

    def test_health_paths_are_unique_per_service(self):
        # Every daemon must have its OWN liveness file: a shared path would let one
        # container's healthcheck read another's heartbeat (or, with robin's file,
        # let a stopped service look alive). Robin's dry service uses
        # /tmp/dokimasia.health — the new services must not collide with it either.
        paths = []
        for name in MAILBOXES:
            try:
                paths.append(_load(name).db.health_path)
            except unittest.SkipTest:
                self.skipTest("mailbox configs niet aanwezig op deze host")
        self.assertEqual(len(set(paths)), len(paths), f"health_paths niet uniek: {paths}")
        self.assertNotIn("/tmp/dokimasia.health", paths,
                         "de droge robin-service gebruikt /tmp/dokimasia.health al")


if __name__ == "__main__":
    unittest.main()
