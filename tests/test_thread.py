"""Thread memory: a mail cannot talk its way back into the inbox one reply at a time.

Real case, 2 Nov 2026 — three mails from contact@example.org, three minutes apart:

    VISASQ/COLEMAN | Invitation to Consult      review  0.70  → flagged
    RE: VISASQ/COLEMAN                          safe    0.86  → stayed in INBOX
    RE: RE: VISASQ/COLEMAN                      review  0.60  → flagged

The middle one reads like an ongoing conversation, so the model relaxed. Each mail is judged in
isolation, with no memory that its own thread had already been questioned.
"""
import email
import os
import tempfile
import time
import unittest

from dokimasia import features, signals
from tests._fake_store import Store

SENDER = "Alex Example <contact@example.org>"
SUBJECT = "VISASQ/COLEMAN | Invitation to Consult"


def mail(*, subject=SUBJECT, sender=SENDER, refs="", inreply="", message_id="<new@example.org>"):
    head = (f"From: {sender}\nSubject: {subject}\nMessage-ID: {message_id}\n"
            f"Date: Mon, 2 Nov 2026 21:02:00 +0100\nMIME-Version: 1.0\n"
            f"Content-Type: text/plain; charset=utf-8\n")
    if refs:
        head += f"References: {refs}\n"
    if inreply:
        head += f"In-Reply-To: {inreply}\n"
    return email.message_from_bytes((head + "\nHello\n").encode())


class ThreadRefsTest(unittest.TestCase):
    def test_references_and_in_reply_to_are_collected_in_order(self):
        m = mail(refs="<a@x.com> <b@x.com>", inreply="<c@x.com>")
        self.assertEqual(features.thread_refs(m), ["<a@x.com>", "<b@x.com>", "<c@x.com>"])

    def test_only_the_nearest_ancestors_are_kept(self):
        long_chain = " ".join(f"<m{i}@x.com>" for i in range(40))
        self.assertEqual(len(features.thread_refs(mail(refs=long_chain))), 10)

    def test_a_mail_without_thread_headers_yields_nothing(self):
        self.assertEqual(features.thread_refs(mail()), [])

    def test_reply_prefixes_do_not_change_the_subject_key(self):
        for variant in ("RE: " + SUBJECT, "Re: Re: " + SUBJECT, "AW: " + SUBJECT,
                        "FWD: " + SUBJECT, "RE[2]: " + SUBJECT, "  re :" + SUBJECT):
            self.assertEqual(features.subject_key(variant), features.subject_key(SUBJECT), variant)

    def test_whitespace_and_case_are_normalised(self):
        self.assertEqual(features.subject_key("  visasq/coleman   |  invitation "),
                         "visasq/coleman | invitation")


class ThreadLookupTest(unittest.TestCase):
    """Store.thread_level(): the strongest verdict already recorded for this conversation."""

    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.store = Store(self.path)
        self.store.mailbox = "robin@example.com"
        self.store.set_uidvalidity("robin@example.com", 1)
        self.record(1, "<first@example.org>", "review")

    def tearDown(self):
        self.store.close()
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(self.path + suffix)
            except FileNotFoundError:
                pass

    def record(self, uid, message_id, verdict, *, from_addr="contact@example.org",
               subject=SUBJECT, first_seen=None):
        self.store.mark_seen("robin@example.com", uid, message_id, status="classified",
                             from_addr=from_addr, from_domain="example.org",
                             subject=subject, verdict=verdict, confidence=0.7)
        if first_seen is not None:
            self.store.db.execute("UPDATE mail SET first_seen=? WHERE message_id=?",
                                  (first_seen, message_id))

    def test_a_reply_is_recognised_by_its_references(self):
        self.assertEqual(self.store.thread_level(["<first@example.org>"], "", ""), 1)

    def test_an_unknown_thread_is_zero(self):
        self.assertEqual(self.store.thread_level(["<never@seen.com>"], "", ""), 0)

    def test_a_safe_ancestor_teaches_nothing(self):
        self.record(2, "<safe@x.com>", "safe", from_addr="other@x.com")
        self.assertEqual(self.store.thread_level(["<safe@x.com>"], "", ""), 0)

    def test_subject_and_sender_match_when_the_headers_are_missing(self):
        key = features.subject_key("RE: RE: " + SUBJECT)
        self.assertEqual(self.store.thread_level([], key, "contact@example.org", is_reply=True), 1)
        # Non-reply periodic mail with identical subject must NOT inherit soft review
        self.assertEqual(self.store.thread_level([], key, "contact@example.org", is_reply=False), 0)

    def test_the_same_subject_from_another_sender_does_not_match(self):
        key = features.subject_key(SUBJECT)
        self.assertEqual(self.store.thread_level([], key, "someone@else.com", is_reply=True), 0)

    def test_a_thread_older_than_the_window_is_ignored(self):
        self.record(3, "<old@x.com>", "phishing", first_seen=time.time() - 40 * 86400)
        self.assertEqual(self.store.thread_level(["<old@x.com>"], "", ""), 3,
                         "message-id matches are exact and unconditional")
        key = features.subject_key(SUBJECT)
        old = time.time() - 40 * 86400
        self.store.db.execute("UPDATE mail SET first_seen=? WHERE from_addr=?",
                              (old, "contact@example.org"))
        self.assertEqual(self.store.thread_level([], key, "contact@example.org", is_reply=True), 0,
                         "the subject fallback is time-bounded; a monthly invoice is not a thread")

    def test_the_strongest_verdict_wins(self):
        self.record(4, "<phish@x.com>", "phishing", from_addr="a@b.com")
        self.record(5, "<soft@x.com>", "review", from_addr="a@b.com")
        self.assertEqual(self.store.thread_level(["<phish@x.com>", "<soft@x.com>"], "", ""), 3)

    def test_a_mail_never_inherits_a_floor_from_itself(self):
        """One CBR exam result, re-delivered: same Message-ID, new UID, flagged by its own history."""
        self.record(6, "<again@x.com>", "review", from_addr="again@x.com", subject="Resultaat")
        self.assertEqual(self.store.thread_level([], features.subject_key("Resultaat"),
                                                 "again@x.com", is_reply=True), 1,
                         "without the exclusion the duplicate matches itself")
        self.assertEqual(self.store.thread_level([], features.subject_key("Resultaat"),
                                                 "again@x.com",
                                                 exclude_message_id="<again@x.com>", is_reply=True), 0)
        self.assertEqual(self.store.thread_level(["<again@x.com>"], "", "",
                                                 exclude_message_id="<again@x.com>"), 0)

    def test_the_exclusion_does_not_blind_the_thread(self):
        """An ancestor with another Message-ID must still lift the floor."""
        self.assertTrue(self.store.thread_level(["<first@example.org>"], "", "",
                                               exclude_message_id="<reply@example.org>"))


class JudgedStatusTest(unittest.TestCase):
    """Dedupe across UIDs: a mail the human put back is not judged (or moved) again."""

    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.store = Store(self.path)
        self.store.mailbox = "robin@example.com"
        self.store.set_uidvalidity("robin@example.com", 1)

    def tearDown(self):
        self.store.close()
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(self.path + suffix)
            except FileNotFoundError:
                pass

    def test_unknown_message_id_is_none(self):
        self.assertIsNone(self.store.judged_status("<never@seen.com>"))
        self.assertIsNone(self.store.judged_status(""))

    def test_a_classified_mail_is_recognised_across_uids(self):
        self.store.mark_seen("robin@example.com", 21, "<cbr@x.com>", status="classified",
                             verdict="review")
        self.store.mark_seen("robin@example.com", 22, "<cbr@x.com>", status="duplicate",
                             verdict="duplicate")
        self.assertEqual(self.store.judged_status("<cbr@x.com>"), "duplicate")

    def test_a_failed_judgement_is_retried(self):
        self.store.mark_seen("robin@example.com", 30, "<flaky@x.com>", status="error",
                             error="ClassifierError")
        self.assertIsNone(self.store.judged_status("<flaky@x.com>"),
                          "an error row must not silence the retry")


class ThreadFloorTest(unittest.TestCase):
    def test_a_reply_in_a_flagged_thread_floors_at_review(self):
        out = signals.rule_signals(mail(), brands=(), brand_domains=(),
                                   history_hits=9, sent_to=9, thread_level=1)
        self.assertEqual(out["floor"], "review")
        self.assertTrue(any("thread" in h for h in out["hits"]))

    def test_a_phishing_thread_never_floors_at_phishing(self):
        """Inheritance must not be able to send a mail to Junk on its own — only evidence may."""
        out = signals.rule_signals(mail(), brands=(), brand_domains=(),
                                   history_hits=9, sent_to=9, thread_level=3)
        self.assertEqual(out["floor"], "suspicious")
        self.assertFalse(out["hard"])

    def test_an_unknown_thread_changes_nothing(self):
        out = signals.rule_signals(mail(), brands=(), brand_domains=(),
                                   history_hits=9, sent_to=9, thread_level=0)
        self.assertEqual(out["floor"], "safe")


if __name__ == "__main__":
    unittest.main()
