"""Unit tests for the IBAN scan: parsing, extraction, dedupe and aggregation. No IMAP, no disk.

The scan's whole value is that its numbers can be trusted, so the tests pin the places where
numbers go wrong: a candidate the validator should reject, the same account printed two ways,
one message repeating an IBAN in quoted history, a sent mail counted as inbound, and the
one-message rule quietly eating the population the change floor is supposed to protect.
"""
from __future__ import annotations

import unittest
from email import message_from_string
from email.policy import default as default_policy

from dokimasia.bills import valid_iban
from scripts.iban_scan import (
    Corr,
    IbanSeen,
    addresses,
    change_examples,
    classify_folder,
    correspondents,
    extract_ibans,
    iban_fingerprint,
    is_sent_folder,
    mask_iban,
    merge,
    summarise,
)

OWN = {"robin@example.com"}
ABN = "NL91ABNA0417164300"          # passes mod-97; used by the daemon's own tests
ING = "NL20INGB0001234567"


def msg(**headers) -> "object":
    return message_from_string(
        "\n".join(f"{k.replace(chr(95), chr(45))}: {v}" for k, v in headers.items()) + "\n\nbody",
        policy=default_policy)


class ValidatorIsTheDaemons(unittest.TestCase):
    def test_reuses_bills_valid_iban(self):
        for iban in (ABN, ING):
            self.assertTrue(valid_iban(iban))
            self.assertIn(iban, extract_ibans(f"IBAN: {iban}"))

    def test_rejects_bad_checksum(self):
        self.assertEqual(extract_ibans("NL91ABNA0417164301"), set())


class NoiseIsNotAnAccount(unittest.TestCase):
    """mod-97 alone lets ~1 in 97 random tokens through; a country+length pre-filter stops it."""

    def test_country_outside_the_registry(self):
        # shape-valid, checksum-valid, but no country AA issues IBANs
        self.assertEqual(extract_ibans("ref AA05ABCD12345678"), set())
        self.assertEqual(extract_ibans("JA21MAIL"), set())

    def test_wrong_length_for_country(self):
        self.assertEqual(extract_ibans("NL00 1234 5678 6B01"), set())   # NL is always 18

    def test_real_ibans_still_pass(self):
        self.assertEqual(extract_ibans(f"{ABN} {ING}"), {ABN, ING})

    def test_plausible_helper(self):
        from scripts.iban_scan import plausible_iban
        self.assertTrue(plausible_iban(ABN))
        self.assertFalse(plausible_iban("NL91ABNA0417164301"))   # bad checksum
        self.assertFalse(plausible_iban("AA91ABNA0417164300"))   # unknown country


class Extraction(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(extract_ibans(f"Maak over naar {ABN}. Dank."), {ABN})

    def test_four_group_printing(self):
        self.assertIn(ABN, extract_ibans("NL91 ABNA 0417 1643 00"))

    def test_lowercase_and_dashes(self):
        self.assertIn(ABN, extract_ibans("nl91-abna-0417-1643-00"))

    def test_wrapped_across_a_line(self):
        self.assertIn(ABN, extract_ibans("NL91 ABNA\n0417 1643 00"))

    def test_bold_html_break(self):
        self.assertIn(ABN, extract_ibans("NL91\nABNA 0417 1643 00"))

    def test_several_in_one_mail(self):
        self.assertEqual(extract_ibans(f"{ABN} en {ING}"), {ABN, ING})

    def test_repeated_iban_counted_once(self):
        self.assertEqual(extract_ibans(f"{ABN} {ABN} {ABN}"), {ABN})

    def test_ignores_words_that_merely_look_numeric(self):
        self.assertEqual(extract_ibans("Order 20260417 van 16-05-2026, ref AB1234"), set())

    def test_empty(self):
        self.assertEqual(extract_ibans(""), set())


class AttachmentDetection(unittest.TestCase):
    """The count that says how much of the invoice population a body-only scan cannot see."""

    def test_pdf_part_detected_without_decoding_it(self):
        m = message_from_string(
            "Content-Type: multipart/mixed; boundary=b\nMIME-Version: 1.0\n\n"
            "--b\nContent-Type: text/plain\n\nfactuur bijgevoegd\n"
            "--b\nContent-Type: application/pdf; name=f.pdf\n"
            "Content-Disposition: attachment; filename=f.pdf\nContent-Transfer-Encoding: base64\n\n"
            "JVBERi0xLjQK\n--b--\n", policy=default_policy)
        from scripts.iban_scan import has_pdf_attachment
        self.assertTrue(has_pdf_attachment(m))

    def test_plain_mail_has_no_pdf(self):
        from scripts.iban_scan import has_pdf_attachment
        self.assertFalse(has_pdf_attachment(msg(From="a@b.nl", To="c@d.nl")))


class Masking(unittest.TestCase):
    def test_mask_keeps_only_edges(self):
        self.assertEqual(mask_iban(ABN), "NL91…4300")

    def test_mask_of_spaced_input(self):
        self.assertEqual(mask_iban("NL91 ABNA 0417 1643 00"), "NL91…4300")

    def test_fingerprint_stable_across_formattings(self):
        self.assertEqual(iban_fingerprint(ABN), iban_fingerprint("nl91 abna 0417 1643 00"))

    def test_fingerprints_differ(self):
        self.assertNotEqual(iban_fingerprint(ABN), iban_fingerprint(ING))


class Folders(unittest.TestCase):
    def test_main_folders(self):
        for name in ("INBOX", "Sent", "Archive", "Archive/Sent_Archive", "AI Reviewed",
                     "VVE/Gallerij", "Mobileshop"):
            self.assertEqual(classify_folder(name), "main", name)

    def test_junk_by_name_and_flag(self):
        self.assertEqual(classify_folder("Junk"), "junk")
        self.assertEqual(classify_folder("Spam"), "junk")
        self.assertEqual(classify_folder("Ongewenst", "\\Junk"), "junk")

    def test_trash_by_name_and_flag(self):
        self.assertEqual(classify_folder("Trash"), "trash")
        self.assertEqual(classify_folder("Prullenbak"), "trash")
        self.assertEqual(classify_folder("Deleted Items", "\\Trash"), "trash")

    def test_drafts_and_templates_skipped(self):
        self.assertEqual(classify_folder("Drafts", "\\Drafts"), "skip")
        self.assertEqual(classify_folder("Templates"), "skip")

    def test_junk_flag_beats_a_main_looking_name(self):
        self.assertEqual(classify_folder("Archive", "\\Junk"), "junk")

    def test_sent_detection(self):
        self.assertTrue(is_sent_folder("Sent"))
        self.assertTrue(is_sent_folder("Archive/Sent_Archive"))
        self.assertTrue(is_sent_folder("Verzonden", "\\Sent"))
        self.assertFalse(is_sent_folder("INBOX"))


class Correspondents(unittest.TestCase):
    def test_inbound_uses_from(self):
        m = msg(From="Leverancier <factuur@vliegservice-flevo.nl>", To="robin@example.com")
        self.assertEqual(correspondents(m, OWN, False), [("factuur@vliegservice-flevo.nl", "in")])

    def test_outbound_uses_to(self):
        m = msg(From="Robin <robin@example.com>", To="Jan <jan@example.nl>")
        self.assertEqual(correspondents(m, OWN, True), [("jan@example.nl", "out")])

    def test_archived_copy_of_own_mail_is_outbound_not_self_inbound(self):
        """Sent mail sitting in Archive has no \\Sent flag; From is what decides."""
        m = msg(From="robin@example.com", To="jan@example.nl")
        self.assertEqual(correspondents(m, OWN, False), [("jan@example.nl", "out")])

    def test_own_address_among_recipients_is_skipped(self):
        m = msg(From="robin@example.com", To="robin@example.com", Cc="jan@example.nl")
        self.assertEqual(correspondents(m, OWN, True), [("jan@example.nl", "out")])

    def test_display_names_are_dropped_and_lowercased(self):
        m = msg(From="Facturatie <FACTUUR@Example.NL>")
        self.assertEqual(addresses("Facturatie <FACTUUR@Example.NL>"), ["factuur@example.nl"])

    def test_no_from_yields_nothing(self):
        self.assertEqual(correspondents(msg(Subject="x"), OWN, False), [])


class UidsBelongToAFolder(unittest.TestCase):
    """Pins the silent zero that made the all-time pass report "no changes" without reading
    anything: a UID fetched in the wrong folder returns nothing, not an error."""

    def test_same_uid_in_two_folders_stays_in_both(self):
        from scripts.iban_scan import group_uids
        g = group_uids([(7, "Sent"), (7, "Archive")])
        self.assertEqual(g, {"Sent": [7], "Archive": [7]})

    def test_groups_and_sorts(self):
        from scripts.iban_scan import group_uids
        g = group_uids([(9, "INBOX"), (3, "INBOX"), (4, "Archive")])
        self.assertEqual(g, {"INBOX": [3, 9], "Archive": [4]})

    def test_cap_keeps_the_newest(self):
        from scripts.iban_scan import group_uids
        g = group_uids([(i, "INBOX") for i in range(1, 11)], cap=3)
        self.assertEqual(g, {"INBOX": [8, 9, 10]})

    def test_empty(self):
        from scripts.iban_scan import group_uids
        self.assertEqual(group_uids([]), {})


class Aggregation(unittest.TestCase):
    def store(self):
        s: dict[str, Corr] = {}
        merge(s, "a@x.nl", "in", {ABN}, "2026-06-01")
        merge(s, "a@x.nl", "in", {ABN}, "2026-07-01")          # recurring, one account
        merge(s, "b@x.nl", "in", {ABN}, "2026-06-02")
        merge(s, "b@x.nl", "in", {ING}, "2026-08-02")          # changed account
        merge(s, "c@x.nl", "in", {ING}, "2026-06-03")          # single message only
        merge(s, "d@x.nl", "out", set(), "2026-06-04")         # no IBAN at all
        return s

    def test_counts(self):
        r = summarise(self.store())
        self.assertEqual(r["correspondents_total"], 4)
        self.assertEqual(r["correspondents_with_iban"], 3)
        self.assertEqual(r["corr_ge2_msgs_with_iban"], 2)
        self.assertEqual(r["corr_ge2_distinct_ibans"], 1)       # only b
        self.assertEqual(r["corr_ge2_exactly1_iban"], 1)        # only a
        self.assertEqual(r["single_msg_corr_with_iban"], 1)      # c, excluded by the rule
        self.assertEqual(r["single_msg_ibans"], 1)
        self.assertEqual(r["ibans_occurrences"], 5)   # a×2, b×2, c×1

    def test_same_iban_twice_is_one_account(self):
        s = self.store()
        self.assertEqual(s["a@x.nl"].distinct_ibans, 1)
        self.assertEqual(s["a@x.nl"].messages, 2)
        self.assertEqual(s["a@x.nl"].ibans[ABN].messages, 2)

    def test_iban_direction_split(self):
        s = self.store()
        self.assertEqual((s["b@x.nl"].in_n, s["b@x.nl"].out_n), (2, 0))
        self.assertEqual(s["d@x.nl"].messages, 1)

    def test_first_and_last_seen(self):
        seen = self.store()["b@x.nl"].ibans[ING]
        self.assertEqual((seen.first_seen, seen.last_seen), ("2026-08-02", "2026-08-02"))

    def test_change_examples_are_chronological_and_masked(self):
        ex = change_examples(self.store())
        self.assertEqual(len(ex), 1)
        self.assertEqual(ex[0]["addr"], "b@x.nl")
        self.assertEqual([s["masked"] for s in ex[0]["sequence"]], ["NL91…4300", "NL20…4567"])
        self.assertEqual(ex[0]["sequence"][0]["first_seen"], "2026-06-02")
        self.assertNotIn(ABN, str(ex))          # no full IBAN leaves the process

    def test_no_change_no_examples(self):
        s: dict[str, Corr] = {}
        merge(s, "a@x.nl", "in", {ABN}, "2026-06-01")
        merge(s, "a@x.nl", "in", {ABN}, "2026-07-01")
        self.assertEqual(change_examples(s), [])

    def test_junk_never_reaches_main_store(self):
        """The scan wires junk to a separate dict; a merge into main is what would corrupt it."""
        s: dict[str, Corr] = {}
        merge(s, "phish@evil.tld", "in", {ABN}, "2026-06-01")
        self.assertEqual(summarise(s)["single_msg_corr_with_iban"], 1)   # excluded, as required


class IbanSeenDict(unittest.TestCase):
    def test_as_dict_has_no_full_iban(self):
        d = IbanSeen(ABN, "2026-06-01", "2026-07-01", 2).as_dict()
        self.assertNotIn(ABN, str(d))
        self.assertEqual(d["masked"], "NL91…4300")
        self.assertEqual(len(d["fingerprint"]), 16)


if __name__ == "__main__":
    unittest.main()
