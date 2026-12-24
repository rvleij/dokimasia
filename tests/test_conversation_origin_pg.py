"""Unit & disposable-PG integration tests for PR 2.1:
Conversation origin provenance, Turn-1 pinning on long threads, and single-cold-thread maturity cap.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest

from dokimasia import classify, conversation as conv, features, imap_context, investigator, policy
from tests.test_decisions_pg import DecisionFixture, SOCKET


def _make_raw_mail(
    *,
    from_addr: str = "stranger@gmail.com",
    to_addrs: str = "user@mailbox.example",
    subject: str = "Nice meeting you at the trade fair",
    date: str = "Mon, 01 Dec 2025 10:00:00 +0000",
    message_id: str = "<m1@gmail.com>",
    in_reply_to: str = "",
    references: str = "",
    body_plain: str = "Hello!",
) -> bytes:
    lines = [
        f"From: {from_addr}",
        f"To: {to_addrs}",
        f"Subject: {subject}",
        f"Date: {date}",
        f"Message-ID: {message_id}",
    ]
    if in_reply_to:
        lines.append(f"In-Reply-To: {in_reply_to}")
    if references:
        lines.append(f"References: {references}")
    lines += [
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "",
        body_plain,
    ]
    return "\r\n".join(lines).encode("utf-8")


class _StubIMAPConn:
    def __init__(self, folders: dict[str, dict[int, bytes]]):
        self.folders = folders
        self.selected = "INBOX"
        self.is_readonly = False

    def select(self, folder: str, readonly: bool = False):
        clean = folder.strip('"')
        if clean not in self.folders:
            return "NO", [b"no such folder"]
        self.selected = clean
        self.is_readonly = readonly
        return "OK", [str(len(self.folders[clean])).encode()]

    def uid(self, cmd: str, *args):
        cur = self.folders.get(self.selected, {})
        if cmd.upper() == "SEARCH":
            joined = " ".join(str(a) for a in args)
            if "HEADER Message-ID" in joined:
                target = str(args[-1]).strip('"').lower()
                hits = []
                for uid, raw in sorted(cur.items()):
                    msg = features.parse_message(raw)
                    mid = str(msg.get("Message-ID") or "").strip().lower()
                    if target in mid:
                        hits.append(str(uid))
                return "OK", [" ".join(hits).encode()]
            return "OK", [b""]
        if cmd.upper() == "FETCH":
            uid = int(args[0])
            raw = cur.get(uid)
            if raw is None:
                return "NO", []
            return "OK", [(b"1 (BODY[] {0})", raw), b")"]
        return "NO", []


class _StubBox:
    def __init__(self, conn: _StubIMAPConn, selected: str = "INBOX"):
        self.conn = conn
        self.selected = selected

    def select(self, folder: str, readonly: bool = False):
        typ, data = self.conn.select(folder, readonly=readonly)
        if typ == "OK":
            self.selected = folder.strip('"')
        return typ, data

    def fetch_raw(self, uid: int, max_bytes: int | None = None) -> bytes:
        cur = self.conn.folders.get(self.selected, {})
        return cur[int(uid)]


class TurnOnePinningAndSolicitationTests(unittest.TestCase):
    def test_pin_root_refs_keeps_first_and_newest_without_duplicates(self):
        refs = [f"<t{i}@example.org>" for i in range(1, 15)]
        pinned6 = imap_context._pin_root_refs(refs, max_refs=6)
        self.assertEqual(
            pinned6,
            ["<t1@example.org>", "<t10@example.org>", "<t11@example.org>",
             "<t12@example.org>", "<t13@example.org>", "<t14@example.org>"],
        )
        pinned12 = imap_context._pin_root_refs(refs, max_refs=12)
        self.assertEqual(len(pinned12), 12)
        self.assertEqual(pinned12[0], "<t1@example.org>")
        self.assertEqual(pinned12[-1], "<t14@example.org>")

    def test_fetch_thread_context_pins_turn1_on_eight_turn_grooming_thread(self):
        # 7 prior turns (Turn 1 cold inbound + 6 alternating turns); current message is Turn 8.
        inbox: dict[int, bytes] = {}
        sent: dict[int, bytes] = {}
        refs: list[str] = []
        for idx in range(1, 8):
            mid = f"<turn-{idx}@thread.example>"
            is_user = (idx % 2 == 0)
            date_str = f"Mon, {idx:02d} Dec 2025 10:00:00 +0000"
            raw = _make_raw_mail(
                from_addr="user@mailbox.example" if is_user else "stranger@gmail.com",
                to_addrs="stranger@gmail.com" if is_user else "user@mailbox.example",
                date=date_str,
                message_id=mid,
                in_reply_to=refs[-1] if refs else "",
                references=" ".join(refs),
                body_plain=(
                    "Hi, I met you at the Hanover trade fair last week!"
                    if idx == 1 else f"Benign follow-up turn {idx}."
                ),
            )
            if is_user:
                sent[idx] = raw
            else:
                inbox[idx] = raw
            refs.append(mid)

        conn = _StubIMAPConn({"INBOX": inbox, "Archive": {}, "Sent": sent})
        box = _StubBox(conn)
        items = imap_context.fetch_thread_context(
            box,
            refs=refs,
            subject_key_text="nice meeting you at the trade fair",
            exclude_mid="<turn-8@thread.example>",
            own_mailbox="user@mailbox.example",
            max_messages=5,
        )
        mids = [m["message_id"] for m in items]
        self.assertEqual(len(mids), 5)
        # Turn 1 MUST stay pinned at index 0 alongside the 4 newest turns (4, 5, 6, 7)!
        self.assertEqual(mids[0], "<turn-1@thread.example>")
        self.assertTrue(items[0].get("is_thread_origin"))
        self.assertIn("Hanover trade fair", items[0]["excerpt"])
        self.assertEqual(mids[-1], "<turn-7@thread.example>")

    def test_fetch_thread_context_pins_root_mid_despite_forged_future_date(self):
        # Attacker forges a future Date on Turn 1 (refs[0]) so naive Date sorting would drop or misplace it.
        inbox: dict[int, bytes] = {}
        refs: list[str] = []
        for idx in range(1, 8):
            mid = f"<forged-{idx}@thread.example>"
            date_str = (
                "Sun, 20 Dec 2025 10:00:00 +0000"
                if idx == 1 else f"Mon, {idx:02d} Dec 2025 10:00:00 +0000"
            )
            inbox[idx] = _make_raw_mail(
                from_addr="stranger@gmail.com",
                to_addrs="user@mailbox.example",
                date=date_str,
                message_id=mid,
                in_reply_to=refs[-1] if refs else "",
                references=" ".join(refs),
                body_plain="Original cold pretext turn 1" if idx == 1 else f"Later turn {idx}",
            )
            refs.append(mid)

        conn = _StubIMAPConn({"INBOX": inbox, "Archive": {}, "Sent": {}})
        box = _StubBox(conn)
        items = imap_context.fetch_thread_context(
            box,
            refs=refs,
            subject_key_text="nice meeting you at the trade fair",
            exclude_mid="<forged-8@thread.example>",
            own_mailbox="user@mailbox.example",
            max_messages=5,
        )
        mids = [m["message_id"] for m in items]
        self.assertEqual(len(mids), 5)
        self.assertEqual(mids[0], "<forged-1@thread.example>")
        self.assertTrue(items[0].get("is_thread_origin"))
        self.assertIn("Original cold pretext", items[0]["excerpt"])

    def test_cold_inbound_user_reply_is_not_sent_solicitation_proof(self):
        # Turn 1: cold inbound from stranger. Turn 2: user replies. Turn 3: attacker pivots.
        turn1 = _make_raw_mail(
            from_addr="stranger@gmail.com",
            to_addrs="user@mailbox.example",
            date="Mon, 01 Dec 2025 09:00:00 +0000",
            message_id="<cold-1@gmail.com>",
            body_plain="Hi, I met you at the fair!",
        )
        turn2_reply = _make_raw_mail(
            from_addr="user@mailbox.example",
            to_addrs="stranger@gmail.com",
            date="Mon, 01 Dec 2025 11:00:00 +0000",
            message_id="<user-reply-2@mailbox.example>",
            in_reply_to="<cold-1@gmail.com>",
            references="<cold-1@gmail.com>",
            body_plain="Hi, nice meeting you, which booth?",
        )
        conn = _StubIMAPConn({"INBOX": {1: turn1}, "Archive": {}, "Sent": {2: turn2_reply}})
        box = _StubBox(conn)
        turn3_pivot = features.parse_message(_make_raw_mail(
            from_addr="stranger@gmail.com",
            to_addrs="user@mailbox.example",
            date="Tue, 02 Dec 2025 09:00:00 +0000",
            message_id="<pivot-3@gmail.com>",
            in_reply_to="<user-reply-2@mailbox.example>",
            references="<cold-1@gmail.com> <user-reply-2@mailbox.example>",
            body_plain="By the way I can help improve your CV, I know a specialist.",
        ))
        res = imap_context.gather_doubt_context(
            box,
            msg=turn3_pivot,
            facts=features.sender_facts(turn3_pivot),
            refs=features.thread_refs(turn3_pivot),
            subject_key_text="nice meeting you at the trade fair",
            exclude_mid="<pivot-3@gmail.com>",
            own_mailbox="user@mailbox.example",
        )
        proof = res["sent_solicitation_proof"]
        self.assertFalse(proof["verified"])
        self.assertFalse(proof["user_initiated_thread"])
        self.assertTrue(proof["user_replied_in_thread"])
        self.assertEqual(proof["reply_message_id"], "<user-reply-2@mailbox.example>")
        self.assertIn("[THREAD_ORIGIN / TURN 1]", res["prompt_block"])
        self.assertIn("NEE", res["prompt_block"])

        # Even if attacker strips References to only the user's Sent reply, Sent copy's
        # own in_reply_to=<cold-1> STILL blocks solicitation proof!
        res_stripped = imap_context.gather_doubt_context(
            box,
            msg=turn3_pivot,
            facts=features.sender_facts(turn3_pivot),
            refs=["<user-reply-2@mailbox.example>"],
            subject_key_text="nice meeting you at the trade fair",
            exclude_mid="<pivot-3@gmail.com>",
            own_mailbox="user@mailbox.example",
        )
        self.assertFalse(res_stripped["sent_solicitation_proof"]["verified"])
        self.assertFalse(res_stripped["sent_solicitation_proof"]["user_initiated_thread"])
        self.assertTrue(res_stripped["sent_solicitation_proof"]["user_replied_in_thread"])

    def test_user_initiated_origin_still_proves_solicitation(self):
        turn1_sent = _make_raw_mail(
            from_addr="user@mailbox.example",
            to_addrs="contact@partner.example",
            date="Mon, 01 Dec 2025 09:00:00 +0000",
            message_id="<sent-origin@mailbox.example>",
            body_plain="Could you send the quote?",
        )
        conn = _StubIMAPConn({"INBOX": {}, "Archive": {}, "Sent": {1: turn1_sent}})
        box = _StubBox(conn)
        reply = features.parse_message(_make_raw_mail(
            from_addr="contact@partner.example",
            to_addrs="user@mailbox.example",
            date="Mon, 01 Dec 2025 10:00:00 +0000",
            message_id="<rep-1@partner.example>",
            in_reply_to="<sent-origin@mailbox.example>",
            references="<sent-origin@mailbox.example>",
            body_plain="Here is the quote.",
        ))
        res = imap_context.gather_doubt_context(
            box,
            msg=reply,
            facts=features.sender_facts(reply),
            refs=features.thread_refs(reply),
            subject_key_text="quote",
            exclude_mid="<rep-1@partner.example>",
            own_mailbox="user@mailbox.example",
        )
        proof = res["sent_solicitation_proof"]
        self.assertTrue(proof["verified"])
        self.assertTrue(proof["user_initiated_thread"])
        self.assertFalse(proof["user_replied_in_thread"])
        self.assertEqual(proof["sent_message_id"], "<sent-origin@mailbox.example>")

    def test_toolbelt_size_cap_keeps_turn1_origin_pinned(self):
        belt = investigator.ToolBelt(
            box=None,
            store=None,
            mailbox="user@mailbox.example",
            nonce="deadbeef",
            allowed_domains={"gmail.com"},
            message_context={},
            max_tool_chars=900,
        )
        wrapped = belt._wrap_messages([
            {"direction": "inbound", "message_id": "<t1>", "is_thread_origin": True, "excerpt": "A" * 400},
            {"direction": "sent", "message_id": "<t2>", "excerpt": "B" * 400},
            {"direction": "inbound", "message_id": "<t3>", "excerpt": "C" * 400},
            {"direction": "inbound", "message_id": "<t4>", "excerpt": "D" * 400},
        ])
        capped = belt._enforce_size_cap({"ok": True, "messages": wrapped})
        if "messages" in capped:
            self.assertEqual(capped["messages"][0]["message_id"], "<t1>")
            self.assertTrue(capped["messages"][0].get("is_thread_origin"))


class SingleColdThreadMaturityAndContractTests(unittest.TestCase):
    def test_single_cold_inbound_thread_never_graduates_to_mature_two_way(self):
        now = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
        first = now - timedelta(days=20)
        last = now - timedelta(days=1)
        # Single cold-inbound thread stays fresh_two_way even after 20 days & 3 replies
        self.assertEqual(
            conv.compute_maturity_tier(
                in_n=4, out_n=3, first_seen=first, last_seen=last, now=now,
                relationship_origin="cold_inbound", distinct_threads_n=1,
            ),
            "fresh_two_way",
        )
        # Second distinct thread unlocks mature_two_way
        self.assertEqual(
            conv.compute_maturity_tier(
                in_n=4, out_n=3, first_seen=first, last_seen=last, now=now,
                relationship_origin="cold_inbound", distinct_threads_n=2,
            ),
            "mature_two_way",
        )
        # User-initiated contact can graduate on 1 thread once age/volume thresholds met
        self.assertEqual(
            conv.compute_maturity_tier(
                in_n=4, out_n=3, first_seen=first, last_seen=last, now=now,
                relationship_origin="user_initiated", distinct_threads_n=1,
            ),
            "mature_two_way",
        )

    def test_doubt_gate_does_not_suppress_asks_on_single_cold_inbound_thread(self):
        verdict = classify.Verdict(
            verdict="safe",
            confidence=0.92,
            category="personal",
            asks_for={"third_party_referral": True},
        )
        decision = policy.Decision(level=0, action="none", route="", colour="", kind="info", alert=False)
        sig = {"floor": "safe", "hard": False, "facts": {"bulk": False}}
        gate_cold_single = investigator.evaluate_doubt_gate(
            verdict=verdict,
            signals=sig,
            decision=decision,
            identity_ctx={
                "maturity_tier": "mature_two_way",
                "relationship_origin": "cold_inbound",
                "distinct_threads_n": 1,
            },
            style_sample_n=6,
            sender_prior_asks={"third_party_referral": 1},
        )
        self.assertTrue(gate_cold_single["investigate"])
        self.assertTrue(gate_cold_single["hold_alert"])
        self.assertTrue(any(r.startswith("ask_non_mature:") for r in gate_cold_single["reasons"]))

        # Multi-thread cold contact with prior seen ask stays quiet (zero FP bump)
        gate_multi = investigator.evaluate_doubt_gate(
            verdict=verdict,
            signals=sig,
            decision=decision,
            identity_ctx={
                "maturity_tier": "mature_two_way",
                "relationship_origin": "cold_inbound",
                "distinct_threads_n": 2,
            },
            style_sample_n=6,
            sender_prior_asks={"third_party_referral": 1},
        )
        self.assertFalse(gate_multi["investigate"])

    def test_verify_evidence_contract_blocks_freemail_iban_clear_on_single_cold_thread(self):
        iban = "NL91ABNA0417164300"
        verdict = classify.Verdict(verdict="review", confidence=0.80, category="bill")
        sig = {
            "floor": "review",
            "hard": False,
            "signal_codes": [],
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            "facts": {"from_domain": "gmail.com", "registrable_domain": "gmail.com", "freemail": True},
        }
        payment = {
            "changed": False,
            "uncertain": False,
            "anchor_status": "none",
            "accounts": [{"iban": iban}],
            "unknown_accounts": [],
            "anchors": [],
        }
        inv_res = {"verdict": "safe", "confidence": 0.95, "iban_context_logical": True}
        tool_ev_single_cold = {
            "sent_solicitation_proof": False,
            "sent_solicitation_detail": {"verified": False, "user_initiated_thread": False, "user_replied_in_thread": True},
            "tools_called": ["get_thread_history", "get_baselines_and_payments"],
            "tool_outcomes": [{"tool": "get_thread_history", "status": "observed", "items": 2, "complete": True}],
            "baselines": {
                "contact_identity_graph": {
                    "maturity_tier": "fresh_two_way",
                    "relationship_origin": "cold_inbound",
                    "distinct_threads_n": 1,
                },
            },
        }
        res_blocked = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals=sig,
            verdict_obj=verdict,
            payment=payment,
            inv_result=inv_res,
            tool_evidence=tool_ev_single_cold,
            relation={"in_n": 3, "out_n": 2, "in_junk": 0},
        )
        self.assertEqual(res_blocked["outcome"], "keep_human")
        self.assertEqual(res_blocked["reason"], "unverified_or_changed_iban")

        # Even if the LLM never called get_baselines_and_payments (no "baselines" in tool_evidence),
        # identity_ctx passed by run_investigation() MUST still block freemail iban_verified_clear!
        tool_ev_no_baselines = {
            "sent_solicitation_proof": False,
            "sent_solicitation_detail": {"verified": False, "user_initiated_thread": False, "user_replied_in_thread": True},
            "tools_called": ["get_thread_history"],
            "tool_outcomes": [{"tool": "get_thread_history", "status": "observed", "items": 2, "complete": True}],
        }
        res_blocked_via_ctx = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals=sig,
            verdict_obj=verdict,
            payment=payment,
            inv_result=inv_res,
            tool_evidence=tool_ev_no_baselines,
            relation={"in_n": 3, "out_n": 2, "in_junk": 0},
            identity_ctx={
                "maturity_tier": "fresh_two_way",
                "relationship_origin": "cold_inbound",
                "distinct_threads_n": 1,
            },
        )
        self.assertEqual(res_blocked_via_ctx["outcome"], "keep_human")
        self.assertEqual(res_blocked_via_ctx["reason"], "unverified_or_changed_iban")

        # User-initiated freemail thread (or 2+ distinct threads) still clears cleanly
        tool_ev_user_init = dict(tool_ev_single_cold)
        tool_ev_user_init["baselines"] = {
            "contact_identity_graph": {
                "maturity_tier": "mature_two_way",
                "relationship_origin": "user_initiated",
                "distinct_threads_n": 1,
            },
        }
        res_ok = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals=sig,
            verdict_obj=verdict,
            payment=payment,
            inv_result=inv_res,
            tool_evidence=tool_ev_user_init,
            relation={"in_n": 3, "out_n": 2, "in_junk": 0},
        )
        self.assertEqual(res_ok["outcome"], "iban_observed_clear")
        self.assertEqual(res_ok["observed_iban"], iban)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class ConversationOriginPgTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.conn = self.admin

        class _StoreWrap:
            def __init__(self, db_conn):
                self.db = db_conn

        self.store = _StoreWrap(self.conn)
        self.mb = "pr21-origin-test@example.com"
        with self.conn.cursor() as cur:
            cur.execute("DELETE FROM dokimasia.thread_state WHERE mailbox = %s", (self.mb,))
            cur.execute("DELETE FROM dokimasia.contact_identity_graph WHERE mailbox = %s", (self.mb,))
            cur.execute("DELETE FROM dokimasia.contact WHERE mailbox = %s", (self.mb,))
        self.conn.commit()

    def tearDown(self):
        self.conn.rollback()
        with self.conn.cursor() as cur:
            cur.execute("DELETE FROM dokimasia.thread_state WHERE mailbox = %s", (self.mb,))
            cur.execute("DELETE FROM dokimasia.contact_identity_graph WHERE mailbox = %s", (self.mb,))
            cur.execute("DELETE FROM dokimasia.contact WHERE mailbox = %s", (self.mb,))
        self.conn.commit()
        super().tearDown()

    def test_record_thread_turn_and_refresh_enforce_origin_and_distinct_threads(self):
        # Turn 1 cold-inbound thread with pretext flag (unreplied -> distinct_threads_n=0)
        conv.record_thread_turn(
            self.store,
            self.mb,
            message_id="<fair-t1@gmail.com>",
            refs=[],
            subject_key_text="met you at the fair",
            from_addr="groomer@gmail.com",
            reply_to_domain="",
            cc_addrs=[],
            initiated_by="external",
            origin_pretext_flags=["claimed_prior_encounter"],
        )
        # User replies on Turn 2 -> thread becomes user_participated -> distinct_threads_n becomes 1!
        conv.record_thread_turn(
            self.store,
            self.mb,
            message_id="<user-reply-t2@example.com>",
            refs=["<fair-t1@gmail.com>"],
            subject_key_text="met you at the fair",
            from_addr="groomer@gmail.com",
            reply_to_domain="",
            cc_addrs=[],
            initiated_by="external",
            user_participated=True,
        )
        pivot = conv.evaluate_thread_pivot(
            self.store,
            self.mb,
            refs=["<fair-t1@gmail.com>", "<user-reply-t2@example.com>"],
            subject_key_text="met you at the fair",
            from_addr="groomer@gmail.com",
            from_domain="gmail.com",
            reply_to_domain="",
            cc_addrs=[],
            is_reply=True,
        )
        self.assertEqual(pivot["origin_pretext_flags"], ["claimed_prior_encounter"])

        # Simulate 20 days & 3 replies on dokimasia.contact -> refresh must STILL cap at fresh_two_way!
        old_dt = datetime.now(timezone.utc) - timedelta(days=20)
        recent_dt = datetime.now(timezone.utc) - timedelta(days=1)
        with self.conn.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.contact
                       (mailbox, addr, dom, kind, kind_source, first_seen, last_seen,
                        in_n, out_n, in_junk, in_trash)
                   VALUES (%s, %s, 'gmail.com', 'onbekend', 'harvest', %s, %s, 4, 3, 0, 0)""",
                (self.mb, "groomer@gmail.com", old_dt, recent_dt),
            )
        self.conn.commit()

        ref_res = conv.refresh_contact_identity_graph(self.conn, mailbox=self.mb)
        self.assertEqual(ref_res["status"], "ok")

        ctx = conv.lookup_identity_context(
            self.store,
            self.mb,
            from_addr="groomer@gmail.com",
            display_name="Alex",
            registrable_domain="gmail.com",
        )
        self.assertEqual(ctx["relationship_origin"], "cold_inbound")
        self.assertEqual(ctx["distinct_threads_n"], 1)
        self.assertEqual(ctx["maturity_tier"], "fresh_two_way")

        # Anti-bypass: attacker sends 2nd & 3rd unsolicited emails (empty refs, ignored by user).
        # Unreplied cold threads MUST NOT increment distinct_threads_n or unlock mature_two_way!
        for extra_idx in (2, 3):
            conv.record_thread_turn(
                self.store,
                self.mb,
                message_id=f"<unsolicited-{extra_idx}@gmail.com>",
                refs=[],
                subject_key_text=f"unsolicited ping {extra_idx}",
                from_addr="groomer@gmail.com",
                reply_to_domain="",
                cc_addrs=[],
                initiated_by="external",
            )
        conv.refresh_contact_identity_graph(self.conn, mailbox=self.mb)
        ctx_bypass = conv.lookup_identity_context(
            self.store,
            self.mb,
            from_addr="groomer@gmail.com",
            display_name="Alex",
            registrable_domain="gmail.com",
        )
        self.assertEqual(ctx_bypass["relationship_origin"], "cold_inbound")
        self.assertEqual(ctx_bypass["distinct_threads_n"], 1)
        self.assertEqual(ctx_bypass["maturity_tier"], "fresh_two_way")

        # Only when the user actually participates in a 2nd distinct thread does it graduate!
        conv.record_thread_turn(
            self.store,
            self.mb,
            message_id="<user-reply-second@example.com>",
            refs=["<unsolicited-2@gmail.com>"],
            subject_key_text="unsolicited ping 2",
            from_addr="groomer@gmail.com",
            reply_to_domain="",
            cc_addrs=[],
            initiated_by="external",
            user_participated=True,
        )
        conv.refresh_contact_identity_graph(self.conn, mailbox=self.mb)
        ctx2 = conv.lookup_identity_context(
            self.store,
            self.mb,
            from_addr="groomer@gmail.com",
            display_name="Alex",
            registrable_domain="gmail.com",
        )
        self.assertEqual(ctx2["relationship_origin"], "cold_inbound")
        self.assertEqual(ctx2["distinct_threads_n"], 2)
        self.assertEqual(ctx2["maturity_tier"], "mature_two_way")

        # Also verify non-owner dokimasia_worker role can read/write migration 019 columns
        with self.conn.cursor() as cur:
            cur.execute("SET LOCAL ROLE dokimasia_worker")
            ctx_w = conv.lookup_identity_context(
                self.store,
                self.mb,
                from_addr="groomer@gmail.com",
                display_name="Alex",
                registrable_domain="gmail.com",
            )
            self.assertEqual(ctx_w["relationship_origin"], "cold_inbound")
        self.conn.rollback()


if __name__ == "__main__":
    unittest.main()
