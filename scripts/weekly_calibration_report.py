#!/usr/bin/env python3
"""Weekly Dokimasia calibration scorecard (Rank 8, scheduled Monday 08:15 Amsterdam).

Reads PostgreSQL read-only to measure per-mailbox verdicts, human decision precision
per signal source, Tier-3 clawbacks, tactic memory / public feed coverage, and
behavior-learning readiness. Writes a detailed JSON report to
$DOKIMASIA_OPS_STATE/weekly-calibration-latest.json (when writable) and prints a
localized, privacy-safe Matrix summary to stdout.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import datetime as dt
import json
import os
from pathlib import Path
import re
import sys
import time
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import psycopg2
from psycopg2.extras import RealDictCursor

from dokimasia import baseline, instance as _instance, ops

MIN_BOUND_TRANSITIONS = 20
TZ = ZoneInfo("Europe/Amsterdam")


def _active_tz():
    if _instance.has_explicit_instance():
        return _instance.current_instance().tzinfo
    return TZ


def _portal_link() -> str:
    if _instance.has_explicit_instance():
        url = _instance.current_instance().instance.public_url
        return (url.rstrip("/") + "/") if url else ""
    return ""


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
URL_RE = re.compile(r"https?://\S+", re.I)
PHONE_RE = re.compile(r"\+\d[\d\s().-]{6,}\d")

_VALID_ARCHETYPES = frozenset({
    "low_volume",
    "personal_general",
    "high_cold_support",
    "transactional_billing",
})

SIGNAL_LABELS = {
    "nieuwe_vorm": "nieuwe vorm",
    "brand_mismatch": "merkmismatch",
    "disposable_email": "wegwerpdomein",
    "public_intel_url_exact": "OpenPhish (exacte URL)",
    "openphish_host": "OpenPhish (host)",
    "rdap_young": "jong domein (<90d)",
    "tactic_memory": "eigen geheugen",
    "public_tactic_memory": "publiek geheugen",
    "infra_tone_drift": "infra/taalafwijking",
    "qr_link": "QR-link",
    "off_channel": "off-channel",
    "personal_display_impersonation": "naam-impersonatie contact",
    "personal_domain_lookalike": "lookalike contactdomein",
    "prompt_injection_suspected": "vermoedelijke prompt-injectie",
    "hidden_html_text": "verborgen HTML/onzichtbare tekst",
    "thread_cc_drop": "CC weggevallen in thread",
    "thread_participant_shift": "deelnemerwissel in thread",
    "sender_style_drift": "stijlafwijking afzender",
    "abused_saas_novelty": "nieuwe gedeelde SaaS-link",
    "weaponized_attachment_active_content": "actieve inhoud in bijlage",
    "attachment_external_link": "externe link in bijlage",
    "community_tactic_match": "community-aanvalspatroon",
    "thread_dormant_revival": "slapende thread heropend",
    "thread_partial_cc_drop": "CC deels verwijderd in thread",
    "thread_channel_shift": "nieuw kanaal in tekst-thread",
    "composite_behavioral_drift": "gecombineerde gedragsafwijking",
    "sender_first_time_sensitive_ask": "eerste gevoelige vraag contact",
    "mailbox_ask_surprise": "ongebruikelijke vraag mailbox",
    "callback_phishing_candidate": "terugbel-phishing (TOAD)",
    "flood_buried_alert_candidate": "melding tijdens mailvloed",
    "ocr_lookalike_domain": "lookalike-domein in OCR",
    "ocr_link_host": "externe link in OCR",
    "ai_brand_domain_mismatch": "AI merk-/domeinmismatch",
}


def iso_week_key(now: float | None = None) -> str:
    ts = time.time() if now is None else float(now)
    local = dt.datetime.fromtimestamp(ts, _active_tz())
    iso = local.isocalendar()
    return f"{iso.year}-W{iso.week:02d}"


def _extract_signal_tags(evidence) -> set[str]:
    """Identify which Dokimasia signal families fired on a stored decision evidence dict."""
    from dokimasia.signals import extract_signal_tags
    return extract_signal_tags(evidence)


def _table_exists(cur, regname: str) -> bool:
    cur.execute("SELECT to_regclass(%s) IS NOT NULL AS ok", (regname,))
    return bool(cur.fetchone()["ok"])


def _column_exists(cur, regname: str, colname: str) -> bool:
    cur.execute(
        """SELECT EXISTS (
               SELECT 1 FROM pg_attribute
               WHERE attrelid = to_regclass(%s)
                 AND attname = %s
                 AND attnum > 0
                 AND NOT attisdropped
           ) AS ok""",
        (regname, colname),
    )
    row = cur.fetchone()
    return bool(row and row["ok"])


def build_report(conn, *, now: float | None = None, days: int = 7) -> dict:
    ts = time.time() if now is None else float(now)
    since_7d = ts - max(1, int(days)) * 86400
    since_30d = ts - 30 * 86400
    week = iso_week_key(ts)

    report: dict = {
        "schema": "dokimasia.weekly_calibration.v1",
        "week": week,
        "generated_at": dt.datetime.fromtimestamp(ts, dt.timezone.utc).isoformat(),
        "window_days": int(days),
        "verdicts_7d": {"total": 0, "by_verdict": {}, "by_mailbox": {}},
        "decisions_7d": {"total": 0, "confirmed_scam": 0, "false_positive": 0, "other": 0},
        "signals_30d": {},
        "clawbacks_7d": {"applied": 0, "skipped": 0, "queued": 0},
        "memory": {"personal_cards": 0, "personal_by_mailbox": {}, "public_cards": 0},
        "feeds": {},
        "behavior_readiness": {},
        "relation_v2_labeling": {},
        "mailbox_profiles_v2": {
            "archetype_counts": {},
            "active_floods": 0,
            "total_flood_suppressed": 0,
        },
    }

    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        if _table_exists(cur, "dokimasia.mail"):
            cur.execute(
                """SELECT mailbox, COALESCE(verdict, 'overig') AS verdict, count(*)::int AS n
                FROM dokimasia.mail
                WHERE first_seen >= %s AND status = 'classified'
                GROUP BY mailbox, COALESCE(verdict, 'overig')
                ORDER BY mailbox, verdict""",
                (since_7d,),
            )
            by_verdict: dict[str, int] = {}
            by_mb: dict[str, dict[str, int]] = {}
            total = 0
            for r in cur.fetchall():
                n = int(r["n"])
                v = r["verdict"] if r["verdict"] in ("safe", "review", "suspicious", "phishing") else "overig"
                mb = r["mailbox"]
                total += n
                by_verdict[v] = by_verdict.get(v, 0) + n
                by_mb.setdefault(mb, {})[v] = by_mb.get(mb, {}).get(v, 0) + n
            report["verdicts_7d"] = {"total": total, "by_verdict": by_verdict, "by_mailbox": by_mb}

        if _table_exists(cur, "dokimasia.decision_review_result") and _table_exists(cur, "dokimasia.decision"):
            cur.execute(
                """SELECT r.choice, r.decided_at, m.decision_evidence AS evidence
                FROM dokimasia.decision_review_result r
                JOIN dokimasia.decision d ON d.id = r.decision_id AND d.mailbox = r.mailbox
                LEFT JOIN dokimasia.mail m ON m.mailbox = r.mailbox
                    AND (m.uidvalidity::text || ':' || m.uid::text) = d.source_id
                WHERE r.decided_at >= to_timestamp(%s)""",
                (since_30d,),
            )
            dec7 = {"total": 0, "confirmed_scam": 0, "false_positive": 0, "other": 0}
            sig30: dict[str, dict[str, int]] = {}
            for r in cur.fetchall():
                choice = str(r["choice"] or "")
                is_scam = choice == "review_spam"
                is_fp = choice in (
                    "review_valid", "review_valid_anchor", "review_valid_learn",
                    "review_valid_link_host", "review_valid_sister_domain",
                )
                decided_ts = r["decided_at"].timestamp() if r["decided_at"] is not None else 0.0
                if decided_ts >= since_7d:
                    dec7["total"] += 1
                    if is_scam:
                        dec7["confirmed_scam"] += 1
                    elif is_fp:
                        dec7["false_positive"] += 1
                    else:
                        dec7["other"] += 1
                for tag in _extract_signal_tags(r.get("evidence")):
                    bucket = sig30.setdefault(tag, {"total": 0, "confirmed_scam": 0, "false_positive": 0})
                    bucket["total"] += 1
                    if is_scam:
                        bucket["confirmed_scam"] += 1
                    elif is_fp:
                        bucket["false_positive"] += 1
            report["decisions_7d"] = dec7
            report["signals_30d"] = sig30

        if _table_exists(cur, "dokimasia.tier3_clawback_outbox"):
            cur.execute(
                """SELECT status, count(*)::int AS n
                FROM dokimasia.tier3_clawback_outbox
                WHERE created_at >= to_timestamp(%s)
                GROUP BY status""",
                (since_7d,),
            )
            cb = {"applied": 0, "skipped": 0, "queued": 0}
            for r in cur.fetchall():
                st = r["status"]
                if st in cb:
                    cb[st] = int(r["n"])
                elif st in ("applying", "uncertain"):
                    cb["queued"] += int(r["n"])
            report["clawbacks_7d"] = cb

        if _table_exists(cur, "dokimasia.tactic_memory"):
            cur.execute(
                """SELECT mailbox, count(*)::int AS n
                FROM dokimasia.tactic_memory GROUP BY mailbox ORDER BY mailbox"""
            )
            by_mb_mem = {r["mailbox"]: int(r["n"]) for r in cur.fetchall()}
            report["memory"]["personal_by_mailbox"] = by_mb_mem
            report["memory"]["personal_cards"] = sum(by_mb_mem.values())

        if _table_exists(cur, "dokimasia.public_tactic_memory"):
            cur.execute("SELECT count(*)::int AS n FROM dokimasia.public_tactic_memory WHERE active")
            report["memory"]["public_cards"] = int(cur.fetchone()["n"])

        if _table_exists(cur, "dokimasia.public_feed_sync"):
            cur.execute(
                """SELECT feed, status, item_count::int AS item_count,
                          synced_at::text AS synced_at
                FROM dokimasia.public_feed_sync ORDER BY feed"""
            )
            report["feeds"] = {
                r["feed"]: {
                    "status": r["status"],
                    "row_count": int(r["item_count"]),
                    "last_ok_at": r["synced_at"],
                }
                for r in cur.fetchall()
            }

        if _table_exists(cur, "dokimasia.profile_behavior_event"):
            has_unified_msg = _column_exists(cur, "dokimasia.profile_behavior_event", "message_id")
            if has_unified_msg and _table_exists(cur, "dokimasia.mailbox"):
                cur.execute(
                    """SELECT m.addr AS mailbox,
                              COALESCE(p.active, true) AS active,
                              COALESCE(p.archive_qualified, true) AS archive_qualified,
                              COALESCE(count(e.event_id) FILTER (
                                  WHERE e.kind IN ('junk_transition', 'archive_kept')
                                    AND (
                                        e.message_id IS NOT NULL
                                        OR (e.observation_id IS NOT NULL AND e.snapshot_id IS NOT NULL)
                                    )
                              ), 0)::int AS bound_transitions
                    FROM dokimasia.mailbox m
                    LEFT JOIN dokimasia.profile_behavior_pilot p ON p.mailbox = m.addr
                    LEFT JOIN dokimasia.profile_behavior_event e ON e.mailbox = m.addr
                    WHERE p.mailbox IS NOT NULL OR e.mailbox IS NOT NULL
                    GROUP BY m.addr, p.active, p.archive_qualified
                    ORDER BY m.addr"""
                )
            elif _table_exists(cur, "dokimasia.profile_behavior_pilot"):
                cur.execute(
                    """SELECT p.mailbox, p.active, p.archive_qualified,
                              COALESCE(count(e.event_id) FILTER (
                                  WHERE e.kind IN ('junk_transition', 'archive_kept')
                                    AND e.observation_id IS NOT NULL
                                    AND e.snapshot_id IS NOT NULL
                              ), 0)::int AS bound_transitions
                    FROM dokimasia.profile_behavior_pilot p
                    LEFT JOIN dokimasia.profile_behavior_event e ON e.mailbox = p.mailbox
                    GROUP BY p.mailbox, p.active, p.archive_qualified
                    ORDER BY p.mailbox"""
                )
            else:
                cur.execute("SELECT NULL::text AS mailbox WHERE false")
            report["behavior_readiness"] = {
                r["mailbox"]: {
                    "bound_transitions": int(r["bound_transitions"]),
                    "target": MIN_BOUND_TRANSITIONS,
                    "ready": bool(r["active"] and r["archive_qualified"] and int(r["bound_transitions"]) >= MIN_BOUND_TRANSITIONS),
                }
                for r in cur.fetchall()
            }

        from dokimasia import relation_worker
        report["relation_v2_labeling"] = relation_worker.labeling_telemetry(
            cur, now_ts=ts, since_7d=since_7d, since_30d=since_30d,
        )

        mp_v2: dict = {
            "archetype_counts": {},
            "active_floods": 0,
            "total_flood_suppressed": 0,
        }
        if _table_exists(cur, "dokimasia.mailbox_profile") and _column_exists(
            cur, "dokimasia.mailbox_profile", "derived_archetype"
        ):
            cur.execute(
                """SELECT COALESCE(derived_archetype, 'low_volume') AS archetype,
                          count(*)::int AS n
                FROM dokimasia.mailbox_profile
                GROUP BY COALESCE(derived_archetype, 'low_volume')
                ORDER BY archetype"""
            )
            mp_v2["archetype_counts"] = {
                str(r["archetype"]): int(r["n"])
                for r in cur.fetchall()
                if r.get("archetype")
            }

        if _table_exists(cur, "dokimasia.mailbox_flood_state"):
            cur.execute(
                """SELECT count(*) FILTER (WHERE expires_at IS NOT NULL AND expires_at > now())::int AS active_floods,
                          COALESCE(sum(suppressed_count), 0)::int AS total_flood_suppressed
                FROM dokimasia.mailbox_flood_state"""
            )
            frow = cur.fetchone()
            if frow:
                mp_v2["active_floods"] = int(frow["active_floods"] or 0)
                mp_v2["total_flood_suppressed"] = int(frow["total_flood_suppressed"] or 0)

        report["mailbox_profiles_v2"] = mp_v2

    return report


def _short_name(mailbox: str) -> str:
    local = (mailbox or "").split("@", 1)[0]
    cleaned = re.sub(r"[^a-z0-9_-]+", "", local.lower())
    return cleaned or "mailbox"


def format_matrix_summary(report: dict, *, lang: str | None = None) -> str:
    """Render a localized aggregate-only weekly summary."""
    from dokimasia import i18n
    active = i18n.active_language(lang)
    week = str(report.get("week") or iso_week_key())
    v7 = report.get("verdicts_7d") or {}
    bv = v7.get("by_verdict") or {}
    total_mails = int(v7.get("total") or 0)
    parts_v = [
        f"{ops.summary_verdict_label(k, active)} {int(bv[k])}"
        for k in ("safe", "review", "suspicious", "phishing", "overig")
        if bv.get(k)
    ]
    verdict_line = (
        i18n.t("weekly.verdicts", lang=active, total=total_mails)
        + (" · " + " · ".join(parts_v) if parts_v else "")
    )

    d7 = report.get("decisions_7d") or {}
    dec_total = int(d7.get("total") or 0)
    dec_scam = int(d7.get("confirmed_scam") or 0)
    dec_fp = int(d7.get("false_positive") or 0)
    dec_line = (
        i18n.t("weekly.decisions", lang=active, total=dec_total, scam=dec_scam, fp=dec_fp)
        if dec_total
        else i18n.t("weekly.decisions_none", lang=active)
    )

    lines = [
        i18n.t("weekly.header", lang=active, week=week),
        verdict_line,
        dec_line,
    ]

    cb = report.get("clawbacks_7d") or {}
    cb_applied = int(cb.get("applied") or 0)
    cb_skipped = int(cb.get("skipped") or 0)
    if cb_applied or cb_skipped:
        lines.append(i18n.t("weekly.clawbacks", lang=active, applied=cb_applied, skipped=cb_skipped))

    mem = report.get("memory") or {}
    feeds = report.get("feeds") or {}
    feed_bits = []
    for key, label in (("disposable_email", i18n.t("weekly.feed_disposable", lang=active)),
                       ("openphish_host", "OpenPhish")):
        if key in feeds:
            feed_bits.append(f"{label} {int(feeds[key].get('row_count') or 0)}")
    mem_line = i18n.t(
        "weekly.memory", lang=active,
        personal=int(mem.get("personal_cards") or 0),
        public=int(mem.get("public_cards") or 0),
    )
    if feed_bits:
        mem_line += i18n.t("weekly.feeds_prefix", lang=active) + ", ".join(feed_bits)
    lines.append(mem_line)

    sig30 = report.get("signals_30d") or {}
    if sig30:
        ranked = sorted(
            sig30.items(),
            key=lambda kv: (-int(kv[1].get("total") or 0), kv[0]),
        )[:4]
        sig_bits = []
        for tag, stats in ranked:
            if active == "nl":
                lbl = SIGNAL_LABELS.get(tag, tag)
            else:
                lbl = (i18n.lookup("SIGNAL_LABELS", tag, tag, lang=active) or tag).lower()
            sc = int(stats.get("confirmed_scam") or 0)
            tot = int(stats.get("total") or 0)
            fp = int(stats.get("false_positive") or 0)
            note = i18n.t("weekly.signal_noise", lang=active) if tot >= 3 and sc == 0 and fp >= 3 else ""
            scam_label = "arnaque" if active == "fr" else "scam"
            sig_bits.append(f"{lbl} {sc}/{tot} {scam_label}{note}")
        lines.append(i18n.t("weekly.signals_prefix", lang=active) + " · ".join(sig_bits))

    br = report.get("behavior_readiness") or {}
    if br:
        br_bits = [
            f"{_short_name(mb)} {int(info.get('bound_transitions') or 0)}/{int(info.get('target') or MIN_BOUND_TRANSITIONS)}"
            for mb, info in sorted(br.items())
        ]
        lines.append(i18n.t("weekly.behavior_prefix", lang=active) + " · ".join(br_bits))

    rel2 = report.get("relation_v2_labeling") or {}
    rel_total = int(rel2.get("total_30d") or 0)
    quota = rel2.get("label_quota") or {}
    q_today = int(quota.get("reserved_today") or 0)
    q_7d = int((quota.get("window_7d") or {}).get("reserved") or 0)
    if rel_total > 0 or q_today > 0 or q_7d > 0:
        by_state = rel2.get("by_state") or {}
        by_src = rel2.get("by_source") or {}
        day_lim = int(quota.get("limit_per_day") or 48)
        lines.append(i18n.t(
            "weekly.relation_v2",
            lang=active,
            labeled=int(by_state.get("labeled") or 0),
            rule=int(by_src.get("rule") or 0),
            model=int(by_src.get("model") or 0),
            unlabeled=int(rel2.get("unlabeled_total") or 0),
            today=q_today,
            day_limit=day_lim,
        ))

    mp2 = report.get("mailbox_profiles_v2") or {}
    arch_counts = {
        k: int(v)
        for k, v in (mp2.get("archetype_counts") or {}).items()
        if k in _VALID_ARCHETYPES and int(v or 0) > 0
    }
    active_floods = int(mp2.get("active_floods") or 0)
    flood_suppressed = int(mp2.get("total_flood_suppressed") or 0)
    if arch_counts or active_floods > 0 or flood_suppressed > 0:
        mp_bits = []
        for key, count in sorted(arch_counts.items()):
            label = key
            if active == "fr":
                label = i18n.lookup("MAILBOX_ARCHETYPE_META", key, default=(key, "info"), lang=active)[0]
            mp_bits.append(f"{label} {count}")
        if active_floods > 0 or flood_suppressed > 0:
            if active == "nl":
                mp_bits.append(f"actieve vloeden {active_floods} ({flood_suppressed} gedempt)")
            elif active == "de":
                mp_bits.append(f"aktive Fluten {active_floods} ({flood_suppressed} gedämpft)")
            elif active == "fr":
                mp_bits.append(f"vagues de courriels actives : {active_floods} ({flood_suppressed} alertes neutralisées)")
            else:
                mp_bits.append(f"active floods {active_floods} ({flood_suppressed} suppressed)")
        prefix = {"nl": "Mailboxprofielen: ", "de": "Postfachprofile: ", "fr": "Profils des boîtes mail : "}.get(active, "Mailbox profiles: ")
        lines.append(prefix + " · ".join(mp_bits))

    portal_link = _portal_link()
    if portal_link:
        lines.append(ops.summary_portal_line(portal_link, active))
    return "\n".join(lines)


def is_privacy_safe_summary(text: str) -> bool:
    """Enforce strict privacy-safe aggregate-only Matrix payload contract."""
    if not isinstance(text, str) or not text or len(text) > 1400:
        return False
    lines = text.splitlines()
    if len(lines) < 3 or len(lines) > 10:
        return False
    lang = ops.weekly_header_language(lines[0])
    if lang is None:
        return False
    portal_link = _portal_link()
    if portal_link and lines[-1] != ops.summary_portal_line(portal_link, lang):
        return False
    if EMAIL_RE.search(text) or "@" in text:
        return False
    if IBAN_RE.search(text):
        return False
    if PHONE_RE.search(text):
        return False
    if "€" in text or "$" in text or "£" in text or re.search(r"\b(?:EUR|USD|GBP)\b", text):
        return False
    urls = URL_RE.findall(text)
    if any((not portal_link) or u != portal_link for u in urls):
        return False
    return True


def _write_state_json(report: dict) -> None:
    state_dir = Path(os.environ.get("DOKIMASIA_OPS_STATE", "/state"))
    if not state_dir.is_dir():
        return
    try:
        out = state_dir / "weekly-calibration-latest.json"
        tmp = out.with_suffix(".next")
        tmp.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        tmp.chmod(0o600)
        tmp.replace(out)
    except OSError:
        pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Dokimasia weekly calibration scorecard.")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--json", action="store_true", help="Print JSON scorecard instead of Matrix summary")
    args = ap.parse_args(argv)

    dsn = baseline.resolve_dsn()
    if not dsn:
        print("weekly_calibration_report: DOKIMASIA_DSN unavailable", file=sys.stderr)
        return 1
    with closing(psycopg2.connect(dsn, connect_timeout=5, options="-c statement_timeout=8000")) as conn:
        conn.set_session(readonly=True)
        report = build_report(conn, days=args.days)
    _write_state_json(report)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        summary = format_matrix_summary(report)
        if not is_privacy_safe_summary(summary):
            raise RuntimeError("generated weekly summary failed privacy-safety check")
        print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
