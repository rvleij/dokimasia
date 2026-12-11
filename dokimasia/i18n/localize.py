"""Presentation-time localization for canonical Dutch signal, baseline, and research strings.

Dokimasia stores deterministic rule hits, relation observations, and local investigation
summaries in canonical Dutch tokens in PostgreSQL so replay suites, golden fixtures, and
review_feedback matching remain language-independent. This module translates those strings
on the fly into English (``en``) or German (``de``) whenever rendered in the portal,
notices, or reports — covering both live and historical database rows seamlessly.

All matching uses strictly linear O(n) string operations (``startswith``, ``endswith``,
``partition``, ``rpartition``) or bounded single-token checks to guarantee zero
polynomial/ReDoS backtracking on untrusted email or LLM text.
"""
from __future__ import annotations

import re

from . import active_language, lookup

# Exact canonical strings -> (en, de)
_EXACT_SIGNALS: dict[str, tuple[str, str]] = {
    "dmarc=fail (rspamd liet het door)": (
        "dmarc=fail (allowed through by rspamd)",
        "dmarc=fail (von rspamd durchgelassen)",
    ),
    "merk-domein faalt eigen DMARC": (
        "brand domain failed its own DMARC",
        "Marken-Domain scheitert am eigenen DMARC",
    ),
    "geen Authentication-Results (lokaal ingediend)": (
        "no Authentication-Results header (locally submitted)",
        "kein Authentication-Results-Header (lokal eingereicht)",
    ),
    "geen Authentication-Results: door onze eigen mailserver zelf ingeleverd": (
        "no Authentication-Results header: injected directly by our own mail server",
        "kein Authentication-Results-Header: direkt vom eigenen Mailserver eingeliefert",
    ),
    "eigen adres, lokaal ingeleverd door onze eigen mailserver (geen inkomende SMTP-sessie om te authenticeren)": (
        "own address, delivered locally by our own mail server (no inbound SMTP session to authenticate)",
        "eigene Adresse, lokal vom eigenen Mailserver zugestellt (keine eingehende SMTP-Sitzung zur Authentifizierung)",
    ),
    "claimt een eigen adres, maar is niet geauthenticeerd ingediend": (
        "claims one of your own addresses, but was not submitted via authenticated SMTP",
        "beansprucht eine eigene Adresse, wurde jedoch nicht authentifiziert eingereicht",
    ),
    "claimt een eigen adres": (
        "claims one of your own addresses",
        "beansprucht eine eigene Adresse",
    ),
    "Reply-To op vrije mail, anders dan From": (
        "Reply-To uses a freemail address, different from From",
        "Reply-To verwendet eine Freemail-Adresse, abweichend von From",
    ),
    "Bijlage van een bestandstype dat extra controle vraagt": (
        "Attachment of a file type requiring extra inspection",
        "Anhang eines Dateityps, der zusätzliche Prüfung erfordert",
    ),
    "MIME-afwijking: text/plain en text/html wijken sterk af (observatie)": (
        "MIME divergence: text/plain and text/html differ significantly (observation)",
        "MIME-Abweichung: text/plain und text/html weichen stark voneinander ab (Beobachtung)",
    ),
    "eerdere mail in deze thread was al gemarkeerd": (
        "an earlier email in this thread was already flagged",
        "eine frühere E-Mail in diesem Thread wurde bereits markiert",
    ),
    "eerste keer deze vorm bij deze afzender": (
        "first time this message format was seen from this sender",
        "dieses Nachrichtenformat wurde erstmals bei diesem Absender gesehen",
    ),
    "intentie nieuw voor deze afzender": (
        "message intent is new for this sender",
        "Nachrichtenabsicht ist neu für diesen Absender",
    ),
    "antwoordpatroon gebroken": (
        "reply pattern broken",
        "Antwortmuster unterbrochen",
    ),
    "relatie was slapend geworden": (
        "relationship had gone dormant",
        "Kontaktbeziehung war inaktiv geworden",
    ),
    "eerste contact van deze afzender": (
        "first contact from this sender",
        "Erstkontakt dieses Absenders",
    ),
    "Vormafwijking zonder nieuwe risicosignalen — alleen kleurmarkering": (
        "Format deviation without new risk signals — color flag only",
        "Formatabweichung ohne neue Risikosignale — nur Farbmarkierung",
    ),
    "te weinig data: categorie onbekend of model onvoldoende zeker": (
        "insufficient data: category unknown or model confidence too low",
        "zu wenig Daten: Kategorie unbekannt oder Modell zu unsicher",
    ),
    "Gestempelde DMARC: fail": (
        "Stamped DMARC: fail",
        "Gestempeltes DMARC: fail",
    ),
    "hard pad": (
        "hard signal path",
        "hartes Risikosignal",
    ),
}

_BLOCK_REASONS: dict[str, tuple[str, str]] = {
    "verhoogd risiconiveau (suspicious/phishing)": (
        "elevated risk level (suspicious/phishing)",
        "erhöhtes Risikoniveau (verdächtig/Phishing)",
    ),
    "hard risicosignaal aanwezig": (
        "hard risk signal present",
        "hartes Risikosignal vorhanden",
    ),
    "jong domein (<90 dagen)": (
        "young domain (<90 days)",
        "junge Domain (<90 Tage)",
    ),
    "IBAN-afwijking aanwezig": (
        "IBAN deviation present",
        "IBAN-Abweichung vorhanden",
    ),
    "factuurafwijking aanwezig": (
        "invoice deviation present",
        "Rechnungsabweichung vorhanden",
    ),
    "ongeankerd IBAN aanwezig": (
        "unanchored IBAN present",
        "nicht verankerte IBAN vorhanden",
    ),
    "Rspamd-drempel overschreden bij betaal-/factuurmail": (
        "Rspamd threshold exceeded on payment/invoice email",
        "Rspamd-Schwellenwert bei Zahlungs-/Rechnungs-E-Mail überschritten",
    ),
    "onleesbare bijlage bij betaal-/factuurmail": (
        "unreadable attachment on payment/invoice email",
        "unlesbarer Anhang bei Zahlungs-/Rechnungs-E-Mail",
    ),
    "externe betaallink aanwezig": (
        "external payment link present",
        "externer Zahlungslink vorhanden",
    ),
    "publieke dreigingslijst-treffer": (
        "public threat-list hit",
        "Treffer auf öffentlicher Bedrohungsliste",
    ),
    "geen bevestigde DKIM/DMARC-authenticatie": (
        "no confirmed DKIM/DMARC authentication",
        "keine bestätigte DKIM/DMARC-Authentifizierung",
    ),
    "actief verzoek: payment (onbekende afzender)": (
        "active request: payment (unknown sender)",
        "aktive Anfrage: Zahlung (unbekannter Absender)",
    ),
}

_TIER3_SUMMARIES: dict[str, tuple[str, str]] = {
    "Onvoldoende besluitbewijs": (
        "Insufficient decision evidence",
        "Unzureichende Entscheidungsbelege",
    ),
    "Betaalgegevens wijken af": (
        "Payment details differ",
        "Zahlungsdaten weichen ab",
    ),
    "Verdacht": (
        "Suspicious",
        "Verdächtig",
    ),
    "Legitimiteit niet bevestigd": (
        "Legitimacy not confirmed",
        "Legitimität nicht bestätigt",
    ),
}

_PAYMENT_EXPLANATIONS: dict[str, tuple[str, str]] = {
    "onbekend IBAN tegenover geverifieerd betaalanker; rekeninghouder niet bewezen": (
        "unknown IBAN compared to verified payment anchor; account holder not proven",
        "unbekannte IBAN gegenüber verifiziertem Zahlungsanker; Kontoinhaber nicht nachgewiesen",
    ),
    "onbekend IBAN tegenover geverifieerd betaalanker; rekeninghouder niet bewezen; meerdere/gequote accounts, context onzeker": (
        "unknown IBAN compared to verified payment anchor; account holder not proven; multiple/quoted accounts, context uncertain",
        "unbekannte IBAN gegenüber verifiziertem Zahlungsanker; Kontoinhaber nicht nachgewiesen; mehrere/zitierte Konten, Kontext unsicher",
    ),
    "geen geverifieerd betaalanker; wijziging niet vast te stellen": (
        "no verified payment anchor; change cannot be determined",
        "kein verifizierter Zahlungsanker; Änderung nicht feststellbar",
    ),
    "geen onbekend IBAN": (
        "no unknown IBAN",
        "keine unbekannte IBAN",
    ),
}

_INTENT_LABELS: dict[str, tuple[str, str]] = {
    "kennisgeving": ("notification", "Benachrichtigung"),
    "nieuwsbrief/marketing": ("newsletter/marketing", "Newsletter/Marketing"),
    "nieuwsbrief": ("newsletter", "Newsletter"),
    "factuur": ("invoice", "Rechnung"),
    "factuur/betaling": ("invoice/payment", "Rechnung/Zahlung"),
    "betaling": ("payment", "Zahlung"),
    "bevestiging": ("confirmation", "Bestätigung"),
    "account/beveiliging": ("account/security", "Konto/Sicherheit"),
    "beveiliging": ("security", "Sicherheit"),
    "persoonlijk": ("personal", "persönlich"),
    "overig": ("other", "sonstiges"),
    "werk": ("work", "Arbeit"),
    "bestelling": ("order", "Bestellung"),
    "verzending": ("shipping", "Versand"),
    "herinnering": ("reminder", "Erinnerung"),
    "uitnodiging": ("invitation", "Einladung"),
}

# Fixed-token linear regexes (no overlapping wildcards or nested quantifiers)
_DNS_FOUND_RE = re.compile(r"DNS voor ([^:\s]{1,255}): adres gevonden\.")
_DNS_NONE_RE = re.compile(r"DNS voor ([^:\s]{1,255}): geen bruikbaar antwoord\.")
_YOUNG_DOMAIN_RE = re.compile(
    r"Domein ([^\s]{1,255}) is pas (\d{1,6}) dagen geleden geregistreerd \(<(\d{1,6}) dagen\)\."
)


def _pick(pair: tuple[str, str], lang: str) -> str:
    return pair[1] if lang == "de" else pair[0]


def _split2(text: str, prefix: str, sep: str, suffix: str = "", *, from_right: bool = True) -> tuple[str, str] | None:
    """Linear O(n) 2-field template matcher: ``prefix + A + sep + B + suffix``."""
    if not text.startswith(prefix) or (suffix and not text.endswith(suffix)):
        return None
    inner = text[len(prefix): len(text) - len(suffix) if suffix else len(text)]
    if "\n" in inner:
        return None
    a, found, b = inner.rpartition(sep) if from_right else inner.partition(sep)
    if not found or not a or not b:
        return None
    return a, b


def _split3(
    text: str, prefix: str, sep1: str, sep2: str, suffix: str = ""
) -> tuple[str, str, str] | None:
    """Linear O(n) 3-field template matcher: ``prefix + A + sep1 + B + sep2 + C + suffix``."""
    if not text.startswith(prefix) or (suffix and not text.endswith(suffix)):
        return None
    inner = text[len(prefix): len(text) - len(suffix) if suffix else len(text)]
    if "\n" in inner:
        return None
    left, found2, c = inner.rpartition(sep2)
    if not found2 or not left or not c:
        return None
    a, found1, b = left.rpartition(sep1)
    if not found1 or not a or not b:
        return None
    return a, b, c


def _unwrap(text: str, prefix: str, suffix: str = "") -> str | None:
    """Linear O(n) 1-field template matcher: ``prefix + A + suffix``."""
    if not text.startswith(prefix) or (suffix and not text.endswith(suffix)):
        return None
    inner = text[len(prefix): len(text) - len(suffix) if suffix else len(text)]
    if not inner or "\n" in inner:
        return None
    return inner


def _is_decimal(value: str) -> bool:
    if not value:
        return False
    a, dot, b = value.partition(".")
    if not dot:
        return a.isdigit()
    return a.isdigit() and b.isdigit()


def localize_intent(intent: str, lang: str | None = None) -> str:
    """Return the localized display label for a canonical or legacy intent key."""
    from .. import taxonomy
    stripped = str(intent or "").strip()
    if not stripped:
        return ""
    active = active_language(lang)
    canon = taxonomy.normalize_intent(stripped)
    if canon is not None:
        return lookup("INTENTS", canon, canon, lang=active)
    pair = _INTENT_LABELS.get(stripped.lower())
    if pair and active != "nl":
        return _pick(pair, active)
    return stripped


def localize_shape(shape_str: str, lang: str | None = None) -> str:
    """Localize the intent prefix of a shape signature (`intent|a0l0|txt|in`) while preserving flags."""
    raw = str(shape_str or "").strip()
    if not raw or "|" not in raw:
        return raw
    head, sep, tail = raw.partition("|")
    return f"{localize_intent(head, lang=lang)}{sep}{tail}"


def _translate_intent(token: str, lang: str) -> str:
    return localize_intent(token, lang=lang)


def _translate_shape_phrases(text: str, lang: str) -> str:
    """Linear O(n) translation of semicolon-separated shape descriptions."""
    if " bijlage, " not in text:
        return text
    segments = text.split("; ")
    out_segments: list[str] = []
    for seg in segments:
        parts = seg.split(", ")
        if (
            len(parts) == 4
            and parts[1] in ("met bijlage", "zonder bijlage")
            and parts[2] in ("met mailinglijstkenmerk", "zonder mailinglijstkenmerk")
            and parts[3] in ("antwoord", "nieuw bericht")
        ):
            intent_raw = parts[0]
            prefix = ""
            clean_intent = intent_raw
            if "× " in intent_raw:
                cnt, sep, rest = intent_raw.partition("× ")
                if cnt.strip().isdigit() and rest:
                    prefix = cnt + sep
                    clean_intent = rest
            intent_loc = _translate_intent(clean_intent, lang)
            if lang == "de":
                att_s = "mit Anhang" if parts[1] == "met bijlage" else "ohne Anhang"
                ml_s = (
                    "mit Mailinglisten-Merkmal"
                    if parts[2] == "met mailinglijstkenmerk"
                    else "ohne Mailinglisten-Merkmal"
                )
                dir_s = "Antwort" if parts[3] == "antwoord" else "neue Nachricht"
            else:
                att_s = "with attachment" if parts[1] == "met bijlage" else "without attachment"
                ml_s = (
                    "with mailing-list header"
                    if parts[2] == "met mailinglijstkenmerk"
                    else "without mailing-list header"
                )
                dir_s = "reply" if parts[3] == "antwoord" else "new message"
            out_segments.append(f"{prefix}{intent_loc}, {att_s}, {ml_s}, {dir_s}")
        else:
            out_segments.append(seg)
    return "; ".join(out_segments)


def _translate_delta_part(part: str, lang: str) -> str:
    if part == (
        "in eerdere gesprekken werd altijd of juist nooit geantwoord; "
        "de relatiehistorie registreerde een gesprek dat daarvan afweek"
    ):
        return _pick((
            "prior threads were either always or never replied to; relationship history recorded a thread that broke this pattern",
            "frühere Unterhaltungen wurden entweder immer oder nie beantwortet; der Kontaktverlauf verzeichnete eine abweichende Unterhaltung",
        ), lang)
    if part.startswith("nu: "):
        body = part[4:]
        rest = _translate_shape_phrases(body, lang)
        if rest == body:
            rest = _translate_intent(body, lang)
        return f"jetzt: {rest}" if lang == "de" else f"now: {rest}"
    if part.startswith("eerder onder meer: "):
        items = [_translate_intent(x, lang) for x in part[len("eerder onder meer: "):].split(",")]
        rest = ", ".join(items)
        return f"zuvor u. a.: {rest}" if lang == "de" else f"previously including: {rest}"
    if part.startswith("eerder: "):
        rest = _translate_shape_phrases(part[8:], lang)
        return f"zuvor: {rest}" if lang == "de" else f"previously: {rest}"
    if part.startswith("link in dit bericht naar "):
        hosts = part[len("link in dit bericht naar "):]
        return (
            f"Link in dieser Nachricht zu {hosts}" if lang == "de"
            else f"link in this message to {hosts}"
        )
    if (count := _unwrap(
        part,
        "dit bericht heeft een mailinglijstkenmerk; de ",
        " eerdere vastgelegde berichten niet",
    )) and count.isdigit():
        return (
            f"diese Nachricht hat ein Mailinglisten-Merkmal; die {count} zuvor erfassten Nachrichten nicht"
            if lang == "de"
            else f"this message has a mailing-list header; the {count} previously recorded messages did not"
        )
    if (count := _unwrap(
        part,
        "dit bericht heeft geen mailinglijstkenmerk; de ",
        " eerdere vastgelegde berichten wel",
    )) and count.isdigit():
        return (
            f"diese Nachricht hat kein Mailinglisten-Merkmal; die {count} zuvor erfassten Nachrichten schon"
            if lang == "de"
            else f"this message has no mailing-list header; the {count} previously recorded messages did"
        )
    if hosts := _unwrap(
        part,
        "linkdomein gecontroleerd voor dit bericht: ",
        " (eerdere linkdomeinen niet vastgelegd)",
    ):
        return (
            f"Link-Domain für diese Nachricht geprüft: {hosts} (frühere Link-Domains nicht erfasst)"
            if lang == "de"
            else f"link domain checked for this message: {hosts} (prior link domains not recorded)"
        )
    return _translate_shape_phrases(part, lang)


def _translate_reply_line(rest: str, lang: str) -> str:
    if m := _split2(rest, "", " in / ", " uit, nog geen antwoord"):
        a, b = m
        if a.isdigit() and b.isdigit():
            return (
                f"{a} ein / {b} aus, noch keine Antwort" if lang == "de"
                else f"{a} in / {b} out, no reply yet"
            )
    if m := _split3(rest, "", " in / ", " uit, antwoordt ", "% van de tijd"):
        a, b, pct = m
        if a.isdigit() and b.isdigit() and pct.isdigit():
            return (
                f"{a} ein / {b} aus, antwortet in {pct}% der Fälle" if lang == "de"
                else f"{a} in / {b} out, replies {pct}% of the time"
            )
    if m := _split2(rest, "", " in / ", " beantwoord", from_right=False):
        a, tail = m
        if a.isdigit() and (sub := _split2(tail, "", " uit, ", "", from_right=False)):
            b, ratio = sub
            if b.isdigit() and (cd := _split2(ratio, "", " van ", "", from_right=False)):
                c, d = cd
                if c.isdigit() and d.isdigit():
                    return (
                        f"{a} ein / {b} aus, {c} von {d} beantwortet" if lang == "de"
                        else f"{a} in / {b} out, {c} of {d} replied"
                    )
    if m := _split3(rest, "", " in / ", " uit, ", " antwoorden"):
        a, b, c = m
        if a.isdigit() and b.isdigit() and c.isdigit():
            return (
                f"{a} ein / {b} aus, {c} Antworten" if lang == "de"
                else f"{a} in / {b} out, {c} replies"
            )
    if m := _split2(rest, "", " in / ", " uit"):
        a, b = m
        if a.isdigit() and b.isdigit():
            return f"{a} ein / {b} aus" if lang == "de" else f"{a} in / {b} out"
    return rest


def _translate_counting_line(text: str, lang: str) -> str | None:
    if not text.startswith("Baselinetelling (context): "):
        return None
    body = text[len("Baselinetelling (context): "):]
    source_suffix = "; bron: headeroogst"
    has_source = body.endswith(source_suffix)
    if has_source:
        body = body[:-len(source_suffix)]
    as_of = ""
    head, found_as, tail_as = body.rpartition("; peildatum ")
    if found_as and ";" not in tail_as:
        as_of = tail_as
        body = head
    last_seen = ""
    counts_part = body
    c_head, found_ls, ls_val = body.rpartition("; laatst gezien ")
    if found_ls:
        counts_part = c_head
        last_seen = ls_val
    if m := _split2(counts_part, "", " ontvangen / ", " uitgaand (inclusief concepten)"):
        in_n, out_n = m
        if in_n.isdigit() and out_n.isdigit():
            if lang == "de":
                detail = f"{in_n} empfangen / {out_n} gesendet (inkl. Entwürfe)"
                if last_seen:
                    detail += f"; zuletzt gesehen {last_seen}"
            else:
                detail = f"{in_n} received / {out_n} outbound (including drafts)"
                if last_seen:
                    detail += f"; last seen {last_seen}"
        else:
            detail = body
    elif body == "geen_telling — geen actuele telling":
        detail = _pick((
            "no count — no current baseline count",
            "keine Zählung — keine aktuelle Basiszählung",
        ), lang)
    elif body == "telling_verouderd — geen actuele telling":
        detail = _pick((
            "count stale — no current baseline count",
            "Zählung veraltet — keine aktuelle Basiszählung",
        ), lang)
    else:
        detail = body
    if lang == "de":
        out = f"Basiszählung (Kontext): {detail}"
        if as_of:
            out += f"; Stand {as_of}"
        if has_source:
            out += "; Quelle: Header-Erfassung"
        return out
    out = f"Baseline count (context): {detail}"
    if as_of:
        out += f"; as of {as_of}"
    if has_source:
        out += "; source: header harvest"
    return out


def localize_signal_text(text: str, lang: str | None = None) -> str:
    """Translate a canonical Dutch signal/hit/observation line into the active portal language."""
    if not text or not isinstance(text, str):
        return text
    active = active_language(lang)
    if active == "nl":
        return text

    exact = _EXACT_SIGNALS.get(text)
    if exact is not None:
        return _pick(exact, active)

    counted = _translate_counting_line(text, active)
    if counted is not None:
        return counted

    # Display-name impersonation / brand mismatch / lookalike
    if m := _split2(
        text,
        "displaynaam komt overeen met bekend contact op ",
        ", maar mail komt van ",
    ):
        dom, sender = m
        return (
            f"Anzeigename stimmt mit bekanntem Kontakt auf {dom} überein, aber E-Mail kommt von {sender}"
            if active == "de"
            else f"display name matches a known contact at {dom}, but email comes from {sender}"
        )

    if dom := _unwrap(text, "displaynaam-impersonatie van contact op "):
        return (
            f"Anzeigenamen-Imitation eines Kontakts auf {dom}"
            if active == "de"
            else f"display-name impersonation of a contact at {dom}"
        )

    if dom := _unwrap(text, "vrije mail (", ") in de displaynaam van een merk"):
        return (
            f"Freemail ({dom}) im Anzeigenamen einer Marke"
            if active == "de"
            else f"freemail ({dom}) used with a brand display name"
        )

    if dom := _unwrap(text, "displaynaam noemt een merk, domein ", " is niet van dat merk"):
        return (
            f"Anzeigename nennt eine Marke, aber Domain {dom} gehört nicht zu dieser Marke"
            if active == "de"
            else f"display name mentions a brand, but domain {dom} does not belong to that brand"
        )

    if m := _split2(text, "lijken-op-domein ", " ~ "):
        a, b = m
        return (
            f"Ähnliche Domain (Lookalike) {a} ~ {b}"
            if active == "de"
            else f"lookalike domain {a} ~ {b}"
        )

    if a := _unwrap(text, "lijken-op-domein "):
        return (
            f"Ähnliche Domain (Lookalike) {a}"
            if active == "de"
            else f"lookalike domain {a}"
        )

    if m := _split2(text, "lookalike van bekend contactdomein (", " lijkt op ", ")"):
        a, b = m
        return (
            f"Lookalike einer bekannten Kontakt-Domain ({a} ähnelt {b})"
            if active == "de"
            else f"lookalike of known contact domain ({a} resembles {b})"
        )

    # Auth / submission / rspamd
    if m := _split2(
        text,
        "geauthenticeerde inzending als ",
        ", maar From is ",
        " — niet ons eigen domein",
    ):
        sub, dom = m
        return (
            f"authentifizierte Einreichung als {sub}, aber From ist {dom} — nicht unsere eigene Domain"
            if active == "de"
            else f"authenticated submission as {sub}, but From is {dom} — not our own domain"
        )

    if m := _split2(text, "rspamd-score ", " haalt de eigen actiedrempel "):
        sc, th = m
        return (
            f"rspamd-Score {sc} erreicht den konfigurierten Schwellenwert {th}"
            if active == "de"
            else f"rspamd score {sc} reached the action threshold {th}"
        )

    # Links & trackers (strictly linear O(n) via rpartition from the right)
    if host := _unwrap(text, "punycode-host "):
        return f"Punycode-Host {host}" if active == "de" else f"punycode host {host}"

    if host := _unwrap(text, "verkorte link "):
        return f"verkürzter Link {host}" if active == "de" else f"shortened link {host}"

    if text.startswith("linktekst "):
        if m := _split3(text, "linktekst ", " loopt via clicktracker ", " naar ", " (zelfde domein, normaal)"):
            a, h, d = m
            return (
                f"Linktext {a} läuft über Clicktracker {h} zu {d} (gleiche Domain, normal)"
                if active == "de"
                else f"link text {a} goes via click tracker {h} to {d} (same domain, normal)"
            )
        if m := _split2(text, "linktekst ", " loopt naar eigen merkdomein ", " (normaal)"):
            a, d = m
            return (
                f"Linktext {a} verweist auf eigene Marken-Domain {d} (normal)"
                if active == "de"
                else f"link text {a} points to own brand domain {d} (normal)"
            )
        if m := _split3(text, "linktekst ", " wijst via ", " naar "):
            a, h, d = m
            return (
                f"Linktext {a} verweist über {h} auf {d}"
                if active == "de"
                else f"link text {a} points via {h} to {d}"
            )
        if m := _split2(text, "linktekst ", " loopt via eigen trackingdomein ", " (normaal)"):
            a, h = m
            return (
                f"Linktext {a} läuft über eigene Tracking-Domain {h} (normal)"
                if active == "de"
                else f"link text {a} goes via own tracking domain {h} (normal)"
            )
        if m := _split2(text, "linktekst ", " loopt via ESP-clickdomein ", " naar de eigen site (normaal)"):
            a, h = m
            return (
                f"Linktext {a} läuft über ESP-Click-Domain {h} zur eigenen Website (normal)"
                if active == "de"
                else f"link text {a} goes via ESP click domain {h} to own site (normal)"
            )
        if m := _split2(text, "linktekst ", " loopt via goedgekeurde linkhost ", " (normaal)"):
            a, h = m
            return (
                f"Linktext {a} läuft über genehmigten Link-Host {h} (normal)"
                if active == "de"
                else f"link text {a} goes via approved link host {h} (normal)"
            )
        if m := _split2(text, "linktekst ", " loopt via zusterdomein ", " (normaal)"):
            a, h = m
            return (
                f"Linktext {a} läuft über Schwesterdomain {h} (normal)"
                if active == "de"
                else f"link text {a} goes via sister domain {h} (normal)"
            )
        if m := _split2(text, "linktekst ", " wijst naar "):
            a, h = m
            return (
                f"Linktext {a} verweist auf {h}"
                if active == "de"
                else f"link text {a} points to {h}"
            )
        if m := _split2(text, "linktekst ", " -> "):
            a, h = m
            return f"Linktext {a} -> {h}" if active == "de" else f"link text {a} -> {h}"

    # VirusTotal context notes
    if text.startswith("virustotal: ") and " — " in text:
        parts = text.split(" — ")
        out_parts = [parts[0]]
        for p in parts[1:]:
            if ratio := _unwrap(p, "VT-telling onder drempel (", "), geen bewijs"):
                a, slash, b = ratio.partition("/")
                if slash and a.isdigit() and b.isdigit():
                    out_parts.append(
                        f"VT-Zahl unter Schwellenwert ({ratio}), kein Beweis"
                        if active == "de"
                        else f"VT count below threshold ({ratio}), not proof"
                    )
                    continue
            if p == "eigen merk-/infradomein, geen bewijs":
                out_parts.append(_pick((
                    "own brand/infrastructure domain, not proof",
                    "eigene Marken-/Infrastruktur-Domain, kein Beweis",
                ), active))
            elif p == "expliciet vertrouwde relatie, alleen context":
                out_parts.append(_pick((
                    "explicitly trusted contact, context only",
                    "ausdrücklich vertrauter Kontakt, nur Kontext",
                ), active))
            else:
                out_parts.append(p)
        return " — ".join(out_parts)

    # Risky attachment raw token
    if text.startswith("risicobijlage "):
        exts = text[len("risicobijlage "):]
        return f"Riskanter Anhang ({exts})" if active == "de" else f"Risky attachment ({exts})"

    # Relation observations
    if text.startswith("bekend: "):
        rest = _translate_reply_line(text[len("bekend: "):], active)
        return f"bekannt: {rest}" if active == "de" else f"known: {rest}"

    if m := _split2(text, "bekend sinds ", " (", ")", from_right=False):
        ym, kind = m
        if len(ym) == 7 and ym[4] == "-" and ym[:4].isdigit() and ym[5:].isdigit():
            kind_loc = lookup("CONTACT_KINDS", kind, kind, lang=active)
            return (
                f"bekannt seit {ym} ({kind_loc})"
                if active == "de"
                else f"known since {ym} ({kind_loc})"
            )

    if h := _unwrap(text, "antwoordde eerder binnen ", " uur"):
        if _is_decimal(h):
            return (
                f"antwortete zuvor innerhalb von {h} Stunden"
                if active == "de"
                else f"previously replied within {h} hours"
            )

    if days := _unwrap(text, "", " dagen stil (relatie slapend)"):
        if days.isdigit():
            return (
                f"{days} Tage inaktiv (Kontakt ruhend)"
                if active == "de"
                else f"{days} days silent (dormant relationship)"
            )

    if text.startswith("vormen eerder van deze afzender: "):
        seen = text[len("vormen eerder van deze afzender: "):]
        return (
            f"frühere Formate dieses Absenders: {seen}"
            if active == "de"
            else f"prior formats from this sender: {seen}"
        )

    if m := _split2(text, "lijkt het meest op eerder contact van ", " (cosinus ", ")"):
        addr, cos = m
        if _is_decimal(cos):
            return (
                f"ähnelt am ehesten früherem Kontakt von {addr} (Kosinus {cos})"
                if active == "de"
                else f"most similar to prior contact from {addr} (cosine {cos})"
            )

    # Blocked sender notice
    if who := _unwrap(
        text,
        "afzender ",
        " geblokkeerd (kaart) — vloer suspicious, niet automatisch junk, geen rspamd-training. "
        "Ongedaan: zet contact.kind terug (approved_by=card).",
    ):
        if who == "deze afzender":
            who = "dieser Absender" if active == "de" else "this sender"
        return (
            f"Absender {who} blockiert (Karte) — Untergrenze suspicious, kein automatischer Junk, kein rspamd-Training. "
            "Rückgängig: contact.kind zurücksetzen (approved_by=card)."
            if active == "de"
            else f"sender {who} blocked (card) — floor suspicious, not automatic junk, no rspamd training. "
                 "Undo: reset contact.kind (approved_by=card)."
        )

    # Deviation texts with " — delta" suffix
    for prefix, trans in (
        ("eerste keer deze vorm bij deze afzender", _EXACT_SIGNALS["eerste keer deze vorm bij deze afzender"]),
        ("intentie nieuw voor deze afzender", _EXACT_SIGNALS["intentie nieuw voor deze afzender"]),
        ("antwoordpatroon gebroken", _EXACT_SIGNALS["antwoordpatroon gebroken"]),
        ("relatie was slapend geworden", _EXACT_SIGNALS["relatie was slapend geworden"]),
        ("eerste contact van deze afzender", _EXACT_SIGNALS["eerste contact van deze afzender"]),
    ):
        if text.startswith(prefix + " — "):
            rest = text[len(prefix) + 3:]
            delta_parts = [_translate_delta_part(p, active) for p in rest.split(" — ")]
            return _pick(trans, active) + " — " + " — ".join(delta_parts)

    if text.startswith("eigen domein, wijkt af: "):
        items = [localize_signal_text(p.strip(), active) for p in text[len("eigen domein, wijkt af: "):].split(",")]
        return (
            "eigene Domain, weicht ab: " + ", ".join(items)
            if active == "de"
            else "own domain, deviates: " + ", ".join(items)
        )

    if text.startswith("afwijkend gedrag: "):
        rest = text[len("afwijkend gedrag: "):]
        return f"abweichendes Verhalten: {rest}" if active == "de" else f"anomalous behavior: {rest}"

    # Payment & bill warnings
    if text.startswith("IBAN-afwijking: "):
        expl = text[len("IBAN-afwijking: "):]
        expl_pair = _PAYMENT_EXPLANATIONS.get(expl)
        expl_loc = _pick(expl_pair, active) if expl_pair else expl
        return f"IBAN-Abweichung: {expl_loc}" if active == "de" else f"IBAN deviation: {expl_loc}"

    if m := _split2(text, "IBAN gewijzigd — ", " nu ", "."):
        payee, iban = m
        return (
            f"IBAN geändert — {payee} jetzt {iban}."
            if active == "de"
            else f"IBAN changed — {payee} now {iban}."
        )

    if m := _split2(text, "Afwijkend bedrag — ", " € ", ", eerder veel anders."):
        payee, amt = m
        if _is_decimal(amt):
            return (
                f"Ungewöhnlicher Betrag — {payee} € {amt}, zuvor deutlich anders."
                if active == "de"
                else f"Unusual amount — {payee} € {amt}, significantly different from prior bills."
            )

    # Public intel, infra drift, QR, hidden content, thread pivot, style drift, attachments, SaaS, packs
    if dom := _unwrap(text, "wegwerp-e-maildomein (", ")"):
        return f"Wegwerf-E-Mail-Domain ({dom})" if active == "de" else f"disposable email domain ({dom})"

    if host := _unwrap(text, "bekend phishing-adres op gedeeld platform (OpenPhish: ", ")"):
        return (
            f"bekannte Phishing-Adresse auf geteilter Plattform (OpenPhish: {host})"
            if active == "de"
            else f"known phishing host on shared platform (OpenPhish: {host})"
        )

    if host := _unwrap(text, "bekend phishing-adres (OpenPhish: ", ")"):
        return (
            f"bekannte Phishing-Adresse (OpenPhish: {host})"
            if active == "de"
            else f"known phishing host (OpenPhish: {host})"
        )

    if text.startswith("infrastructuur-/taalafwijking: "):
        detail = text[len("infrastructuur-/taalafwijking: "):]
        if detail == "onbekende verzendinfrastructuur of taalwissel":
            detail = _pick((
                "unknown sending infrastructure or language shift",
                "unbekannte Versand-Infrastruktur oder Sprachwechsel",
            ), active)
        return (
            f"Infrastruktur-/Sprachabweichung: {detail}"
            if active == "de"
            else f"infrastructure/language drift: {detail}"
        )

    if m := _split2(text, "QR-code lookalike-domein (", " lijkt op ", ")"):
        a, b = m
        return (
            f"QR-Code Lookalike-Domain ({a} ähnelt {b})"
            if active == "de"
            else f"QR code lookalike domain ({a} resembles {b})"
        )

    if dom := _unwrap(text, "QR-code punycode-domein (", ")"):
        return f"QR-Code Punycode-Domain ({dom})" if active == "de" else f"QR code punycode domain ({dom})"

    if text.startswith("QR-code met externe link in bijlage/afbeelding: "):
        hosts = text[len("QR-code met externe link in bijlage/afbeelding: "):]
        return (
            f"QR-Code mit externem Link in Anhang/Bild: {hosts}"
            if active == "de"
            else f"QR code with external link in attachment/image: {hosts}"
        )

    if hosts := _unwrap(text, "QR-code naar eigen domein in bijlage/afbeelding: ", " (normaal)"):
        return (
            f"QR-Code zur eigenen Domain in Anhang/Bild: {hosts} (normal)"
            if active == "de"
            else f"QR code to own domain in attachment/image: {hosts} (normal)"
        )

    if detail := _unwrap(text, "vermoedelijke prompt-injectie in mailinhoud (", ")"):
        if detail == "instructie-override of delimiter-smokkel":
            detail = _pick((
                "instruction override or delimiter smuggling",
                "Anweisungs-Override oder Delimiter-Schmuggel",
            ), active)
        return (
            f"vermutete Prompt-Injection im E-Mail-Inhalt ({detail})"
            if active == "de"
            else f"suspected prompt injection in email content ({detail})"
        )

    if text.startswith("verborgen inhoud gedetecteerd: "):
        rest = text[len("verborgen inhoud gedetecteerd: "):]
        rest = rest.replace("verborgen HTML-tekst", "verborgener HTML-Text" if active == "de" else "hidden HTML text")
        rest = rest.replace("onzichtbare/BiDi-tekens", "unsichtbare/BiDi-Zeichen" if active == "de" else "invisible/BiDi characters")
        rest = rest.replace(" en ", " und " if active == "de" else " and ")
        return (
            f"verborgener Inhalt erkannt: {rest}"
            if active == "de"
            else f"hidden content detected: {rest}"
        )

    if text.startswith("thread-afwijking: "):
        detail = text[len("thread-afwijking: "):]
        if detail == "CC-deelnemers weggevallen uit lopende thread":
            detail = _pick((
                "CC participants dropped from ongoing thread",
                "CC-Teilnehmer aus laufendem Thread entfernt",
            ), active)
        elif detail == "onbekende afzender of domeinwissel in bestaande thread":
            detail = _pick((
                "unknown sender or domain shift in existing thread",
                "unbekannter Absender oder Domainwechsel in bestehendem Thread",
            ), active)
        elif dropped := _unwrap(detail, "CC-deelnemers weggevallen (", ")"):
            detail = (
                f"CC-Teilnehmer weggefallen ({dropped})"
                if active == "de"
                else f"CC participants dropped ({dropped})"
            )
        return f"Thread-Abweichung: {detail}" if active == "de" else f"thread anomaly: {detail}"

    if text.startswith("stijlafwijking afzender: "):
        detail = text[len("stijlafwijking afzender: "):]
        if detail == "stijl- of opmaakafwijking ten opzichte van eerdere mails van deze afzender":
            detail = _pick((
                "style or formatting shift compared to prior emails from this sender",
                "Stil- oder Formatabweichung gegenüber früheren E-Mails dieses Absenders",
            ), active)
        return f"Absender-Stilabweichung: {detail}" if active == "de" else f"sender style drift: {detail}"

    if text.startswith("actieve of schadelijke inhoud in bijlage: "):
        kinds = text[len("actieve of schadelijke inhoud in bijlage: "):]
        return (
            f"aktiver oder schädlicher Inhalt im Anhang: {kinds}"
            if active == "de"
            else f"active or malicious content in attachment: {kinds}"
        )

    if text.startswith("externe link in bijlage: "):
        hosts = text[len("externe link in bijlage: "):]
        return f"externer Link im Anhang: {hosts}" if active == "de" else f"external link in attachment: {hosts}"

    if text.startswith("verkorte link in bijlage: "):
        hosts = text[len("verkorte link in bijlage: "):]
        return f"verkürzter Link im Anhang: {hosts}" if active == "de" else f"shortened link in attachment: {hosts}"

    if text.startswith("nieuw gedeeld SaaS-/bestandsplatform in link: "):
        hosts = text[len("nieuw gedeeld SaaS-/bestandsplatform in link: "):]
        return (
            f"neue geteilte SaaS-/Datei-Plattform im Link: {hosts}"
            if active == "de"
            else f"novel shared SaaS/file-hosting platform in link: {hosts}"
        )

    if m := _split2(text, "bekend aanvalspatroon (", "): ", "", from_right=False):
        rid, desc = m
        if ")" not in rid:
            return (
                f"bekanntes Angriffsmuster ({rid}): {desc}"
                if active == "de"
                else f"known attack pattern ({rid}): {desc}"
            )

    # RDAP domain age hit (if present in hits)
    if text.startswith("Domein "):
        m_age = _YOUNG_DOMAIN_RE.fullmatch(text if text.endswith(".") else text + ".")
        if m_age:
            dom, days, lim = m_age.groups()
            return (
                f"Domain {dom} wurde erst vor {days} Tagen registriert (<{lim} Tage)."
                if active == "de"
                else f"Domain {dom} was registered only {days} days ago (<{lim} days)."
            )

    return text


def _translate_block_reason(reason: str, lang: str) -> str:
    pair = _BLOCK_REASONS.get(reason)
    if pair is not None:
        return _pick(pair, lang)
    if reason.startswith("actief verzoek: "):
        asks = reason[len("actief verzoek: "):]
        return f"aktive Anfrage: {asks}" if lang == "de" else f"active request: {asks}"
    return reason


_FIXED_TRAILING_CLAUSES: tuple[str, ...] = (
    " Extern dagbudget bereikt (10/10); jij beslist.",
    " Dit bewijst geen eigendom of veiligheid.",
    " Geen nieuwe externe controle; jij beslist.",
)


def _strip_trailing_clauses(text: str) -> tuple[str, str]:
    """Iteratively peel known deterministic trailing sentences in strictly O(n) time."""
    rest = text
    clauses: list[str] = []
    while rest:
        matched = False
        for fixed in _FIXED_TRAILING_CLAUSES:
            if rest.endswith(fixed):
                clauses.append(fixed)
                rest = rest[:-len(fixed)]
                matched = True
                break
        if matched:
            continue
        for dns_tail in (": adres gevonden.", ": geen bruikbaar antwoord."):
            if rest.endswith(dns_tail):
                head = rest[:-len(dns_tail)]
                before, sep, dom = head.rpartition(" DNS voor ")
                if sep and dom and len(dom) <= 255 and not any(c.isspace() or c == ":" for c in dom):
                    clauses.append(sep + dom + dns_tail)
                    rest = before
                    matched = True
                    break
        if matched:
            continue
        if rest.endswith(" dagen)."):
            before, sep, tail = rest.rpartition(" Domein ")
            if sep and _YOUNG_DOMAIN_RE.fullmatch("Domein " + tail):
                clauses.append(sep + tail)
                rest = before
                continue
        break
    if not clauses:
        return text, ""
    clauses.reverse()
    return rest, "".join(clauses)


def _translate_composite_clauses(text: str, active: str) -> str:
    out = text
    out = out.replace(
        "Geen positief bewijs dat de waarschuwing verklaart.",
        _pick((
            "No positive evidence explaining away the warning.",
            "Kein positiver Nachweis, der die Warnung entkräftet.",
        ), active),
    )
    out = out.replace(
        "Extern dagbudget bereikt (10/10); jij beslist.",
        _pick((
            "Daily external lookup budget reached (10/10); your decision.",
            "Tägliches externes Abfragebudget erreicht (10/10); Sie entscheiden.",
        ), active),
    )
    out = out.replace(
        "Dit bewijst geen eigendom of veiligheid.",
        _pick((
            "This does not prove ownership or safety.",
            "Dies beweist weder Eigentümerschaft noch Sicherheit.",
        ), active),
    )
    out = out.replace(
        "Geen nieuwe externe controle; jij beslist.",
        _pick((
            "No new external lookup performed; your decision.",
            "Keine neue externe Prüfung durchgeführt; Sie entscheiden.",
        ), active),
    )
    if "DNS voor " in out:
        out = _DNS_FOUND_RE.sub(
            r"DNS für \1: Adresse gefunden." if active == "de" else r"DNS for \1: address found.",
            out,
        )
        out = _DNS_NONE_RE.sub(
            r"DNS für \1: keine brauchbare Antwort." if active == "de" else r"DNS for \1: no usable answer.",
            out,
        )
    if "Domein " in out and " dagen geleden geregistreerd (<" in out:
        out = _YOUNG_DOMAIN_RE.sub(
            (
                r"Domain \1 wurde erst vor \2 Tagen registriert (<\3 Tage)."
                if active == "de"
                else r"Domain \1 was registered only \2 days ago (<\3 days)."
            ),
            out,
        )
    return out


def localize_research_text(text: str, lang: str | None = None) -> str:
    """Translate deterministic Dutch research summaries and dossier findings into EN or DE."""
    if not text or not isinstance(text, str):
        return text
    active = active_language(lang)
    if active == "nl":
        return text

    # Tier-3 dossier exact summary
    t3 = _TIER3_SUMMARIES.get(text)
    if t3 is not None:
        return _pick(t3, active)

    # Tier-3 dossier finding templates
    if text == (
        "Lokale toets van opgeslagen besluitbewijs en relatiehistorie. "
        "Geen externe verificatie of hercontrole van bijlagen. "
        "Controleer order, betaling of zending via een bekend kanaal."
    ):
        return _pick((
            "Local review of recorded decision evidence and relationship history. "
            "No external verification or re-inspection of attachments. "
            "Verify any order, payment, or shipment via a known channel.",
            "Lokale Prüfung gespeicherter Entscheidungsbelege und des Kontaktverlaufs. "
            "Keine externe Verifizierung oder erneute Prüfung von Anhängen. "
            "Prüfen Sie Bestellung, Zahlung oder Sendung über einen bekannten Kanal.",
        ), active)

    if text.startswith("Aanleiding: "):
        reason = text[len("Aanleiding: "):]
        if reason == "handmatig aangevraagd":
            reason = "manuell angefordert" if active == "de" else "manually requested"
        else:
            reason = localize_signal_text(reason, active)
        return f"Auslöser: {reason}" if active == "de" else f"Trigger: {reason}"

    if text.startswith("Vastgelegd signaal: "):
        hit = localize_signal_text(text[len("Vastgelegd signaal: "):], active)
        return f"Erfasstes Signal: {hit}" if active == "de" else f"Recorded signal: {hit}"

    # Phase 2 local investigation exact/prefixed summaries
    if text == "Alleen een vormmarkering; geen verhoogd risiconiveau.":
        return _pick((
            "Format highlight only; no elevated risk level.",
            "Nur eine Formatmarkierung; kein erhöhtes Risikoniveau.",
        ), active)

    if text == "Verhoogd risico; controleer de oorspronkelijke signalen.":
        return _pick((
            "Elevated risk; review the original signals.",
            "Erhöhtes Risiko; prüfen Sie die ursprünglichen Signale.",
        ), active)

    if text.startswith("Hard signaal blijft staan: "):
        rest = text[len("Hard signaal blijft staan: "):]
        head, raw_tail = _strip_trailing_clauses(rest)
        tail = _translate_composite_clauses(raw_tail, active) if raw_tail else ""
        raw_items = head.split("; ")
        loc_items = "; ".join(localize_signal_text(item, active) for item in raw_items)
        prefix = "Hartes Signal bleibt bestehen: " if active == "de" else "Hard signal remains in place: "
        return f"{prefix}{loc_items}{tail}"

    if m := _split2(text, "VirusTotal: ", " scanners melden misbruik bij ", ".", from_right=False):
        n, host = m
        if n.isdigit():
            return (
                f"VirusTotal: {n} Scanner melden Missbrauch bei {host}."
                if active == "de"
                else f"VirusTotal: {n} scanners report abuse for {host}."
            )

    # AI second-opinion wrapper templates (strictly O(n) string partitioning)
    if text.startswith("AI second-opinion ("):
        body = text[len("AI second-opinion ("):]
        if body.endswith("); jij beslist."):
            inner = body[:-len("); jij beslist.")]
            pct, found_leg, rest = inner.partition("% legitiem): ")
            if found_leg and pct.isdigit():
                summary, found_blk, block_reason = rest.rpartition(" Niet automatisch verlaagd (")
                if found_blk and ")" not in block_reason:
                    br = _translate_block_reason(block_reason, active)
                    return (
                        f"KI-Zweitbewertung ({pct}% legitim): {summary} Nicht automatisch herabgestuft ({br}); Sie entscheiden."
                        if active == "de"
                        else f"AI second opinion ({pct}% legitimate): {summary} Not automatically lowered ({br}); your decision."
                    )
        pct, found_susp, summary = body.partition("% verdacht): ")
        if found_susp and pct.isdigit():
            return (
                f"KI-Zweitbewertung ({pct}% verdächtig): {summary}"
                if active == "de"
                else f"AI second opinion ({pct}% suspicious): {summary}"
            )
        if body.startswith("onbeslist): "):
            summary = body[len("onbeslist): "):]
            return (
                f"KI-Zweitbewertung (unentschieden): {summary}"
                if active == "de"
                else f"AI second opinion (undecided): {summary}"
            )

    if err := _unwrap(text, "AI second-opinion tijdelijk niet beschikbaar (", "); jij beslist."):
        if ")" not in err:
            return (
                f"KI-Zweitbewertung vorübergehend nicht verfügbar ({err}); Sie entscheiden."
                if active == "de"
                else f"AI second opinion temporarily unavailable ({err}); your decision."
            )

    # Composite deterministic summary (base sentence + optional DNS/RDAP/budget clauses)
    out = _translate_composite_clauses(text, active)
    if out != text:
        return out

    return localize_signal_text(text, active)
