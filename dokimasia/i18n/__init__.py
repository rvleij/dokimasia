"""Localization registry for Dokimasia (`en` default, `nl`, `de`, and `fr` supported).

Language resolution order:
1. Explicit ``lang`` argument passed to ``t()`` / ``lookup()`` / ``active_language()``.
2. Request-scoped language override set via ``use_language()`` (e.g. portal cookie switcher).
3. ``dokimasia.instance.current_instance().instance.language`` (defaults to ``en``).
"""
from __future__ import annotations

import contextlib
import contextvars
from typing import Any, Iterator

from . import de, en, fr, nl

SUPPORTED = ("en", "nl", "de", "fr")
CATALOGS: dict[str, dict[str, Any]] = {
    "en": en.STRINGS,
    "nl": nl.STRINGS,
    "de": de.STRINGS,
    "fr": fr.STRINGS,
}

_REQUEST_LANG: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "dokimasia_request_lang", default=None
)


def normalize_language(lang: str | None) -> str:
    code = (lang or "").strip().lower()
    if code in CATALOGS:
        return code
    if code.startswith("nl"):
        return "nl"
    if code.startswith("de"):
        return "de"
    if code.startswith("fr"):
        return "fr"
    return "en"


@contextlib.contextmanager
def use_language(lang: str | None) -> Iterator[str | None]:
    """Temporarily bind an active language for the current execution/request context."""
    val = normalize_language(lang) if lang else None
    token = _REQUEST_LANG.set(val)
    try:
        yield val
    finally:
        _REQUEST_LANG.reset(token)


def active_language(lang: str | None = None) -> str:
    if lang is not None:
        return normalize_language(lang)
    req_lang = _REQUEST_LANG.get()
    if req_lang is not None:
        return req_lang
    from .. import instance as _instance
    if _instance.has_explicit_instance():
        return normalize_language(_instance.current_instance().instance.language)
    return "en"


def catalog(lang: str | None = None) -> dict[str, Any]:
    return CATALOGS.get(active_language(lang), en.STRINGS)


def t(key: str, *, lang: str | None = None, **kwargs: Any) -> str:
    """Return a localized template string, falling back to English if missing."""
    cat = catalog(lang)
    raw = cat.get(key)
    if raw is None:
        raw = en.STRINGS.get(key, key)
    text = str(raw)
    if kwargs:
        return text.format(**kwargs)
    return text


def lookup(table: str, key: str, default: Any = None, *, lang: str | None = None) -> Any:
    """Return an entry from a localized mapping table (e.g. ``VERDICT_META``)."""
    cat = catalog(lang)
    mapping = cat.get(table)
    if isinstance(mapping, dict) and key in mapping:
        return mapping[key]
    fallback = en.STRINGS.get(table)
    if isinstance(fallback, dict) and key in fallback:
        return fallback[key]
    return default


def contact_counts(received, sent, *, lang: str | None = None) -> str:
    """Render the available counts by direction, preserving measured zeroes."""
    return " · ".join(
        t(key, n=count, lang=lang)
        for key, count in (("contact.count.received", received), ("contact.count.sent", sent))
        if type(count) is int and count >= 0
    )
