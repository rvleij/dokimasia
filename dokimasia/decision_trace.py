"""Record observations at decision sites. No mail, policy execution or provider I/O."""
from contextlib import contextmanager
from contextvars import ContextVar
from hashlib import sha256
import json

from . import telemetry

_purpose = ContextVar('decision_evaluation', default='initial')


def enabled():
    return telemetry.recording()


@contextmanager
def evaluation(purpose):
    token = _purpose.set(purpose)
    try:
        yield
    finally:
        _purpose.reset(token)


def check(name, outcome, reason, **fields):
    if enabled():
        telemetry.event('check', outcome, name=name, reason=reason, purpose=_purpose.get(), **fields)


def transition(name, reason, **fields):
    if enabled():
        telemetry.event('decision_transition', name=name, reason=reason, purpose=_purpose.get(), **fields)


def context(**fields):
    if enabled():
        telemetry.event('decision_context', schema=1, policy=1, **fields)


def model(role, reported):
    # The wire response may contain a deployment name. Only known public
    # snapshots survive validation. A configured alias alone proves no revision.
    context(role=role, model=reported, template=1)


def pack_revision(domains, rules):
    content = json.dumps([sorted(domains), rules], sort_keys=True, separators=(',', ':'))
    return sha256(content.encode('utf-8')).hexdigest()[:16]


def packs(settings, domains, rules):
    if not enabled():
        return
    try:
        if settings.custom_saas_file or settings.custom_tactic_file:
            # Never fingerprint private rules, domain lists or customer overrides.
            context(packs='custom', pack_revision='unknown')
        elif not settings.saas_packs and not settings.tactic_packs:
            context(packs='disabled')
        else:
            context(packs='built_in', pack_revision=pack_revision(domains, rules))
    except Exception:
        packs_failed()


def packs_failed():
    context(packs='unavailable', pack_revision='unknown')
