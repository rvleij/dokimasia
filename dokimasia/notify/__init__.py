"""Pluggable notification backends for Dokimasia (matrix, ntfy, webhook, telegram, none)."""
from __future__ import annotations

import os

from .. import baseline as _baseline
from .. import instance as _instance
from .base import (
    Notifier,
    NotifyConfigError,
    NotifyError,
    NotifyRoutingError,
    SEVERITY_RANK,
    active_operator_recipients,
    active_valid_recipients,
    destination_fingerprint,
    deterministic_txn_id,
    enforce_distinct_destinations,
    enforce_operator_guard,
    should_push,
)
from .matrix import MatrixNotifier
from .none import NoneNotifier
from .ntfy import NtfyNotifier
from .telegram import TelegramNotifier
from .webhook import WebhookNotifier

MATRIX_ENV = "DOKIMASIA_MATRIX"

_BACKENDS: dict[str, type[Notifier]] = {
    "matrix": MatrixNotifier,
    "ntfy": NtfyNotifier,
    "webhook": WebhookNotifier,
    "telegram": TelegramNotifier,
    "none": NoneNotifier,
}


class MultiNotifier(Notifier):
    """Fan-out notifier delivering to multiple configured backends for one recipient.

    Preserves Dokimasia's operator-only guard, distinct-destination privacy boundary,
    and deterministic transaction IDs across every sub-backend.
    """

    backend = "multi"

    def __init__(self, notifiers: tuple[Notifier, ...], *, inst=None) -> None:
        super().__init__(inst=inst)
        if not notifiers:
            raise NotifyConfigError("MultiNotifier requires at least one backend")
        self._notifiers = notifiers

    def _check_sub_distinct(self, sub: Notifier, recipient: str, *, environ=None) -> str:
        return enforce_distinct_destinations(sub, recipient, inst=self._inst, environ=environ)

    def resolve_destination(self, recipient: str, *, environ=None) -> str:
        parts = [
            f"{n.backend}={self._check_sub_distinct(n, recipient, environ=environ)}"
            for n in self._notifiers
        ]
        return "multi:" + "|".join(parts)

    def verify_destination(self, recipient: str, destination: str, *, environ=None) -> None:
        if self.resolve_destination(recipient, environ=environ) != destination:
            raise NotifyRoutingError("decision destination changed")
        for n in self._notifiers:
            n.verify_destination(recipient, self._check_sub_distinct(n, recipient, environ=environ), environ=environ)

    def send_to_destination(
        self,
        recipient: str,
        destination: str,
        text: str,
        *,
        txn_key: str | None = None,
        operator_only: bool = False,
        metadata=None,
        test: bool = False,
        synthetic: bool = False,
        message_kind: str | None = None,
        severity: str | None = None,
        click_url: str | None = None,
        receipt_hook=None,
        environ=None,
    ) -> str:
        enforce_operator_guard(
            recipient,
            text,
            operator_only=operator_only,
            metadata=metadata,
            test=test,
            synthetic=synthetic,
            message_kind=message_kind,
            inst=self._inst,
            environ=environ,
        )
        if self.resolve_destination(recipient, environ=environ) != destination:
            raise NotifyRoutingError("decision destination changed")
        receipts: list[str] = []
        last_proof: dict = {}
        for n in self._notifiers:
            sub_dest = n.resolve_destination(recipient, environ=environ)
            sub_txn = f"{txn_key}:{n.backend}" if txn_key else None
            sub_proof: dict = {}
            ev = n.send_to_destination(
                recipient,
                sub_dest,
                text,
                txn_key=sub_txn,
                operator_only=operator_only,
                metadata=metadata,
                test=test,
                synthetic=synthetic,
                message_kind=message_kind,
                severity=severity,
                click_url=click_url,
                receipt_hook=sub_proof.update,
                environ=environ,
            )
            receipts.append(f"{n.backend}:{ev}")
            if sub_proof:
                last_proof = sub_proof
        if receipt_hook is not None and last_proof:
            receipt_hook(last_proof)
        return "|".join(receipts)


def _matrix_setting(*, env=None) -> str:
    environ = os.environ if env is None else env
    direct = str(environ.get(MATRIX_ENV, "")).strip()
    if direct:
        return direct
    env_path = _instance.env_file_path(env=environ) or _baseline.DOTENV
    return _baseline._dotenv(env_path, MATRIX_ENV)


def backend_name(*, inst=None, environ=None, recipient: str | None = None) -> str:
    """Return the active notification backend name ('matrix' in legacy mode)."""
    names = backends_for_recipient(recipient, inst=inst, environ=environ)
    return names[0] if len(names) == 1 else "multi"


def backends_for_recipient(recipient: str | None = None, *, inst=None, environ=None) -> tuple[str, ...]:
    """Return configured notification backend name(s) for `recipient` (or global default)."""
    env = os.environ if environ is None else environ
    if inst is not None:
        return inst.notifications.backends_for(recipient)
    if _instance.has_explicit_instance(env=env):
        return _instance.current_instance(env=env).notifications.backends_for(recipient)
    return ("matrix",)


def notifications_ready(*, inst=None, environ=None, recipient: str | None = None) -> bool:
    """Whether the active notification transport is enabled for ops/decision delivery.

    - Legacy mode (no explicit InstanceConfig): preserves exact `matrix_on()` gate.
    - Explicit InstanceConfig:
      - `none`, `ntfy`, `webhook`, `telegram`: ready without Matrix.
      - `matrix`: ready unless `DOKIMASIA_MATRIX` is explicitly set to an off value.
      - Multi-backend recipients: ready if at least one configured backend is ready.
    """
    env = os.environ if environ is None else environ
    if inst is None and not _instance.has_explicit_instance(env=env):
        raw = _matrix_setting(env=env).strip().lower()
        if raw in ("", "off", "0", "false", "no"):
            return False
        if raw in ("on", "1", "true", "yes"):
            return True
        raise ValueError(f"{MATRIX_ENV}={raw!r}: onbekende stand — gebruik 'on' of 'off'")
    names = backends_for_recipient(recipient, inst=inst, environ=env)
    ready_any = False
    for name in names:
        if name == "matrix":
            raw = _matrix_setting(env=env).strip().lower()
            if raw in ("off", "0", "false", "no"):
                continue
            if raw and raw not in ("on", "1", "true", "yes"):
                raise ValueError(f"{MATRIX_ENV}={raw!r}: onbekende stand — gebruik 'on' of 'off'")
            ready_any = True
        elif name in _BACKENDS:
            ready_any = True
    return ready_any


def get_notifier(*, inst=None, environ=None, recipient: str | None = None) -> Notifier:
    """Instantiate the configured Notifier backend(s) for `recipient` (fail closed on unknown)."""
    env = os.environ if environ is None else environ
    names = backends_for_recipient(recipient, inst=inst, environ=env)
    if len(names) > 1 and "matrix" in names:
        raw_matrix = _matrix_setting(env=env).strip().lower()
        if raw_matrix in ("off", "0", "false", "no"):
            filtered = tuple(n for n in names if n != "matrix")
            if filtered:
                names = filtered
    built: list[Notifier] = []
    for name in names:
        cls = _BACKENDS.get(name)
        if cls is None:
            raise NotifyConfigError(f"unsupported notification backend: {name!r}")
        built.append(cls(inst=inst))
    if len(built) == 1:
        return built[0]
    return MultiNotifier(tuple(built), inst=inst)


__all__ = [
    "MatrixNotifier",
    "MultiNotifier",
    "NoneNotifier",
    "Notifier",
    "NotifyConfigError",
    "NotifyError",
    "NotifyRoutingError",
    "NtfyNotifier",
    "SEVERITY_RANK",
    "TelegramNotifier",
    "WebhookNotifier",
    "active_operator_recipients",
    "active_valid_recipients",
    "backend_name",
    "backends_for_recipient",
    "destination_fingerprint",
    "deterministic_txn_id",
    "enforce_distinct_destinations",
    "enforce_operator_guard",
    "get_notifier",
    "notifications_ready",
    "should_push",
]
