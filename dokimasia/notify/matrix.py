"""Matrix notification backend delegating directly to dokimasia.matrix_send."""
from __future__ import annotations

import os
import time
from urllib.parse import quote

from .. import instance as _instance
from .. import matrix_send as ms
from .base import (
    Notifier,
    NotifyConfigError,
    active_valid_recipients,
    enforce_operator_guard,
    resolve_secret,
)


class MatrixNotifier(Notifier):
    """Config-driven Matrix backend preserving exact DM verification and event readback."""

    backend = "matrix"

    def _configured_recipients(self, *, environ=None) -> tuple[str, ...]:
        env = os.environ if environ is None else environ
        if self._inst is not None or _instance.has_explicit_instance(env=env):
            cfg = self._instance(environ=env)
            m_recips = cfg.notifications.matrix.recipients
            if m_recips:
                return tuple(sorted(m_recips))
            return tuple(
                sorted(
                    r for r in active_valid_recipients(inst=cfg, environ=env)
                    if "matrix" in cfg.notifications.backends_for(r)
                )
            )
        return active_valid_recipients(inst=self._inst, environ=env)

    def resolve_destination(self, recipient: str, *, environ=None) -> str:
        if self._inst is not None:
            key = str(recipient or "").strip().lower()
            recips = self._inst.notifications.matrix.recipients
            if key in recips and recips[key].room_env:
                room = resolve_secret(recips[key].room_env, inst=self._inst, environ=environ)
                if not room:
                    raise NotifyConfigError(f"{recips[key].room_env} missing for {key!r}")
                return room
            if recips:
                raise NotifyConfigError(f"no matrix recipient configured for {key!r}")
        if environ is None:
            return ms.room_for(recipient)
        return ms.room_for(recipient, environ=environ)

    def verify_destination(self, recipient: str, destination: str, *, environ=None) -> None:
        if environ is None:
            ms.require_private_dm(recipient, destination)
        else:
            ms.require_private_dm(recipient, destination, environ=environ)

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
        kwargs: dict = {}
        if txn_key is not None:
            kwargs["txn_key"] = txn_key
        if receipt_hook is not None:
            kwargs["receipt_hook"] = receipt_hook
        if metadata is not None:
            kwargs["metadata"] = metadata
        if test:
            kwargs["test"] = True
        if synthetic:
            kwargs["synthetic"] = True
        if message_kind is not None:
            kwargs["message_kind"] = message_kind
        elif operator_only:
            kwargs["message_kind"] = "ops"
        if environ is not None:
            kwargs["environ"] = environ
        return ms.send(destination, text, **kwargs)

    def send(
        self,
        recipient: str,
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
        kwargs: dict = {}
        if txn_key is not None:
            kwargs["txn_key"] = txn_key
        if receipt_hook is not None:
            kwargs["receipt_hook"] = receipt_hook
        if metadata is not None:
            kwargs["metadata"] = metadata
        if test:
            kwargs["test"] = True
        if synthetic:
            kwargs["synthetic"] = True
        if message_kind is not None:
            kwargs["message_kind"] = message_kind
        elif operator_only:
            kwargs["message_kind"] = "ops"
        if environ is not None:
            kwargs["environ"] = environ
        return ms.send_to(recipient, text, **kwargs)

    def send_verified(
        self,
        recipient: str,
        text: str,
        *,
        txn_key: str | None = None,
        operator_only: bool = True,
        environ=None,
    ) -> dict:
        enforce_operator_guard(
            recipient,
            text,
            operator_only=operator_only,
            inst=self._inst,
            environ=environ,
        )
        room = self.resolve_destination(recipient, environ=environ)
        eid = (
            ms.send(room, text, txn_key=txn_key)
            if environ is None
            else ms.send(room, text, txn_key=txn_key, environ=environ)
        )
        _, token = ms.credentials() if environ is None else ms.credentials(environ=environ)
        base = ms.homeserver() if environ is None else ms.homeserver(environ=environ)
        status, event = ms._request(
            "GET",
            "/_matrix/client/v3/rooms/" + quote(room, safe="") + "/event/" + quote(eid, safe=""),
            token=token,
            base=base,
        )
        if status != 200 or event.get("content", {}).get("body") != text:
            raise RuntimeError("Matrix event readback failed")
        return {"event_id": eid, "http": status, "matched": True, "verified_at": time.time()}
