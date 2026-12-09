"""No-op / log-only notification backend for portal-only and headless deployments."""
from __future__ import annotations

import json
import sys

from .base import (
    Notifier,
    NotifyRoutingError,
    deterministic_txn_id,
    enforce_operator_guard,
)


class NoneNotifier(Notifier):
    """Portal-only / log-only backend: enforces operator guards and logs redacted metadata."""

    backend = "none"

    def resolve_destination(self, recipient: str, *, environ=None) -> str:
        key = str(recipient or "").strip().lower()
        if not key:
            raise NotifyRoutingError("unknown notification recipient")
        return f"none:{key}"

    def verify_destination(self, recipient: str, destination: str, *, environ=None) -> None:
        if self.resolve_destination(recipient, environ=environ) != destination:
            raise NotifyRoutingError("decision destination changed")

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
        tid = deterministic_txn_id(destination, text, txn_key=txn_key)
        receipt = f"none:{tid}"
        if receipt_hook is not None:
            receipt_hook({"http_status": 200})
        # Never log raw message body; emit only redacted operational metadata.
        print(
            json.dumps(
                {
                    "notifier": "none",
                    "recipient": str(recipient).strip().lower(),
                    "receipt": receipt,
                    "bytes": len(text.encode("utf-8")),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
            flush=True,
        )
        return receipt
