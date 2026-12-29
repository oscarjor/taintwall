"""HMAC-SHA256 signed, scope-bound, single-use Capability Tokens."""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import os
import secrets
import uuid
from datetime import timedelta

from taintwall.storage import TaintStore
from taintwall.types import CapabilityToken, SinkKind, utc_now


class CapabilityAuthority:
    """Issues and verifies cryptographic capability tokens for human-approved exceptions."""

    def __init__(self, store: TaintStore, signing_secret: bytes | None = None) -> None:
        self._store = store
        if signing_secret is not None:
            self._secret = signing_secret
        else:
            env_secret = os.environ.get("TAINTWALL_CAPABILITY_SECRET")
            self._secret = env_secret.encode("utf-8") if env_secret else secrets.token_bytes(32)

    def _compute_signature(
        self,
        *,
        token_id: str,
        session_id: str,
        sink_kind: SinkKind,
        target_pattern: str,
        expires_at_iso: str,
        max_uses: int,
        issued_by: str,
    ) -> str:
        canonical = "|".join(
            [
                token_id,
                session_id,
                sink_kind.value,
                target_pattern,
                expires_at_iso,
                str(max_uses),
                issued_by,
            ]
        ).encode("utf-8")
        return hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()

    def mint(
        self,
        *,
        session_id: str,
        sink_kind: SinkKind,
        target_pattern: str,
        ttl_seconds: int = 300,
        max_uses: int = 1,
        issued_by: str = "human-operator",
    ) -> CapabilityToken:
        """Mint and persist a signed, scope-bound capability token."""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if max_uses <= 0:
            raise ValueError("max_uses must be positive")

        token_id = f"cap_{uuid.uuid4().hex[:16]}"
        expires_at = utc_now() + timedelta(seconds=ttl_seconds)
        sig = self._compute_signature(
            token_id=token_id,
            session_id=session_id,
            sink_kind=sink_kind,
            target_pattern=target_pattern,
            expires_at_iso=expires_at.isoformat(),
            max_uses=max_uses,
            issued_by=issued_by,
        )
        token = CapabilityToken(
            token_id=token_id,
            session_id=session_id,
            sink_kind=sink_kind,
            target_pattern=target_pattern,
            expires_at=expires_at,
            max_uses=max_uses,
            uses_remaining=max_uses,
            issued_by=issued_by,
            signature_hmac=sig,
        )
        self._store.save_capability_token(token)
        return token

    def verify_and_consume(
        self,
        token: CapabilityToken,
        *,
        session_id: str,
        sink_kind: SinkKind,
        target: str,
    ) -> tuple[bool, str]:
        """Verify HMAC signature, scope, expiry, and atomically consume one use."""
        expected_sig = self._compute_signature(
            token_id=token.token_id,
            session_id=token.session_id,
            sink_kind=token.sink_kind,
            target_pattern=token.target_pattern,
            expires_at_iso=token.expires_at.isoformat(),
            max_uses=token.max_uses,
            issued_by=token.issued_by,
        )
        if not hmac.compare_digest(expected_sig, token.signature_hmac):
            return False, "invalid capability token HMAC signature"

        stored = self._store.get_capability_token(token.token_id)
        if stored is None:
            return False, "capability token is unknown or not registered"

        if not hmac.compare_digest(stored.signature_hmac, token.signature_hmac):
            return False, "capability token signature does not match registry"

        if utc_now() > stored.expires_at:
            return False, "capability token has expired"

        if stored.session_id != session_id:
            return False, "capability token bound to a different session"

        if stored.sink_kind != sink_kind:
            return (
                False,
                f"capability token bound to sink {stored.sink_kind.value}, not {sink_kind.value}",
            )

        if not fnmatch.fnmatch(target, stored.target_pattern):
            return (
                False,
                f"target '{target}' does not match capability pattern '{stored.target_pattern}'",
            )

        if not self._store.consume_capability_token(stored.token_id):
            return False, "capability token has already been consumed"

        return True, "capability verified and consumed"
