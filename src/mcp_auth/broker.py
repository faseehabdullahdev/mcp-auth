"""Per-call capability broker, header/body smuggling guard, and ephemeral token minting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import unicodedata
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from mcp_auth.models import AuditEntry, GrantRecord, JsonRpcRequest, hash_token, utc_now
from mcp_auth.policy import DEFAULT_PASSTHROUGH_METHODS, AgentProfile, PolicyConfig, PolicyEngine
from mcp_auth.revocation import RevocationManager
from mcp_auth.store import RevocationStore

TOKEN_PREFIX = "mcpa"
TOKEN_ISSUER = "mcp-auth"
DEFAULT_EPHEMERAL_TTL_SECONDS = 300
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_AUTH_DENIED = -32002


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * ((-len(encoded)) % 4)
    return base64.urlsafe_b64decode(f"{encoded}{padding}".encode("ascii"))


def verify_ephemeral_token(
    token: str,
    signing_secret: str | bytes,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify an mcpa.<payload>.<sig> ephemeral token's HMAC signature and expiry."""
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX or not parts[1] or not parts[2]:
        raise ValueError("Malformed ephemeral token format")

    _, encoded_payload, encoded_sig = parts
    secret_bytes = (
        signing_secret.encode("utf-8") if isinstance(signing_secret, str) else signing_secret
    )
    signing_input = f"{TOKEN_PREFIX}.{encoded_payload}".encode("ascii")
    expected_sig = _b64url_encode(hmac.new(secret_bytes, signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(encoded_sig.encode("ascii"), expected_sig.encode("ascii")):
        raise ValueError("Invalid ephemeral token signature")

    claims = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
    if not isinstance(claims, dict):
        raise ValueError("Invalid ephemeral token claims payload")
    if claims.get("iss") != TOKEN_ISSUER:
        raise ValueError("Invalid ephemeral token issuer")

    exp = claims.get("exp")
    ref_now = int((now or utc_now()).timestamp())
    if isinstance(exp, bool) or not isinstance(exp, int) or exp <= ref_now:
        raise ValueError("Ephemeral token has expired")

    return claims


@dataclass(frozen=True)
class _ParsedHeaders:
    agent_id: str | None
    bearer_token: str | None
    auth_error: str | None
    mcp_method: str | None
    mcp_name: str | None
    duplicate_error: str | None


class BrokerDecision(BaseModel):
    """Outcome of brokering a single MCP JSON-RPC call."""

    allowed: bool
    passthrough: bool = False
    decision: str
    reason: str
    error_code: int | None = None
    http_status: int = 200
    agent_id: str | None = None
    server_id: str
    method: str | None = None
    tool_name: str | None = None
    matched_rule: str | None = None
    grant_id: str | None = None
    ephemeral_token: str | None = None
    scopes: list[str] = Field(default_factory=list)
    credential_profile: str | None = None
    expires_at: datetime | None = None
    rpc_request: JsonRpcRequest | None = None


class CapabilityBroker:
    """Enforces caller auth, kill-switch checks, smuggling guards, policy, and token minting."""

    def __init__(
        self,
        config: PolicyConfig,
        policy_engine: PolicyEngine,
        store: RevocationStore,
        revocation_manager: RevocationManager,
    ) -> None:
        self.config = config
        self.policy_engine = policy_engine
        self.store = store
        self.revocation_manager = revocation_manager
        self._signing_key: bytes = (
            config.signing_secret.encode("utf-8")
            if config.signing_secret
            else secrets.token_bytes(32)
        )

    def verify_token(self, token: str, *, now: datetime | None = None) -> dict[str, Any]:
        """Verify an ephemeral token minted by this broker."""
        return verify_ephemeral_token(token, self._signing_key, now=now)

    async def authorize_call(
        self,
        server_id: str,
        payload: Any,
        headers: Mapping[str, str] | None = None,
    ) -> BrokerDecision:
        """Authorize a single MCP JSON-RPC request and mint an ephemeral token when allowed."""
        parsed_headers = self._parse_headers(headers)
        peek_method, peek_tool = _peek_rpc_identifiers(payload)

        # 1) Check revocation status FIRST (agent ID header and/or incoming bearer token).
        token_agent_id: str | None = None
        audit_agent_id: str | None = parsed_headers.agent_id
        revoked, revoke_reason = await self.revocation_manager.is_revoked(
            agent_id=parsed_headers.agent_id,
            raw_token=parsed_headers.bearer_token,
        )
        if not revoked and parsed_headers.bearer_token:
            token_agent_id, _ = self._match_bearer_token(parsed_headers.bearer_token)
            if audit_agent_id is None:
                audit_agent_id = token_agent_id
            if token_agent_id is not None and token_agent_id != parsed_headers.agent_id:
                revoked, revoke_reason = await self.revocation_manager.is_revoked(
                    agent_id=token_agent_id,
                    raw_token=parsed_headers.bearer_token,
                )
                if revoked:
                    audit_agent_id = token_agent_id

        if revoked:
            reason = revoke_reason or "Caller or token has been revoked"
            return await self._deny_and_audit(
                decision="revoked",
                reason=reason,
                error_code=JSONRPC_AUTH_DENIED,
                http_status=403,
                agent_id=audit_agent_id,
                server_id=server_id,
                method=peek_method,
                tool_name=peek_tool,
            )

        # 2) Reject duplicate security headers immediately.
        if parsed_headers.duplicate_error is not None:
            return await self._deny_and_audit(
                decision="deny",
                reason=parsed_headers.duplicate_error,
                error_code=JSONRPC_AUTH_DENIED,
                http_status=403,
                agent_id=parsed_headers.agent_id,
                server_id=server_id,
                method=peek_method,
                tool_name=peek_tool,
            )

        # 3) Validate JSON-RPC 2.0 single request structure (reject batches and non-dicts).
        if isinstance(payload, list):
            return await self._deny_and_audit(
                decision="deny",
                reason="Invalid Request: JSON-RPC batch arrays are not supported",
                error_code=JSONRPC_INVALID_REQUEST,
                http_status=400,
                agent_id=parsed_headers.agent_id,
                server_id=server_id,
            )
        if not isinstance(payload, dict):
            return await self._deny_and_audit(
                decision="deny",
                reason="Invalid Request: JSON-RPC payload must be a JSON object",
                error_code=JSONRPC_INVALID_REQUEST,
                http_status=400,
                agent_id=parsed_headers.agent_id,
                server_id=server_id,
            )

        try:
            rpc_req = JsonRpcRequest.model_validate(payload)
        except ValidationError as exc:
            return await self._deny_and_audit(
                decision="deny",
                reason=f"Invalid JSON-RPC request: {exc.errors()[0]['msg']}",
                error_code=JSONRPC_INVALID_REQUEST,
                http_status=400,
                agent_id=parsed_headers.agent_id,
                server_id=server_id,
                method=peek_method,
                tool_name=peek_tool,
            )

        # Reject suspicious method smuggling (whitespace, control characters, empty method).
        if _has_suspicious_identifier(rpc_req.method):
            return await self._deny_and_audit(
                decision="deny",
                reason="Suspicious or malformed JSON-RPC method",
                error_code=JSONRPC_AUTH_DENIED,
                http_status=403,
                agent_id=parsed_headers.agent_id,
                server_id=server_id,
                method=rpc_req.method,
                tool_name=peek_tool,
            )

        # 4) Cross-check Mcp-Method and Mcp-Name headers against JSON-RPC body.
        if parsed_headers.mcp_method is not None:
            raw_mcp_method = parsed_headers.mcp_method
            trimmed_method = raw_mcp_method.strip(" \t")
            if (
                not trimmed_method
                or _has_control_or_newline(raw_mcp_method)
                or trimmed_method != rpc_req.method
            ):
                return await self._deny_and_audit(
                    decision="deny",
                    reason=(
                        f"Mcp-Method header '{trimmed_method}' does not match "
                        f"JSON-RPC method '{rpc_req.method}'"
                    ),
                    error_code=JSONRPC_AUTH_DENIED,
                    http_status=403,
                    agent_id=parsed_headers.agent_id,
                    server_id=server_id,
                    method=rpc_req.method,
                    tool_name=peek_tool,
                )

        tool_name: str | None = None
        arguments: dict[str, Any] = {}
        if rpc_req.method == "tools/call":
            if not isinstance(rpc_req.params, dict):
                return await self._deny_and_audit(
                    decision="deny",
                    reason="tools/call requires params to be an object",
                    error_code=JSONRPC_INVALID_REQUEST,
                    http_status=400,
                    agent_id=parsed_headers.agent_id,
                    server_id=server_id,
                    method=rpc_req.method,
                )
            raw_tool_name = rpc_req.params.get("name")
            if not isinstance(raw_tool_name, str) or _has_suspicious_identifier(raw_tool_name):
                if parsed_headers.mcp_name is not None:
                    return await self._deny_and_audit(
                        decision="deny",
                        reason="Mcp-Name header does not match missing or invalid params.name",
                        error_code=JSONRPC_AUTH_DENIED,
                        http_status=403,
                        agent_id=parsed_headers.agent_id,
                        server_id=server_id,
                        method=rpc_req.method,
                    )
                return await self._deny_and_audit(
                    decision="deny",
                    reason="tools/call requires params.name to be a non-empty valid string",
                    error_code=JSONRPC_INVALID_REQUEST,
                    http_status=400,
                    agent_id=parsed_headers.agent_id,
                    server_id=server_id,
                    method=rpc_req.method,
                )
            tool_name = raw_tool_name

            if parsed_headers.mcp_name is not None:
                raw_mcp_name = parsed_headers.mcp_name
                trimmed_name = raw_mcp_name.strip(" \t")
                if (
                    not trimmed_name
                    or _has_control_or_newline(raw_mcp_name)
                    or trimmed_name != tool_name
                ):
                    return await self._deny_and_audit(
                        decision="deny",
                        reason=(
                            f"Mcp-Name header '{trimmed_name}' does not match "
                            f"JSON-RPC params.name '{tool_name}'"
                        ),
                        error_code=JSONRPC_AUTH_DENIED,
                        http_status=403,
                        agent_id=parsed_headers.agent_id,
                        server_id=server_id,
                        method=rpc_req.method,
                        tool_name=tool_name,
                    )

            raw_args = rpc_req.params.get("arguments")
            if raw_args is None:
                arguments = {}
            elif isinstance(raw_args, dict):
                arguments = raw_args
            else:
                return await self._deny_and_audit(
                    decision="deny",
                    reason="tools/call params.arguments must be an object",
                    error_code=JSONRPC_INVALID_REQUEST,
                    http_status=400,
                    agent_id=parsed_headers.agent_id,
                    server_id=server_id,
                    method=rpc_req.method,
                    tool_name=tool_name,
                )
        else:
            if parsed_headers.mcp_name is not None:
                body_name = rpc_req.params.get("name") if isinstance(rpc_req.params, dict) else None
                return await self._deny_and_audit(
                    decision="deny",
                    reason="Mcp-Name header is only allowed for 'tools/call' requests",
                    error_code=JSONRPC_AUTH_DENIED,
                    http_status=403,
                    agent_id=parsed_headers.agent_id,
                    server_id=server_id,
                    method=rpc_req.method,
                    tool_name=body_name if isinstance(body_name, str) else None,
                )
            if isinstance(rpc_req.params, dict):
                raw_name = rpc_req.params.get("name")
                tool_name = raw_name if isinstance(raw_name, str) else rpc_req.method
                arguments = rpc_req.params
            else:
                tool_name = rpc_req.method
                arguments = {}

        # 5) Validate server exists when servers are configured.
        server_config = self.config.servers.get(server_id)
        if self.config.servers and server_config is None:
            return await self._deny_and_audit(
                decision="deny",
                reason=f"Unknown server '{server_id}'",
                error_code=JSONRPC_AUTH_DENIED,
                http_status=404,
                agent_id=parsed_headers.agent_id,
                server_id=server_id,
                method=rpc_req.method,
                tool_name=tool_name,
            )

        # 6) Handle configured passthrough methods (e.g., server/discover) without leaking creds.
        passthrough_methods = (
            server_config.passthrough_methods
            if server_config is not None
            else DEFAULT_PASSTHROUGH_METHODS
        )
        if rpc_req.method != "tools/call" and rpc_req.method in passthrough_methods:
            await self.store.record_audit_event(
                AuditEntry(
                    event_type="passthrough",
                    agent_id=parsed_headers.agent_id,
                    server_id=server_id,
                    tool_name=tool_name,
                    decision="allow",
                    reason=f"Passthrough method '{rpc_req.method}'",
                    details={"method": rpc_req.method, "passthrough": True},
                )
            )
            return BrokerDecision(
                allowed=True,
                passthrough=True,
                decision="passthrough",
                reason=f"Passthrough method '{rpc_req.method}'",
                http_status=200,
                agent_id=parsed_headers.agent_id,
                server_id=server_id,
                method=rpc_req.method,
                tool_name=tool_name,
                rpc_request=rpc_req,
            )

        # 7) Authenticate caller identity via X-Agent-Id and/or Authorization: Bearer.
        auth_agent_id, auth_error = self._authenticate_caller(parsed_headers)
        if auth_error is not None or auth_agent_id is None:
            return await self._deny_and_audit(
                decision="deny",
                reason=auth_error or "Caller authentication failed",
                error_code=JSONRPC_AUTH_DENIED,
                http_status=403,
                agent_id=parsed_headers.agent_id,
                server_id=server_id,
                method=rpc_req.method,
                tool_name=tool_name,
            )

        # Check revocation for the authenticated agent_id as well (e.g., token-only caller).
        revoked, revoke_reason = await self.revocation_manager.is_revoked(
            agent_id=auth_agent_id,
            raw_token=parsed_headers.bearer_token,
        )
        if revoked:
            return await self._deny_and_audit(
                decision="revoked",
                reason=revoke_reason or f"Agent '{auth_agent_id}' is revoked",
                error_code=JSONRPC_AUTH_DENIED,
                http_status=403,
                agent_id=auth_agent_id,
                server_id=server_id,
                method=rpc_req.method,
                tool_name=tool_name,
            )

        # 8) Evaluate capability policy & argument constraints.
        assert tool_name is not None
        policy_decision = self.policy_engine.evaluate(
            agent_id=auth_agent_id,
            server_id=server_id,
            tool_name=tool_name,
            arguments=arguments,
        )
        if not policy_decision.allowed:
            return await self._deny_and_audit(
                decision="deny",
                reason=policy_decision.reason,
                matched_rule=policy_decision.matched_rule,
                error_code=JSONRPC_AUTH_DENIED,
                http_status=403,
                agent_id=auth_agent_id,
                server_id=server_id,
                method=rpc_req.method,
                tool_name=tool_name,
            )

        # 9) Mint short-lived per-call ephemeral downstream token & persist grant hash.
        ttl_seconds = self._resolve_ttl(
            policy_decision.ttl_seconds,
            policy_decision.credential_profile,
        )
        if ttl_seconds <= 0:
            return await self._deny_and_audit(
                decision="deny",
                reason=f"Invalid ephemeral TTL ({ttl_seconds}s)",
                matched_rule=policy_decision.matched_rule,
                error_code=JSONRPC_AUTH_DENIED,
                http_status=403,
                agent_id=auth_agent_id,
                server_id=server_id,
                method=rpc_req.method,
                tool_name=tool_name,
            )

        grant_id = f"grant-{uuid.uuid4().hex}"
        issued_at = utc_now()
        expires_at = issued_at + timedelta(seconds=ttl_seconds)
        ephemeral_token = self._mint_ephemeral_token(
            grant_id=grant_id,
            agent_id=auth_agent_id,
            server_id=server_id,
            tool_name=tool_name,
            scopes=policy_decision.scopes,
            credential_profile=policy_decision.credential_profile,
            issued_at=issued_at,
            expires_at=expires_at,
        )

        grant = GrantRecord(
            grant_id=grant_id,
            agent_id=auth_agent_id,
            server_id=server_id,
            tool_name=tool_name,
            scopes=list(policy_decision.scopes),
            credential_profile=policy_decision.credential_profile,
            token_hash=hash_token(ephemeral_token),
            issued_at=issued_at,
            expires_at=expires_at,
            revoked=False,
        )
        await self.store.record_grant(grant)

        await self.store.record_audit_event(
            AuditEntry(
                event_type="tool_call",
                agent_id=auth_agent_id,
                server_id=server_id,
                tool_name=tool_name,
                decision="allow",
                reason=policy_decision.reason,
                matched_rule=policy_decision.matched_rule,
                grant_id=grant_id,
                details={
                    "method": rpc_req.method,
                    "scopes": list(policy_decision.scopes),
                    "credential_profile": policy_decision.credential_profile,
                    "ttl_seconds": ttl_seconds,
                },
            )
        )

        return BrokerDecision(
            allowed=True,
            passthrough=False,
            decision="allow",
            reason=policy_decision.reason,
            http_status=200,
            agent_id=auth_agent_id,
            server_id=server_id,
            method=rpc_req.method,
            tool_name=tool_name,
            matched_rule=policy_decision.matched_rule,
            grant_id=grant_id,
            ephemeral_token=ephemeral_token,
            scopes=list(policy_decision.scopes),
            credential_profile=policy_decision.credential_profile,
            expires_at=expires_at,
            rpc_request=rpc_req,
        )

    def _resolve_ttl(self, rule_ttl: int | None, credential_profile: str | None) -> int:
        if rule_ttl is not None:
            return rule_ttl
        if credential_profile and credential_profile in self.config.credentials:
            return self.config.credentials[credential_profile].ttl_seconds
        return DEFAULT_EPHEMERAL_TTL_SECONDS

    def _mint_ephemeral_token(
        self,
        *,
        grant_id: str,
        agent_id: str,
        server_id: str,
        tool_name: str,
        scopes: list[str],
        credential_profile: str | None,
        issued_at: datetime,
        expires_at: datetime,
    ) -> str:
        claims: dict[str, Any] = {
            "jti": grant_id,
            "sub": agent_id,
            "srv": server_id,
            "tool": tool_name,
            "scp": list(scopes),
            "prf": credential_profile,
            "iat": int(issued_at.timestamp()),
            "exp": int(expires_at.timestamp()),
            "iss": TOKEN_ISSUER,
        }
        payload_bytes = json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
        encoded_payload = _b64url_encode(payload_bytes)
        signing_input = f"{TOKEN_PREFIX}.{encoded_payload}".encode("ascii")
        signature = hmac.new(self._signing_key, signing_input, hashlib.sha256).digest()
        return f"{TOKEN_PREFIX}.{encoded_payload}.{_b64url_encode(signature)}"

    @staticmethod
    def _parse_headers(headers: Mapping[str, str] | None) -> _ParsedHeaders:
        if not headers:
            return _ParsedHeaders(
                agent_id=None,
                bearer_token=None,
                auth_error=None,
                mcp_method=None,
                mcp_name=None,
                duplicate_error=None,
            )

        protected = ("authorization", "x-agent-id", "mcp-method", "mcp-name")
        if hasattr(headers, "getlist"):
            for protected_hdr in protected:
                values = headers.getlist(protected_hdr)  # type: ignore[attr-defined]
                if len(values) > 1:
                    return _ParsedHeaders(
                        agent_id=None,
                        bearer_token=None,
                        auth_error=None,
                        mcp_method=None,
                        mcp_name=None,
                        duplicate_error=f"Duplicate '{protected_hdr}' header is not allowed",
                    )
        elif hasattr(headers, "multi_items"):
            seen_counts: dict[str, int] = {}
            for k, _ in headers.multi_items():  # type: ignore[attr-defined]
                lk = str(k).lower()
                if lk in protected:
                    seen_counts[lk] = seen_counts.get(lk, 0) + 1
                    if seen_counts[lk] > 1:
                        return _ParsedHeaders(
                            agent_id=None,
                            bearer_token=None,
                            auth_error=None,
                            mcp_method=None,
                            mcp_name=None,
                            duplicate_error=f"Duplicate '{lk}' header is not allowed",
                        )

        lowered: dict[str, str] = {}
        for k, v in headers.items():
            lk = str(k).lower()
            if lk in protected and lk in lowered:
                return _ParsedHeaders(
                    agent_id=None,
                    bearer_token=None,
                    auth_error=None,
                    mcp_method=None,
                    mcp_name=None,
                    duplicate_error=f"Duplicate '{lk}' header is not allowed",
                )
            lowered[lk] = str(v)

        raw_agent_id = lowered.get("x-agent-id")
        agent_id: str | None = None
        auth_error: str | None = None
        if raw_agent_id is not None:
            stripped_agent = raw_agent_id.strip(" \t")
            if not stripped_agent or _has_suspicious_identifier(stripped_agent):
                auth_error = "Invalid X-Agent-Id header"
            else:
                agent_id = stripped_agent

        raw_auth = lowered.get("authorization")
        bearer_token: str | None = None
        if raw_auth is not None:
            scheme, sep, token_part = raw_auth.strip(" \t").partition(" ")
            stripped_token = token_part.strip(" \t")
            if (
                not sep
                or scheme.lower() != "bearer"
                or not stripped_token
                or _has_suspicious_identifier(stripped_token)
            ):
                auth_error = auth_error or "Invalid Authorization header format"
            else:
                bearer_token = stripped_token

        return _ParsedHeaders(
            agent_id=agent_id,
            bearer_token=bearer_token,
            auth_error=auth_error,
            mcp_method=lowered.get("mcp-method"),
            mcp_name=lowered.get("mcp-name"),
            duplicate_error=None,
        )

    def _find_agent_profile(self, agent_id: str) -> tuple[str, AgentProfile] | None:
        if agent_id in self.config.agents:
            profile = self.config.agents[agent_id]
            return (profile.agent_id or agent_id), profile
        for key, profile in self.config.agents.items():
            effective_id = profile.agent_id or key
            if effective_id == agent_id:
                return effective_id, profile
        return None

    @staticmethod
    def _token_matches_profile(token: str, profile: AgentProfile) -> bool:
        token_bytes = token.encode("utf-8")
        token_hash_bytes = hash_token(token).encode("utf-8")
        matched = False
        if profile.bearer_token:
            if hmac.compare_digest(token_bytes, profile.bearer_token.encode("utf-8")):
                matched = True
        if profile.token_hash:
            if hmac.compare_digest(token_hash_bytes, profile.token_hash.lower().encode("utf-8")):
                matched = True
        return matched

    def _match_bearer_token(self, token: str) -> tuple[str | None, int]:
        matched_ids: list[str] = []
        for key, profile in self.config.agents.items():
            effective_id = profile.agent_id or key
            if self._token_matches_profile(token, profile):
                matched_ids.append(effective_id)
        if len(matched_ids) == 1:
            return matched_ids[0], 1
        return None, len(matched_ids)

    def _authenticate_caller(self, parsed: _ParsedHeaders) -> tuple[str | None, str | None]:
        if parsed.auth_error is not None:
            return None, parsed.auth_error

        if parsed.bearer_token is None:
            return None, "Missing caller Authorization Bearer token"

        if parsed.agent_id is not None:
            found = self._find_agent_profile(parsed.agent_id)
            if found is None:
                return None, f"Unknown agent '{parsed.agent_id}'"
            effective_id, profile = found
            if profile.bearer_token is None and profile.token_hash is None:
                return None, f"Agent '{effective_id}' has no configured authentication credential"
            if not self._token_matches_profile(parsed.bearer_token, profile):
                return None, f"Authentication mismatch for agent '{effective_id}'"
            if not profile.enabled:
                return None, f"Agent '{effective_id}' is disabled"
            return effective_id, None

        matched_id, match_count = self._match_bearer_token(parsed.bearer_token)
        if match_count > 1:
            return None, "Ambiguous agent token credential"
        if matched_id is None:
            return None, "Invalid or unknown agent bearer token"
        found = self._find_agent_profile(matched_id)
        assert found is not None
        effective_id, profile = found
        if not profile.enabled:
            return None, f"Agent '{effective_id}' is disabled"
        return effective_id, None

    async def _deny_and_audit(
        self,
        *,
        decision: str,
        reason: str,
        error_code: int,
        http_status: int,
        agent_id: str | None,
        server_id: str,
        method: str | None = None,
        tool_name: str | None = None,
        matched_rule: str | None = None,
    ) -> BrokerDecision:
        await self.store.record_audit_event(
            AuditEntry(
                event_type="tool_call",
                agent_id=agent_id,
                server_id=server_id,
                tool_name=tool_name,
                decision=decision,
                reason=reason,
                matched_rule=matched_rule,
                details={"method": method} if method else {},
            )
        )
        return BrokerDecision(
            allowed=False,
            passthrough=False,
            decision=decision,
            reason=reason,
            error_code=error_code,
            http_status=http_status,
            agent_id=agent_id,
            server_id=server_id,
            method=method,
            tool_name=tool_name,
            matched_rule=matched_rule,
        )


def _has_control_or_newline(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 or unicodedata.category(ch) == "Cf" for ch in value)


def _has_suspicious_identifier(value: str) -> bool:
    if not value or value != value.strip():
        return True
    return any(
        ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or unicodedata.category(ch)[0] in ("C", "Z")
        for ch in value
    )


def _peek_rpc_identifiers(payload: Any) -> tuple[str | None, str | None]:
    if not isinstance(payload, dict):
        return None, None
    raw_method = payload.get("method")
    method = raw_method if isinstance(raw_method, str) else None
    params = payload.get("params")
    tool_name = params.get("name") if isinstance(params, dict) else None
    return method, tool_name if isinstance(tool_name, str) else None
