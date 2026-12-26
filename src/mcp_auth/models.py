"""Pydantic v2 schemas for mcp-auth."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

_SENSITIVE_DETAIL_KEYS = frozenset(
    {
        "token",
        "raw_token",
        "bearer_token",
        "access_token",
        "refresh_token",
        "ephemeral_token",
        "standing_token",
        "client_secret",
        "signing_secret",
        "admin_key",
        "admin_api_key",
        "x-admin-key",
        "x_admin_key",
        "api_key",
        "secret",
        "password",
        "private_key",
        "authorization",
    }
)

_RAW_MCPA_TOKEN_RE = re.compile(r"\bmcpa\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_AUTH_SCHEME_VALUE_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def hash_token(raw_token: str) -> str:
    """Return a SHA-256 hex digest for a raw token string."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _redact_sensitive_string(text: str) -> str:
    sanitized = _RAW_MCPA_TOKEN_RE.sub("[REDACTED]", text)
    return _AUTH_SCHEME_VALUE_RE.sub(r"\1 [REDACTED]", sanitized)


def _redact_sensitive_details(value: Any) -> Any:
    """Recursively redact sensitive token or secret keys and inline token values."""
    if isinstance(value, str):
        return _redact_sensitive_string(value)
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in _SENSITIVE_DETAIL_KEYS:
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = _redact_sensitive_details(item)
        return sanitized
    if isinstance(value, list):
        return [_redact_sensitive_details(item) for item in value]
    return value


class JsonRpcRequest(BaseModel):
    """JSON-RPC 2.0 request payload."""

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int | None = None
    method: str
    params: dict[str, Any] | list[Any] | None = None

    @field_validator("id", mode="before")
    @classmethod
    def _reject_boolean_id(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("JSON-RPC id must not be a boolean")
        return value


class JsonRpcError(BaseModel):
    """JSON-RPC 2.0 error object."""

    code: int
    message: str
    data: Any | None = None


class JsonRpcResponse(BaseModel):
    """JSON-RPC 2.0 response payload."""

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int | None = None
    result: Any | None = None
    error: JsonRpcError | None = None


class PolicyDecision(BaseModel):
    """Outcome of evaluating an agent tool call against the capability policy."""

    allowed: bool
    reason: str
    matched_rule: str | None = None
    agent_id: str | None = None
    server_id: str | None = None
    tool_name: str | None = None
    credential_profile: str | None = None
    scopes: list[str] = Field(default_factory=list)
    ttl_seconds: int | None = None


class GrantRecord(BaseModel):
    """Issued ephemeral capability grant record storing only a token hash."""

    model_config = ConfigDict(extra="forbid")

    grant_id: str
    agent_id: str
    server_id: str
    tool_name: str
    scopes: list[str] = Field(default_factory=list)
    credential_profile: str | None = None
    token_hash: str
    issued_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime
    revoked: bool = False


class Rfc7009Payload(BaseModel):
    """RFC 7009 OAuth 2.0 Token Revocation request payload."""

    token: str
    token_type_hint: str | None = None


class RevocationOutcome(StrEnum):
    """Possible outcomes for an upstream RFC 7009 revocation request."""

    REVOKED = "revoked"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"
    SKIPPED = "skipped"


class RevocationResult(BaseModel):
    """Result of sending an RFC 7009 revocation request to an upstream endpoint."""

    endpoint: str
    outcome: RevocationOutcome
    status_code: int | None = None
    attempts: int = 1
    error: str | None = None
    revoked_at: datetime | None = None
    local_revoked: bool = True
    agent_id: str | None = None
    token_id: str | None = None
    revoked_grants: int = 0
    upstream_results: list[RevocationResult] = Field(default_factory=list)


class RevokedAgentRecord(BaseModel):
    """Stored local kill-switch record for a revoked agent."""

    agent_id: str
    reason: str
    revoked_by: str
    revoked_at: datetime = Field(default_factory=utc_now)


class RevokedTokenRecord(BaseModel):
    """Stored revocation record for an individual token hash."""

    model_config = ConfigDict(extra="forbid")

    token_id: str
    token_hash: str
    agent_id: str | None = None
    reason: str
    revoked_by: str
    revoked_at: datetime = Field(default_factory=utc_now)


class AuditEntry(BaseModel):
    """Audit log entry for authentication, policy, proxy, and revocation events."""

    model_config = ConfigDict(extra="forbid")

    id: int | None = None
    timestamp: datetime = Field(default_factory=utc_now)
    event_type: str
    agent_id: str | None = None
    server_id: str | None = None
    tool_name: str | None = None
    decision: str
    reason: str
    matched_rule: str | None = None
    grant_id: str | None = None
    upstream_status: int | None = None
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("reason")
    @classmethod
    def _sanitize_reason(cls, value: str) -> str:
        return _redact_sensitive_string(value)

    @field_validator("details")
    @classmethod
    def _sanitize_details(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _redact_sensitive_details(value)
