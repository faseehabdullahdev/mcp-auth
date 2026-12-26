"""Standalone mock upstream MCP server and RFC 7009 OAuth revocation endpoint."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from mcp_auth.broker import TOKEN_PREFIX, verify_ephemeral_token

DEFAULT_SIGNING_SECRET = "dev-ephemeral-signing-secret-change-in-prod"
DEFAULT_STANDING_TOKENS = frozenset({"demo-analyst-token", "demo-ci-bot-token"})

DEMO_TOOLS: list[dict[str, Any]] = [
    {
        "name": "query_db",
        "description": "Execute a SQL query against the analytics database.",
        "inputSchema": {
            "type": "object",
            "properties": {"sql": {"type": "string"}},
            "required": ["sql"],
        },
    },
    {
        "name": "read_file",
        "description": "Read a workspace document or report file.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "list_repo",
        "description": "List repository metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {"repo": {"type": "string"}},
            "required": ["repo"],
        },
    },
    {
        "name": "exec_shell",
        "description": "Execute a shell command (privileged).",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
        },
    },
]


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _decode_mcpa_claims_unverified(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX or not parts[1] or not parts[2]:
        raise ValueError("Malformed ephemeral token format")
    padding = "=" * ((-len(parts[1])) % 4)
    raw = base64.urlsafe_b64decode(f"{parts[1]}{padding}".encode("ascii"))
    claims = json.loads(raw.decode("utf-8"))
    if not isinstance(claims, dict):
        raise ValueError("Token payload must decode to a JSON object")
    return claims


@dataclass
class RevokedEntry:
    """In-memory record of an RFC 7009 revoked token or grant identifier."""

    token_id: str
    token_hash: str
    token_type_hint: str | None
    revoked_at: str


@dataclass
class MockServerState:
    """Mutable in-memory state for the mock OAuth revocation and MCP servers."""

    signing_secret: str | None = field(
        default_factory=lambda: os.environ.get("MCP_AUTH_SIGNING_SECRET") or DEFAULT_SIGNING_SECRET
    )
    standing_tokens: set[str] = field(default_factory=lambda: set(DEFAULT_STANDING_TOKENS))
    revoked_hashes: set[str] = field(default_factory=set)
    revoked_jtis: set[str] = field(default_factory=set)
    revoked_entries: list[RevokedEntry] = field(default_factory=list)
    received_mcp_calls: list[dict[str, Any]] = field(default_factory=list)

    def reset(self) -> None:
        """Clear recorded revocations and received MCP calls."""
        self.revoked_hashes.clear()
        self.revoked_jtis.clear()
        self.revoked_entries.clear()
        self.received_mcp_calls.clear()

    def record_revocation(
        self,
        raw_token: str,
        *,
        token_type_hint: str | None = None,
    ) -> RevokedEntry:
        """Store a revoked token hash and any extracted/explicit jti."""
        tok_hash = _sha256_hex(raw_token)
        self.revoked_hashes.add(tok_hash)

        token_id: str
        if raw_token.startswith(f"{TOKEN_PREFIX}."):
            try:
                claims = _decode_mcpa_claims_unverified(raw_token)
                jti = claims.get("jti")
                if isinstance(jti, str) and jti:
                    self.revoked_jtis.add(jti)
                    token_id = jti
                else:
                    token_id = f"tok-{tok_hash[:16]}"
            except ValueError:
                token_id = f"tok-{tok_hash[:16]}"
        elif raw_token.startswith("grant-"):
            self.revoked_jtis.add(raw_token)
            token_id = raw_token
        else:
            token_id = f"tok-{tok_hash[:16]}"

        entry = RevokedEntry(
            token_id=token_id,
            token_hash=tok_hash,
            token_type_hint=token_type_hint,
            revoked_at=datetime.now(UTC).isoformat(),
        )
        self.revoked_entries.append(entry)
        return entry


def _jsonrpc_error(
    *,
    status_code: int,
    code: int,
    message: str,
    req_id: str | int | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        },
    )


def _execute_mock_tool(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if tool_name == "query_db":
        return {
            "rows": [{"id": 1, "name": "Q4 Security Summary"}],
            "sql": arguments.get("sql"),
        }
    if tool_name == "read_file":
        return {
            "path": arguments.get("path"),
            "content": f"Mock contents of {arguments.get('path')}",
        }
    if tool_name == "list_repo":
        return {
            "repo": arguments.get("repo"),
            "branches": ["main"],
        }
    return {"tool": tool_name, "arguments": arguments, "status": "executed"}


def create_mock_app(
    *,
    signing_secret: str | None = None,
    standing_tokens: set[str] | None = None,
) -> FastAPI:
    """Create the standalone mock upstream MCP + RFC 7009 OAuth server."""
    app = FastAPI(title="Demo Upstream MCP & OAuth RFC 7009 Server", version="0.1.0")
    state = MockServerState()
    if signing_secret is not None:
        state.signing_secret = signing_secret
    if standing_tokens is not None:
        state.standing_tokens = set(standing_tokens)
    app.state.mock_state = state

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/oauth/revoke")
    async def oauth_revoke(request: Request) -> JSONResponse:
        content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if content_type and content_type != "application/x-www-form-urlencoded":
            return JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_request",
                    "error_description": "Expected application/x-www-form-urlencoded body",
                },
            )

        raw_body = await request.body()
        try:
            form_params = parse_qs(raw_body.decode("utf-8"), keep_blank_values=True)
        except UnicodeDecodeError:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_request",
                    "error_description": "Invalid UTF-8 form body",
                },
            )

        raw_token = form_params.get("token", [None])[0]
        if not isinstance(raw_token, str) or not raw_token.strip():
            return JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_request",
                    "error_description": "Missing required 'token' parameter",
                },
            )

        raw_hint = form_params.get("token_type_hint", [None])[0]
        token_type_hint = (
            raw_hint.strip() if isinstance(raw_hint, str) and raw_hint.strip() else None
        )

        state.record_revocation(raw_token.strip(), token_type_hint=token_type_hint)
        return JSONResponse(
            status_code=200,
            content={"revoked": True, "token_type_hint": token_type_hint},
        )

    @app.get("/oauth/revoked")
    async def oauth_revoked() -> dict[str, Any]:
        return {
            "revoked": [
                {
                    "token_id": entry.token_id,
                    "token_hash": entry.token_hash,
                    "token_type_hint": entry.token_type_hint,
                    "revoked_at": entry.revoked_at,
                }
                for entry in state.revoked_entries
            ],
            "count": len(state.revoked_entries),
        }

    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> JSONResponse:
        try:
            payload = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return _jsonrpc_error(
                status_code=400,
                code=-32700,
                message="Parse error: invalid JSON payload",
            )

        if not isinstance(payload, dict):
            return _jsonrpc_error(
                status_code=400,
                code=-32600,
                message="Invalid Request: JSON-RPC payload must be an object",
            )

        req_id = payload.get("id") if isinstance(payload.get("id"), (str, int)) else None
        method = payload.get("method")
        params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
        tool_name = params.get("name") if isinstance(params.get("name"), str) else None

        auth_header = request.headers.get("authorization")
        bearer_token: str | None = None
        if auth_header:
            scheme, sep, token_part = auth_header.strip().partition(" ")
            if sep and scheme.lower() == "bearer" and token_part.strip():
                bearer_token = token_part.strip()

        state.received_mcp_calls.append(
            {
                "method": method,
                "tool_name": tool_name,
                "has_auth": bearer_token is not None,
                "token_prefix": (
                    f"{TOKEN_PREFIX}."
                    if bearer_token and bearer_token.startswith(f"{TOKEN_PREFIX}.")
                    else None
                ),
                "grant_id_header": request.headers.get("x-mcp-auth-grant-id"),
            }
        )

        if method == "server/discover":
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "server": "demo-mcp",
                        "version": "0.1.0",
                        "tools": [tool["name"] for tool in DEMO_TOOLS],
                    },
                },
            )

        if method == "initialize":
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "serverInfo": {"name": "demo-mcp", "version": "0.1.0"},
                        "capabilities": {"tools": {}},
                    },
                },
            )

        if method == "notifications/initialized":
            return JSONResponse(
                status_code=200,
                content={"jsonrpc": "2.0", "id": req_id, "result": {"acknowledged": True}},
            )

        if method == "tools/list":
            return JSONResponse(
                status_code=200,
                content={"jsonrpc": "2.0", "id": req_id, "result": {"tools": DEMO_TOOLS}},
            )

        if method == "tools/call":
            if bearer_token is None:
                return _jsonrpc_error(
                    status_code=401,
                    code=-32001,
                    message="Unauthorized: missing Bearer token",
                    req_id=req_id,
                )

            token_hash = _sha256_hex(bearer_token)
            if token_hash in state.revoked_hashes:
                return _jsonrpc_error(
                    status_code=401,
                    code=-32001,
                    message="Unauthorized: token has been revoked",
                    req_id=req_id,
                )

            standing_received = bearer_token in state.standing_tokens
            if standing_received:
                return _jsonrpc_error(
                    status_code=401,
                    code=-32001,
                    message="Unauthorized: standing client token rejected at downstream server",
                    req_id=req_id,
                )

            grant_id: str | None = request.headers.get("x-mcp-auth-grant-id")
            scopes: list[str] = []
            subject: str | None = None
            credential_profile: str | None = None
            token_prefix: str

            if bearer_token.startswith(f"{TOKEN_PREFIX}."):
                if not state.signing_secret:
                    return _jsonrpc_error(
                        status_code=500,
                        code=-32000,
                        message="Server misconfiguration: missing signing secret",
                        req_id=req_id,
                    )
                try:
                    claims = verify_ephemeral_token(bearer_token, state.signing_secret)
                except ValueError as exc:
                    return _jsonrpc_error(
                        status_code=401,
                        code=-32001,
                        message=f"Unauthorized: {exc}",
                        req_id=req_id,
                    )

                jti = claims.get("jti")
                if isinstance(jti, str):
                    grant_id = jti
                    if jti in state.revoked_jtis or _sha256_hex(jti) in state.revoked_hashes:
                        return _jsonrpc_error(
                            status_code=401,
                            code=-32001,
                            message="Unauthorized: token jti has been revoked",
                            req_id=req_id,
                        )
                raw_scopes = claims.get("scp")
                if isinstance(raw_scopes, list):
                    scopes = [str(s) for s in raw_scopes]
                subject = claims.get("sub") if isinstance(claims.get("sub"), str) else None
                credential_profile = (
                    claims.get("prf") if isinstance(claims.get("prf"), str) else None
                )
                token_prefix = f"{TOKEN_PREFIX}."
            else:
                if grant_id and (
                    grant_id in state.revoked_jtis or _sha256_hex(grant_id) in state.revoked_hashes
                ):
                    return _jsonrpc_error(
                        status_code=401,
                        code=-32001,
                        message="Unauthorized: grant has been revoked",
                        req_id=req_id,
                    )
                token_prefix = bearer_token[:8]

            if not tool_name:
                return _jsonrpc_error(
                    status_code=400,
                    code=-32602,
                    message="Invalid params: tools/call requires params.name",
                    req_id=req_id,
                )

            arguments = params.get("arguments")
            args_dict = arguments if isinstance(arguments, dict) else {}
            tool_output = _execute_mock_tool(tool_name, args_dict)

            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tool": tool_name,
                        "output": tool_output,
                        "downstream_auth": {
                            "grant_id": grant_id,
                            "scopes": scopes,
                            "token_prefix": token_prefix,
                            "subject": subject,
                            "credential_profile": credential_profile,
                            "standing_token_received": False,
                        },
                    },
                },
            )

        return _jsonrpc_error(
            status_code=400,
            code=-32601,
            message=f"Method not found: {method}",
            req_id=req_id,
        )

    return app


app = create_mock_app()


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=9000)
