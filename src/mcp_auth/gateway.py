"""FastAPI MCP Streamable HTTP gateway with Origin checks, brokering, and admin kill-switch."""

from __future__ import annotations

import hmac
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any
from urllib.parse import urlparse

import httpx
from fastapi import Body, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AliasChoices, BaseModel, Field

from mcp_auth import __version__
from mcp_auth.broker import CapabilityBroker
from mcp_auth.models import (
    JsonRpcError,
    JsonRpcResponse,
    RevocationResult,
    RevokedAgentRecord,
    RevokedTokenRecord,
)
from mcp_auth.policy import PolicyConfig, PolicyEngine
from mcp_auth.revocation import RevocationManager
from mcp_auth.store import RevocationStore

_STRIP_REQUEST_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "authorization",
        "cookie",
        "x-admin-key",
        "x-mcp-auth-grant-id",
    }
)

_STRIP_RESPONSE_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "content-encoding",
    }
)


class RevokeAgentRequest(BaseModel):
    """Optional JSON body for POST /admin/revoke/agent/{agent_id}."""

    reason: str = "agent_killswitch"
    revoked_by: str = "operator"


class RevokeTokenRequest(BaseModel):
    """JSON body for POST /admin/revoke/token."""

    token_id: str | None = None
    token: str | None = Field(
        default=None,
        validation_alias=AliasChoices("token", "raw_token"),
    )
    agent_id: str | None = None
    reason: str = "manual_revocation"
    revoked_by: str = "operator"


class RevocationsResponse(BaseModel):
    """Response schema for GET /admin/revocations (never includes raw tokens)."""

    revoked_agents: list[RevokedAgentRecord]
    revoked_tokens: list[RevokedTokenRecord]


def _strict_json_loads(raw_body: bytes) -> Any:
    """Parse JSON strictly, rejecting duplicate object keys and NaN/Infinity."""

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, val in pairs:
            if key in obj:
                raise ValueError(f"Duplicate JSON object key '{key}'")
            obj[key] = val
        return obj

    def _reject_constant(constant: str) -> Any:
        raise ValueError(f"Invalid JSON constant '{constant}'")

    return json.loads(
        raw_body,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_constant,
    )


def _parse_origin_tuple(
    origin: str, *, allow_root_slash: bool = False
) -> tuple[str, str, int] | None:
    """Parse an Origin string into (scheme, host, port) or return None if invalid."""
    stripped = origin.strip(" \t")
    if not stripped or stripped.lower() == "null":
        return None
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
        return None
    if any(bad in stripped for bad in ("?", "#", ";", "\\")):
        return None

    parsed = urlparse(stripped)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if not parsed.netloc or not parsed.hostname:
        return None
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        return None
    if parsed.params or parsed.query or parsed.fragment:
        return None
    if allow_root_slash:
        if parsed.path not in ("", "/"):
            return None
    elif parsed.path != "":
        return None

    netloc_no_ipv6 = parsed.netloc.split("]", 1)[-1] if "[" in parsed.netloc else parsed.netloc
    try:
        explicit_port = parsed.port
    except ValueError:
        return None
    if ":" in netloc_no_ipv6 and explicit_port is None:
        return None

    port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    return (scheme, parsed.hostname.lower(), port)


def _build_allowed_origins(allowed_origins: list[str]) -> set[tuple[str, str, int]]:
    parsed_set: set[tuple[str, str, int]] = set()
    for origin in allowed_origins:
        parsed = _parse_origin_tuple(origin, allow_root_slash=True)
        if parsed is not None:
            parsed_set.add(parsed)
    return parsed_set


def _validate_origin_header(
    request: Request,
    allowed_origin_tuples: set[tuple[str, str, int]],
) -> JSONResponse | None:
    origin_headers = request.headers.getlist("origin")
    if not origin_headers:
        return None
    if len(origin_headers) > 1:
        return JSONResponse(
            status_code=403,
            content={"detail": "Multiple Origin headers are not allowed"},
        )
    raw_origin = origin_headers[0]
    parsed = _parse_origin_tuple(raw_origin, allow_root_slash=False)
    if parsed is None or parsed not in allowed_origin_tuples:
        return JSONResponse(
            status_code=403,
            content={"detail": f"Untrusted Origin header '{raw_origin}'"},
        )
    return None


def _verify_admin_key(request: Request, config: PolicyConfig) -> None:
    if not config.admin_api_key:
        return
    values = request.headers.getlist("x-admin-key")
    if not values:
        raise HTTPException(status_code=401, detail="Missing X-Admin-Key header")
    if len(values) > 1:
        raise HTTPException(status_code=403, detail="Multiple X-Admin-Key headers are not allowed")
    provided = values[0]
    if not hmac.compare_digest(provided.encode("utf-8"), config.admin_api_key.encode("utf-8")):
        raise HTTPException(status_code=403, detail="Invalid X-Admin-Key header")


def _jsonrpc_error_response(
    *,
    status_code: int,
    code: int,
    message: str,
    req_id: str | int | None = None,
    data: Any | None = None,
) -> JSONResponse:
    resp = JsonRpcResponse(
        id=req_id,
        error=JsonRpcError(code=code, message=message, data=data),
    )
    return JSONResponse(status_code=status_code, content=resp.model_dump(exclude_none=True))


async def _ensure_initialized(app: FastAPI) -> None:
    if getattr(app.state, "initialized", False):
        return

    config: PolicyConfig = app.state.config
    provided_client: httpx.AsyncClient | None = app.state.provided_http_client

    store = RevocationStore(config.db_path)
    await store.initialize()

    if provided_client is not None:
        http_client = provided_client
        owns_client = False
    else:
        http_client = httpx.AsyncClient()
        owns_client = True

    revocation_manager = RevocationManager(config, store, http_client=http_client)
    policy_engine = PolicyEngine(config)
    broker = CapabilityBroker(config, policy_engine, store, revocation_manager)

    app.state.store = store
    app.state.http_client = http_client
    app.state.owns_http_client = owns_client
    app.state.revocation_manager = revocation_manager
    app.state.policy_engine = policy_engine
    app.state.broker = broker
    app.state.initialized = True


def create_app(
    config: PolicyConfig,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Create the FastAPI MCP-Auth gateway application."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await _ensure_initialized(app)
        try:
            yield
        finally:
            if getattr(app.state, "owns_http_client", False) and hasattr(app.state, "http_client"):
                await app.state.http_client.aclose()
            if hasattr(app.state, "store"):
                await app.state.store.close()
            app.state.initialized = False

    app = FastAPI(
        title="mcp-auth Gateway",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.config = config
    app.state.provided_http_client = http_client
    app.state.initialized = False
    allowed_origin_tuples = _build_allowed_origins(config.allowed_origins)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/servers/{server_id}/mcp")
    @app.delete("/servers/{server_id}/mcp")
    async def mcp_method_not_allowed(server_id: str) -> JSONResponse:
        return JSONResponse(
            status_code=405,
            content={"detail": f"Method Not Allowed for server '{server_id}'; use POST"},
            headers={"Allow": "POST"},
        )

    @app.post("/servers/{server_id}/mcp")
    async def mcp_endpoint(server_id: str, request: Request) -> Response:
        await _ensure_initialized(app)

        origin_error = _validate_origin_header(request, allowed_origin_tuples)
        if origin_error is not None:
            return origin_error

        server_config = config.servers.get(server_id)
        if server_config is None:
            return JSONResponse(
                status_code=404,
                content={"detail": f"Unknown MCP server '{server_id}'"},
            )

        raw_body = await request.body()
        try:
            payload = _strict_json_loads(raw_body)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            return _jsonrpc_error_response(
                status_code=400,
                code=-32700,
                message="Parse error: invalid JSON payload",
            )

        raw_id = payload.get("id") if isinstance(payload, dict) else None
        req_id = raw_id if isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool) else None

        if isinstance(payload, list):
            return _jsonrpc_error_response(
                status_code=400,
                code=-32600,
                message="Invalid Request: JSON-RPC batch arrays are not supported",
            )
        if not isinstance(payload, dict):
            return _jsonrpc_error_response(
                status_code=400,
                code=-32600,
                message="Invalid Request: JSON-RPC payload must be an object",
            )

        broker: CapabilityBroker = app.state.broker
        decision = await broker.authorize_call(
            server_id=server_id,
            payload=payload,
            headers=request.headers,
        )

        if not decision.allowed:
            data = None
            if decision.error_code == -32002:
                data = {
                    "decision": decision.decision,
                    "matched_rule": decision.matched_rule,
                }
            return _jsonrpc_error_response(
                status_code=decision.http_status,
                code=decision.error_code or -32002,
                message=decision.reason,
                req_id=req_id,
                data=data,
            )

        forward_headers = {
            k: v for k, v in request.headers.items() if k.lower() not in _STRIP_REQUEST_HEADERS
        }
        if decision.passthrough:
            forward_headers = {
                k: v
                for k, v in forward_headers.items()
                if k.lower() not in ("x-agent-id", "mcp-name")
            }
        forward_headers.setdefault("content-type", "application/json")
        if not decision.passthrough and decision.ephemeral_token:
            forward_headers["Authorization"] = f"Bearer {decision.ephemeral_token}"
            if decision.grant_id:
                forward_headers["X-MCP-Auth-Grant-Id"] = decision.grant_id

        canonical_body = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
        client: httpx.AsyncClient = app.state.http_client
        try:
            upstream_resp = await client.post(
                server_config.upstream_url,
                content=canonical_body,
                headers=forward_headers,
                timeout=server_config.timeout_seconds,
            )
        except httpx.TimeoutException:
            return _jsonrpc_error_response(
                status_code=504,
                code=-32000,
                message=f"Upstream MCP server '{server_id}' timed out",
                req_id=req_id,
            )
        except httpx.HTTPError as exc:
            return _jsonrpc_error_response(
                status_code=502,
                code=-32000,
                message=f"Upstream MCP server '{server_id}' error: {type(exc).__name__}",
                req_id=req_id,
            )

        response_headers = {
            k: v
            for k, v in upstream_resp.headers.items()
            if k.lower() not in _STRIP_RESPONSE_HEADERS
        }
        return Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
            headers=response_headers,
            media_type=upstream_resp.headers.get("content-type"),
        )

    @app.post("/admin/revoke/agent/{agent_id}", response_model=RevocationResult)
    async def admin_revoke_agent(
        agent_id: str,
        request: Request,
        body: Annotated[RevokeAgentRequest | None, Body()] = None,
    ) -> Response | RevocationResult:
        origin_error = _validate_origin_header(request, allowed_origin_tuples)
        if origin_error is not None:
            return origin_error
        await _ensure_initialized(app)
        _verify_admin_key(request, config)
        payload = body or RevokeAgentRequest()
        manager: RevocationManager = app.state.revocation_manager
        return await manager.revoke_agent(
            agent_id=agent_id,
            reason=payload.reason,
            revoked_by=payload.revoked_by,
        )

    @app.post("/admin/revoke/token", response_model=RevocationResult)
    async def admin_revoke_token(
        request: Request,
        body: RevokeTokenRequest,
    ) -> Response | RevocationResult:
        origin_error = _validate_origin_header(request, allowed_origin_tuples)
        if origin_error is not None:
            return origin_error
        await _ensure_initialized(app)
        _verify_admin_key(request, config)
        if not body.token_id and not body.token:
            raise HTTPException(
                status_code=422,
                detail="Either 'token_id' or 'token' must be provided",
            )
        manager: RevocationManager = app.state.revocation_manager
        return await manager.revoke_token(
            token_id=body.token_id,
            raw_token=body.token,
            agent_id=body.agent_id,
            reason=body.reason,
            revoked_by=body.revoked_by,
        )

    @app.get("/admin/revocations", response_model=RevocationsResponse)
    async def admin_list_revocations(request: Request) -> Response | RevocationsResponse:
        origin_error = _validate_origin_header(request, allowed_origin_tuples)
        if origin_error is not None:
            return origin_error
        await _ensure_initialized(app)
        _verify_admin_key(request, config)
        store: RevocationStore = app.state.store
        return RevocationsResponse(
            revoked_agents=await store.list_revoked_agents(),
            revoked_tokens=await store.list_revoked_tokens(),
        )

    return app
