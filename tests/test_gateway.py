"""Integration tests for FastAPI MCP Streamable HTTP gateway."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs

import httpx

from mcp_auth import __version__
from mcp_auth.broker import verify_ephemeral_token
from mcp_auth.gateway import create_app
from mcp_auth.models import RevocationOutcome
from mcp_auth.policy import (
    AgentProfile,
    ArgumentConstraints,
    CredentialProfile,
    PolicyConfig,
    RevocationConfig,
    RevocationEndpointConfig,
    ServerConfig,
    ToolRule,
)


def _build_gateway_config(
    db_path: Path,
    *,
    admin_api_key: str | None = "admin-secret-key",
    revocation_endpoints: list[RevocationEndpointConfig] | None = None,
) -> PolicyConfig:
    return PolicyConfig(
        db_path=str(db_path),
        signing_secret="gateway-signing-secret",
        admin_api_key=admin_api_key,
        allowed_origins=["http://localhost:3000", "https://console.example.com"],
        revocation=RevocationConfig(endpoints=revocation_endpoints or []),
        servers={
            "files": ServerConfig(upstream_url="http://upstream-files.internal/mcp"),
            "github": ServerConfig(upstream_url="http://upstream-github.internal/mcp"),
        },
        credentials={
            "files_ro": CredentialProfile(scopes=["files:read"], ttl_seconds=90),
        },
        agents={
            "bot-1": AgentProfile(
                bearer_token="client-standing-token-123",
                allowed_servers=["files"],
                enabled=True,
            ),
        },
        rules=[
            ToolRule(
                id="allow-read-public",
                effect="allow",
                agent_id="bot-1",
                server_id="files",
                tool_name="read_file",
                credential_profile="files_ro",
                constraints=ArgumentConstraints(allowed_path_prefixes=["/workspace/public"]),
            )
        ],
    )


async def test_health_and_method_not_allowed_routes(tmp_path: Path) -> None:
    config = _build_gateway_config(tmp_path / "gw1.db")
    app = create_app(config)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://gateway.test",
    ) as client:
        health_resp = await client.get("/health")
        assert health_resp.status_code == 200
        assert health_resp.json() == {"status": "ok", "version": __version__}

        get_resp = await client.get("/servers/files/mcp")
        assert get_resp.status_code == 405

        delete_resp = await client.delete("/servers/files/mcp")
        assert delete_resp.status_code == 405


async def test_origin_validation_and_bad_json_or_batch(tmp_path: Path) -> None:
    upstream_calls = 0

    def upstream_handler(request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    config = _build_gateway_config(tmp_path / "gw2.db")
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream_handler)) as mock_http:
        app = create_app(config, http_client=mock_http)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.test",
        ) as client:
            # Untrusted origins must fail with 403.
            for bad_origin in [
                "http://evil.com",
                "http://localhost:3001",
                "https://localhost:3000",
                "http://localhost:3000/evil",
                "null",
                "https://console.example.com:8443",
            ]:
                resp = await client.post(
                    "/servers/files/mcp",
                    headers={"Origin": bad_origin},
                    json={"jsonrpc": "2.0", "id": 1, "method": "server/discover"},
                )
                assert resp.status_code == 403, f"Expected 403 for Origin={bad_origin!r}"

            # Allowed origins (exact match + explicit default port 443) succeed.
            for good_origin in ["http://localhost:3000", "https://console.example.com:443"]:
                resp = await client.post(
                    "/servers/files/mcp",
                    headers={"Origin": good_origin},
                    json={"jsonrpc": "2.0", "id": 1, "method": "server/discover"},
                )
                assert resp.status_code == 200, f"Expected 200 for Origin={good_origin!r}"

            # Unknown server returns 404.
            not_found = await client.post(
                "/servers/nonexistent/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "server/discover"},
            )
            assert not_found.status_code == 404

            # Invalid JSON returns 400 JSON-RPC -32700.
            bad_json = await client.post(
                "/servers/files/mcp",
                content=b"{not-valid-json",
                headers={"Content-Type": "application/json"},
            )
            assert bad_json.status_code == 400
            assert bad_json.json()["error"]["code"] == -32700

            # JSON-RPC batch array returns 400 JSON-RPC -32600.
            batch_resp = await client.post(
                "/servers/files/mcp",
                json=[{"jsonrpc": "2.0", "id": 1, "method": "server/discover"}],
            )
            assert batch_resp.status_code == 400
            assert batch_resp.json()["error"]["code"] == -32600

    assert upstream_calls == 2


async def test_standing_token_stripped_ephemeral_forwarded_and_discover_passthrough(
    tmp_path: Path,
) -> None:
    received_upstream: list[httpx.Request] = []

    def upstream_handler(request: httpx.Request) -> httpx.Response:
        received_upstream.append(request)
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": 10, "result": {"content": "ok"}},
        )

    config = _build_gateway_config(tmp_path / "gw3.db")
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream_handler)) as mock_http:
        app = create_app(config, http_client=mock_http)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.test",
        ) as client:
            # 1) server/discover passes through without leaking standing Authorization header.
            discover_resp = await client.post(
                "/servers/files/mcp",
                headers={
                    "Authorization": "Bearer client-standing-token-123",
                    "X-Agent-Id": "bot-1",
                    "Mcp-Method": "server/discover",
                },
                json={"jsonrpc": "2.0", "id": 10, "method": "server/discover"},
            )
            assert discover_resp.status_code == 200
            assert len(received_upstream) == 1
            discover_upstream_req = received_upstream[0]
            assert "authorization" not in discover_upstream_req.headers
            assert "x-agent-id" not in discover_upstream_req.headers

            # 2) Allowed tools/call strips standing token and sends scoped ephemeral token.
            call_resp = await client.post(
                "/servers/files/mcp",
                headers={
                    "Authorization": "Bearer client-standing-token-123",
                    "X-Agent-Id": "bot-1",
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "read_file",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": "/workspace/public/notes.txt"},
                    },
                },
            )
            assert call_resp.status_code == 200
            assert len(received_upstream) == 2
            call_upstream_req = received_upstream[1]
            auth_header = call_upstream_req.headers["authorization"]
            assert auth_header.startswith("Bearer mcpa.")
            forwarded_token = auth_header.split(" ", 1)[1]
            assert forwarded_token != "client-standing-token-123"
            claims = verify_ephemeral_token(forwarded_token, "gateway-signing-secret")
            assert claims["sub"] == "bot-1"
            assert claims["srv"] == "files"
            assert claims["tool"] == "read_file"
            assert claims["scp"] == ["files:read"]
            assert call_upstream_req.headers["x-mcp-auth-grant-id"] == claims["jti"]

            # 3) Smuggled Mcp-Name / Mcp-Method / denied tool return -32002.
            method_smuggle_resp = await client.post(
                "/servers/files/mcp",
                headers={
                    "Authorization": "Bearer client-standing-token-123",
                    "Mcp-Method": "tools/list",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 120,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": "/workspace/public/notes.txt"},
                    },
                },
            )
            assert method_smuggle_resp.status_code == 403
            assert method_smuggle_resp.json()["error"]["code"] == -32002

            smuggle_resp = await client.post(
                "/servers/files/mcp",
                headers={
                    "Authorization": "Bearer client-standing-token-123",
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "read_file",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "delete_file",
                        "arguments": {"path": "/workspace/public/notes.txt"},
                    },
                },
            )
            assert smuggle_resp.status_code == 403
            assert smuggle_resp.json()["error"]["code"] == -32002

            lateral_resp = await client.post(
                "/servers/github/mcp",
                headers={"Authorization": "Bearer client-standing-token-123"},
                json={
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "tools/call",
                    "params": {"name": "get_repo", "arguments": {"repo": "acme/core"}},
                },
            )
            assert lateral_resp.status_code == 403
            assert lateral_resp.json()["error"]["code"] == -32002

    # Upstream was still only called twice.
    assert len(received_upstream) == 2


async def test_admin_endpoints_and_instant_killswitch_even_if_rfc7009_unreachable(
    tmp_path: Path,
) -> None:
    rfc7009_calls: list[dict[str, list[str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://idp.internal/revoke":
            rfc7009_calls.append(parse_qs(request.content.decode("utf-8")))
            raise httpx.ConnectError("IDP unreachable", request=request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    endpoint = RevocationEndpointConfig(
        name="idp",
        url="https://idp.internal/revoke",
        max_retries=0,
    )
    config = _build_gateway_config(
        tmp_path / "gw_admin.db",
        admin_api_key="top-secret-admin",
        revocation_endpoints=[endpoint],
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
        app = create_app(config, http_client=mock_http)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.test",
        ) as client:
            # Make an allowed call first so an active grant exists for bot-1.
            ok_call = await client.post(
                "/servers/files/mcp",
                headers={"Authorization": "Bearer client-standing-token-123"},
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": "/workspace/public/file.txt"},
                    },
                },
            )
            assert ok_call.status_code == 200

            # Admin endpoints enforce X-Admin-Key.
            missing_key = await client.get("/admin/revocations")
            assert missing_key.status_code == 401
            wrong_key = await client.post(
                "/admin/revoke/agent/bot-1",
                headers={"X-Admin-Key": "wrong-key"},
            )
            assert wrong_key.status_code == 403

            # Kill-switch agent revocation succeeds locally even when upstream RFC 7009 is down.
            revoke_resp = await client.post(
                "/admin/revoke/agent/bot-1",
                headers={"X-Admin-Key": "top-secret-admin"},
            )
            assert revoke_resp.status_code == 200
            revoke_body = revoke_resp.json()
            assert revoke_body["local_revoked"] is True
            assert revoke_body["outcome"] == RevocationOutcome.FAILED
            assert revoke_body["revoked_grants"] == 1
            assert len(rfc7009_calls) == 1
            assert rfc7009_calls[0]["token_type_hint"] == ["access_token"]

            # Subsequent call for bot-1 is blocked immediately with -32002.
            blocked_call = await client.post(
                "/servers/files/mcp",
                headers={"Authorization": "Bearer client-standing-token-123"},
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": "/workspace/public/file.txt"},
                    },
                },
            )
            assert blocked_call.status_code == 403
            assert blocked_call.json()["error"]["code"] == -32002

            # Token revocation endpoint blocks subsequent calls using that token immediately.
            tok_rev_resp = await client.post(
                "/admin/revoke/token",
                headers={"X-Admin-Key": "top-secret-admin"},
                json={
                    "token": "client-standing-token-123",
                    "agent_id": "bot-1",
                    "reason": "leaked_token",
                },
            )
            assert tok_rev_resp.status_code == 200
            assert tok_rev_resp.json()["local_revoked"] is True

            list_resp = await client.get(
                "/admin/revocations",
                headers={"X-Admin-Key": "top-secret-admin"},
            )
            assert list_resp.status_code == 200
            list_json = list_resp.text
            assert "client-standing-token-123" not in list_json
            data = list_resp.json()
            assert len(data["revoked_agents"]) == 1
            assert data["revoked_agents"][0]["agent_id"] == "bot-1"
            assert len(data["revoked_tokens"]) >= 2


async def test_gateway_lifespan_startup_shutdown_and_token_killswitch(tmp_path: Path) -> None:
    def upstream_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    config = _build_gateway_config(tmp_path / "gw_life.db", admin_api_key=None)
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream_handler)) as mock_http:
        app = create_app(config, http_client=mock_http)
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://gateway.test",
            ) as client:
                ok_resp = await client.post(
                    "/servers/files/mcp",
                    headers={"Authorization": "Bearer client-standing-token-123"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "read_file",
                            "arguments": {"path": "/workspace/public/doc.txt"},
                        },
                    },
                )
                assert ok_resp.status_code == 200

                # Revoke standing token (no admin key configured -> open admin route).
                rev = await client.post(
                    "/admin/revoke/token",
                    json={"token": "client-standing-token-123", "reason": "rotated"},
                )
                assert rev.status_code == 200

                # Immediate block via revoked token hash even though agent itself wasn't revoked.
                blocked = await client.post(
                    "/servers/files/mcp",
                    headers={"Authorization": "Bearer client-standing-token-123"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "read_file",
                            "arguments": {"path": "/workspace/public/doc.txt"},
                        },
                    },
                )
                assert blocked.status_code == 403
                assert blocked.json()["error"]["code"] == -32002
