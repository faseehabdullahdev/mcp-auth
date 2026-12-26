"""Adversarial AppSec & auth bypass regression test suite for mcp-auth."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from demo.mock_mcp_and_oauth import app as mock_app
from mcp_auth.broker import (
    JSONRPC_AUTH_DENIED,
    JSONRPC_INVALID_REQUEST,
    CapabilityBroker,
)
from mcp_auth.cli import app as cli_app
from mcp_auth.gateway import create_app
from mcp_auth.models import AuditEntry, GrantRecord, hash_token, utc_now
from mcp_auth.policy import (
    AgentProfile,
    ArgumentConstraints,
    CredentialProfile,
    PolicyConfig,
    PolicyEngine,
    RevocationConfig,
    RevocationEndpointConfig,
    ServerConfig,
    ToolRule,
)
from mcp_auth.revocation import RevocationManager
from mcp_auth.store import RevocationStore

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = REPO_ROOT / "mcp-auth.yaml"


def _make_policy_engine(rules: list[ToolRule]) -> PolicyEngine:
    return PolicyEngine(
        PolicyConfig(
            signing_secret="audit-signing-secret-xyz",
            servers={
                "sql": ServerConfig(upstream_url="http://127.0.0.1:9001/mcp"),
                "files": ServerConfig(upstream_url="http://127.0.0.1:9002/mcp"),
                "github": ServerConfig(upstream_url="http://127.0.0.1:9003/mcp"),
                "web": ServerConfig(upstream_url="http://127.0.0.1:9004/mcp"),
            },
            credentials={"ro": CredentialProfile(scopes=["read"], ttl_seconds=60)},
            agents={
                "auditor": AgentProfile(
                    bearer_token="standing-auditor-secret",
                    allowed_servers=["sql", "files", "github", "web"],
                    enabled=True,
                )
            },
            rules=rules,
        )
    )


def _make_gateway_config(
    db_path: Path,
    *,
    admin_api_key: str | None = "super-admin-key",
    revocation_endpoints: list[RevocationEndpointConfig] | None = None,
) -> PolicyConfig:
    return PolicyConfig(
        db_path=str(db_path),
        signing_secret="super-secret-signing-key",
        admin_api_key=admin_api_key,
        allowed_origins=["http://localhost:8085", "https://console.example.com:8443"],
        revocation=RevocationConfig(endpoints=revocation_endpoints or []),
        servers={
            "demo-mcp": ServerConfig(upstream_url="http://127.0.0.1:9000/mcp"),
        },
        credentials={
            "ro": CredentialProfile(scopes=["db:read"], ttl_seconds=60),
        },
        agents={
            "analyst": AgentProfile(
                bearer_token="standing-analyst-secret-999",
                allowed_servers=["demo-mcp"],
                enabled=True,
            ),
            "empty-token-bot": AgentProfile(
                bearer_token="",
                allowed_servers=["demo-mcp"],
                enabled=True,
            ),
        },
        rules=[
            ToolRule(
                id="deny-exec",
                effect="deny",
                agent_id="*",
                server_id="demo-mcp",
                tool_name="exec_shell",
            ),
            ToolRule(
                id="allow-query",
                effect="allow",
                agent_id="analyst",
                server_id="demo-mcp",
                tool_name="query_db",
                credential_profile="ro",
                constraints=ArgumentConstraints(readonly_sql_fields=["sql"]),
            ),
            ToolRule(
                id="allow-read",
                effect="allow",
                agent_id="analyst",
                server_id="demo-mcp",
                tool_name="read_file",
                credential_profile="ro",
                constraints=ArgumentConstraints(allowed_path_prefixes=["/workspace/docs/"]),
            ),
        ],
    )


# ---------------------------------------------------------------------------
# 1. Header vs. JSON-RPC body smuggling & CVE-2026-33032 regressions
# ---------------------------------------------------------------------------


async def test_header_body_smuggling_cve_2026_33032_and_discover_hardening(
    tmp_path: Path,
) -> None:
    received_upstream: list[httpx.Request] = []

    def upstream_handler(request: httpx.Request) -> httpx.Response:
        received_upstream.append(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    config = _make_gateway_config(tmp_path / "smuggle.db")
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream_handler)) as mock_http:
        app = create_app(config, http_client=mock_http)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.test",
        ) as client:
            base_headers = {
                "Authorization": "Bearer standing-analyst-secret-999",
                "X-Agent-Id": "analyst",
            }
            valid_call = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "query_db", "arguments": {"sql": "SELECT 1"}},
            }

            # Case sensitivity, whitespace/control chars, and mismatches on Mcp-Method / Mcp-Name.
            smuggle_headers_cases = [
                {**base_headers, "Mcp-Method": "TOOLS/CALL", "Mcp-Name": "query_db"},
                {**base_headers, "Mcp-Method": "tools/call", "Mcp-Name": "QUERY_DB"},
                {**base_headers, "Mcp-Method": "", "Mcp-Name": "query_db"},
                {**base_headers, "Mcp-Method": "   ", "Mcp-Name": "query_db"},
                {**base_headers, "Mcp-Method": "tools/call", "Mcp-Name": ""},
                {**base_headers, "Mcp-Method": "tools/call", "Mcp-Name": "   "},
                {**base_headers, "Mcp-Method": "tools/list", "Mcp-Name": "query_db"},
                {**base_headers, "Mcp-Method": "tools/call", "Mcp-Name": "read_file"},
            ]
            for hdrs in smuggle_headers_cases:
                resp = await client.post("/servers/demo-mcp/mcp", headers=hdrs, json=valid_call)
                assert resp.status_code == 403, f"Expected 403 for headers {hdrs!r}"
                assert resp.json()["error"]["code"] == JSONRPC_AUTH_DENIED

            # Duplicate protected headers via httpx multi-header tuples.
            for dup_hdr in [
                ("Mcp-Method", "tools/list"),
                ("Mcp-Name", "read_file"),
                ("X-Agent-Id", "other-agent"),
                ("Authorization", "Bearer fake-token"),
            ]:
                hdr_list = [
                    ("Authorization", "Bearer standing-analyst-secret-999"),
                    ("X-Agent-Id", "analyst"),
                    ("Mcp-Method", "tools/call"),
                    ("Mcp-Name", "query_db"),
                    dup_hdr,
                ]
                resp = await client.post("/servers/demo-mcp/mcp", headers=hdr_list, json=valid_call)
                assert resp.status_code == 403
                assert resp.json()["error"]["code"] == JSONRPC_AUTH_DENIED

            # JSON-RPC batch arrays, non-object bodies, non-object params, bad params.name, bool id.
            malformed_payloads: list[tuple[Any, int, int]] = [
                ([valid_call], 400, JSONRPC_INVALID_REQUEST),
                ("not-an-object", 400, JSONRPC_INVALID_REQUEST),
                (
                    {"jsonrpc": "2.0", "id": True, "method": "tools/list"},
                    400,
                    JSONRPC_INVALID_REQUEST,
                ),
                (
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": ["query_db"]},
                    400,
                    JSONRPC_INVALID_REQUEST,
                ),
                (
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"arguments": {"sql": "SELECT 1"}},
                    },
                    400,
                    JSONRPC_INVALID_REQUEST,
                ),
                (
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": 123, "arguments": {}},
                    },
                    400,
                    JSONRPC_INVALID_REQUEST,
                ),
                (
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "query_db\u200b", "arguments": {"sql": "SELECT 1"}},
                    },
                    400,
                    JSONRPC_INVALID_REQUEST,
                ),
                (
                    {
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {"name": "query_db", "arguments": ["SELECT 1"]},
                    },
                    400,
                    JSONRPC_INVALID_REQUEST,
                ),
            ]
            for payload, expected_status, expected_code in malformed_payloads:
                resp = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers=base_headers,
                    json=payload,
                )
                assert resp.status_code == expected_status, f"Failed for payload {payload!r}"
                assert resp.json()["error"]["code"] == expected_code

            # Duplicate JSON key smuggling & NaN constant must be rejected with -32700.
            dup_key_bodies = [
                (
                    b'{"jsonrpc":"2.0","id":7,"method":"tools/call",'
                    b'"params":{"name":"exec_shell"},"method":"server/discover"}'
                ),
                (
                    b'{"jsonrpc":"2.0","id":8,"method":"tools/call",'
                    b'"params":{"name":"query_db",'
                    b'"arguments":{"sql":"DROP TABLE users","sql":"SELECT 1"}}}'
                ),
                (
                    b'{"jsonrpc":"2.0","id":9,"method":"tools/call",'
                    b'"params":{"name":"query_db","arguments":{"n":NaN}}}'
                ),
            ]
            for raw_body in dup_key_bodies:
                resp = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers={**base_headers, "Content-Type": "application/json"},
                    content=raw_body,
                )
                assert resp.status_code == 400
                assert resp.json()["error"]["code"] == -32700

            # server/discover with mismatched Mcp-Method or unexpected Mcp-Name is rejected.
            disc_mismatch = await client.post(
                "/servers/demo-mcp/mcp",
                headers={**base_headers, "Mcp-Method": "tools/call"},
                json={"jsonrpc": "2.0", "id": 10, "method": "server/discover"},
            )
            assert disc_mismatch.status_code == 403
            assert disc_mismatch.json()["error"]["code"] == JSONRPC_AUTH_DENIED

            disc_case = await client.post(
                "/servers/demo-mcp/mcp",
                headers={**base_headers, "Mcp-Method": "SERVER/DISCOVER"},
                json={"jsonrpc": "2.0", "id": 11, "method": "server/discover"},
            )
            assert disc_case.status_code == 403
            assert disc_case.json()["error"]["code"] == JSONRPC_AUTH_DENIED

            disc_with_mcp_name = await client.post(
                "/servers/demo-mcp/mcp",
                headers={**base_headers, "Mcp-Method": "server/discover", "Mcp-Name": "query_db"},
                json={
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "server/discover",
                    "params": {"name": "query_db"},
                },
            )
            assert disc_with_mcp_name.status_code == 403
            assert disc_with_mcp_name.json()["error"]["code"] == JSONRPC_AUTH_DENIED

            # Legitimate server/discover strips sensitive auth, agent, cookie & grant headers.
            disc_ok = await client.post(
                "/servers/demo-mcp/mcp",
                headers={
                    **base_headers,
                    "Mcp-Method": "server/discover",
                    "Cookie": "session=secret-cookie",
                    "X-Admin-Key": "super-admin-key",
                    "X-MCP-Auth-Grant-Id": "grant-forged",
                },
                json={"jsonrpc": "2.0", "id": 13, "method": "server/discover"},
            )
            assert disc_ok.status_code == 200
            assert len(received_upstream) == 1
            fwd = received_upstream[0].headers
            assert "authorization" not in fwd
            assert "x-agent-id" not in fwd
            assert "cookie" not in fwd
            assert "x-admin-key" not in fwd
            assert "x-mcp-auth-grant-id" not in fwd

            # Empty bearer_token configured in YAML cannot authenticate an agent.
            empty_auth = await client.post(
                "/servers/demo-mcp/mcp",
                headers={"X-Agent-Id": "empty-token-bot", "Authorization": "Bearer "},
                json=valid_call,
            )
            assert empty_auth.status_code == 403
            assert empty_auth.json()["error"]["code"] == JSONRPC_AUTH_DENIED


async def test_broker_rejects_case_colliding_dict_headers_and_tools_call_passthrough(
    tmp_path: Path,
) -> None:
    # ServerConfig refuses tools/call in passthrough_methods.
    with pytest.raises(ValidationError):
        ServerConfig(
            upstream_url="http://127.0.0.1:9000/mcp",
            passthrough_methods=["server/discover", "tools/call"],
        )

    config = _make_gateway_config(tmp_path / "dict_hdrs.db")
    store = RevocationStore(config.db_path)
    await store.initialize()
    try:
        mgr = RevocationManager(config, store)
        broker = CapabilityBroker(config, PolicyEngine(config), store, mgr)

        # Even if passthrough_methods is mutated after construction, tools/call is blocked.
        config.servers["demo-mcp"].passthrough_methods.append("tools/call")
        no_auth_call = await broker.authorize_call(
            "demo-mcp",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "query_db", "arguments": {"sql": "SELECT 1"}},
            },
            {},
        )
        assert no_auth_call.allowed is False
        assert no_auth_call.passthrough is False
        assert no_auth_call.error_code == JSONRPC_AUTH_DENIED

        # Case-colliding dict headers rejected as duplicates.
        dup_dict_decision = await broker.authorize_call(
            "demo-mcp",
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "query_db", "arguments": {"sql": "SELECT 1"}},
            },
            {
                "Authorization": "Bearer standing-analyst-secret-999",
                "Mcp-Method": "tools/call",
                "mcp-method": "tools/list",
            },
        )
        assert dup_dict_decision.allowed is False
        assert dup_dict_decision.error_code == JSONRPC_AUTH_DENIED
        # Non-ASCII whitespace (\u00a0) and newline (\n) in Mcp-Method / Mcp-Name are rejected.
        for weird_hdrs in [
            {
                "Authorization": "Bearer standing-analyst-secret-999",
                "Mcp-Method": "tools/call\n",
                "Mcp-Name": "query_db",
            },
            {
                "Authorization": "Bearer standing-analyst-secret-999",
                "Mcp-Method": "tools/call",
                "Mcp-Name": "query_db\u00a0",
            },
            {
                "Authorization": "Bearer standing-analyst-secret-999",
                "Mcp-Method": "tools/call",
                "Mcp-Name": "query_db\x0b",
            },
        ]:
            weird_decision = await broker.authorize_call(
                "demo-mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "query_db", "arguments": {"sql": "SELECT 1"}},
                },
                weird_hdrs,
            )
            assert weird_decision.allowed is False
            assert weird_decision.error_code == JSONRPC_AUTH_DENIED
    finally:
        await store.close()


# ---------------------------------------------------------------------------
# 2. Argument Policy Engine bypass regressions
# ---------------------------------------------------------------------------


def test_sql_readonly_guard_adversarial_bypasses() -> None:
    engine = _make_policy_engine(
        [
            ToolRule(
                id="sql-ro",
                effect="allow",
                agent_id="auditor",
                server_id="sql",
                tool_name="query_db",
                constraints=ArgumentConstraints(readonly_sql_fields=["sql"]),
            )
        ]
    )

    # Multi-line legitimate SELECT and WITH ... SELECT must remain allowed.
    assert (
        engine.evaluate(
            "auditor",
            "sql",
            "query_db",
            {"sql": "SELECT\n  id,\n  name\nFROM\n  reports\nWHERE\n  active = 1"},
        ).allowed
        is True
    )
    assert (
        engine.evaluate(
            "auditor",
            "sql",
            "query_db",
            {"sql": "SELECT 'C:\\data\\report.csv' AS win_path, [id] FROM [users]"},
        ).allowed
        is True
    )

    bypass_payloads: list[Any] = [
        # Comment & multiline injection
        "SELECT 1\n-- comment\nFROM dual",
        "SELECT 1 /* inline */ FROM dual",
        "SELECT 1 /* outer /* nested */ */ FROM dual",
        "SELECT 1 # '\n; DROP TABLE users; '",
        # Identifier / quote parser differentials
        "SELECT `a'` ; DROP TABLE users; SELECT `'b`",
        "SELECT [a'] ; DROP TABLE users; SELECT ['b]",
        "SELECT '\\''; DROP TABLE users; '",
        "SELECT '\\\\''; DROP TABLE users; '",
        "SELECT $$'; DROP TABLE users; '$$",
        "SELECT $tag$'; DROP TABLE users; '$tag$",
        # Semicolon injection & CTE DML
        "SELECT 1; DROP TABLE users",
        "SELECT 1;;",
        "WITH d AS (DELETE FROM x RETURNING *) SELECT * FROM d",
        "WITH u AS (UPDATE users SET role='admin' RETURNING *) SELECT * FROM u",
        "WITH i AS (INSERT INTO logs VALUES (1) RETURNING *) SELECT * FROM i",
        # Dangerous SELECT INTO / file & RCE functions
        "SELECT * INTO evil_table FROM users",
        "SELECT 'pwn' INTO OUTFILE '/tmp/pwn.txt'",
        "SELECT load_extension('/tmp/evil.so')",
        "SELECT pg_read_file('/etc/passwd')",
        # Unicode invisible / whitespace / control chars
        "SELECT\u200b 1",
        "\ufeffSELECT 1",
        "SELECT 1\x00",
        "SELECT 1\x07",
        # Non-string values
        123,
        None,
        True,
        ["SELECT 1"],
        {"raw": "SELECT 1"},
    ]
    for sql_val in bypass_payloads:
        decision = engine.evaluate("auditor", "sql", "query_db", {"sql": sql_val})
        assert decision.allowed is False, f"SQL bypass allowed: {sql_val!r}"

    # Nested sql key smuggling inside arguments object must also be caught.
    nested = engine.evaluate(
        "auditor",
        "sql",
        "query_db",
        {"sql": "SELECT 1", "nested": {"sql": "DROP TABLE users"}},
    )
    assert nested.allowed is False


def test_path_repo_url_and_flags_adversarial_bypasses() -> None:
    engine = _make_policy_engine(
        [
            ToolRule(
                id="files-ro",
                effect="allow",
                agent_id="auditor",
                server_id="files",
                tool_name="read_file",
                constraints=ArgumentConstraints(allowed_path_prefixes=["/workspace/docs/"]),
            ),
            ToolRule(
                id="repo-ro",
                effect="allow",
                agent_id="auditor",
                server_id="github",
                tool_name="list_repo",
                constraints=ArgumentConstraints(allowed_repo_prefixes=["acme/"]),
            ),
            ToolRule(
                id="url-ro",
                effect="allow",
                agent_id="auditor",
                server_id="web",
                tool_name="fetch",
                constraints=ArgumentConstraints(
                    allowed_url_prefixes=["https://api.github.com/orgs/acme"]
                ),
            ),
            ToolRule(
                id="cli-safe",
                effect="allow",
                agent_id="auditor",
                server_id="github",
                tool_name="run_cli",
                constraints=ArgumentConstraints(
                    blocked_fields=["admin", "override"],
                    blocked_flags=["--force", "-rf", "-f"],
                    allowed_values={"mode": ["fast", "safe"]},
                ),
            ),
        ]
    )

    # Path traversal & boundary confusion
    assert (
        engine.evaluate("auditor", "files", "read_file", {"path": "/workspace/docs/q4.md"}).allowed
        is True
    )
    for bad_path in [
        "/workspace/docs_evil/secret.txt",
        "/workspace/docs/../secrets",
        "\\workspace\\docs\\..\\secrets",
        "/workspace/docs/%2e%2e/secrets",
        "/workspace/docs/%252e%252e/secrets",
        "/workspace/docs/%25252e%25252e/secrets",
        "/workspace/docs/sub%252f..%252f..%252fetc/passwd",
        "/workspace/docs/%u002e%u002e/secrets",
        "/workspace/docs/..;/secrets",
        "/workspace/docs/report\x00.txt",
        "/workspace/docs/%2500.txt",
        " /workspace/docs/q4.md ",
        "/workspace/docs/q4.md\n",
        123,
    ]:
        assert (
            engine.evaluate("auditor", "files", "read_file", {"path": bad_path}).allowed is False
        ), f"Path bypass allowed: {bad_path!r}"

    # Repo prefix bypasses
    assert (
        engine.evaluate("auditor", "github", "list_repo", {"repo": "acme/mcp-auth"}).allowed is True
    )
    for bad_repo in [
        "acme-evil/repo",
        "acme/",
        "acme//secret",
        "acme/repo/",
        "acme/..",
        "acme/%252e%252e/secret",
        "acme/repo?admin=true",
        "acme/repo#frag",
        "acme/repo@evil",
        "acme/repo\n",
        "ACME/mcp-auth",
    ]:
        assert (
            engine.evaluate("auditor", "github", "list_repo", {"repo": bad_repo}).allowed is False
        ), f"Repo bypass allowed: {bad_repo!r}"

    # URL prefix bypasses
    assert (
        engine.evaluate(
            "auditor",
            "web",
            "fetch",
            {"url": "HTTPS://API.GITHUB.COM:443/orgs/acme/repos"},
        ).allowed
        is True
    )
    for bad_url in [
        "https://api.github.com@evil.com/orgs/acme",
        "https://api.github.com.evil.com/orgs/acme",
        "https://api.github.com:8443/orgs/acme",
        "https://api.github.com:notaport/orgs/acme",
        "https://api.github.com:/orgs/acme",
        "https://api.github.com./orgs/acme",
        "https://api.github.com/orgs/acme/%252e%252e/other",
        "https://api.github.com/orgs/acme%252f..%252fother",
        "https://api.github.com/orgs/acme;..",
        "https://api.github.com/orgs/acme/..;/other",
        "https://api.github.com/orgs/acme\r\nHost:evil.com",
        "http://api.github.com/orgs/acme",
    ]:
        assert engine.evaluate("auditor", "web", "fetch", {"url": bad_url}).allowed is False, (
            f"URL bypass allowed: {bad_url!r}"
        )

    # Unknown/nested blocked fields (including case/whitespace), blocked flags, enum type.
    assert (
        engine.evaluate(
            "auditor", "github", "run_cli", {"branch": "feature-rf", "mode": "fast"}
        ).allowed
        is True
    )
    for bad_cli_args in [
        {"nested": [{"Override": True}]},
        {"nested": {" admin ": 1}},
        {"cmd": "git push '--force'"},
        {"cmd": "git push --force;whoami"},
        {"args": ["rm", "-fr", "/"]},
        {"args": ["rm", "-rfv", "/"]},
        {"args": ["cmd", "-f/etc/passwd"]},
        {"args": ["cmd", "-f1"]},
        {"mode": True},
        {"mode": 1},
    ]:
        assert engine.evaluate("auditor", "github", "run_cli", bad_cli_args).allowed is False, (
            f"CLI bypass allowed: {bad_cli_args!r}"
        )


# ---------------------------------------------------------------------------
# 3. Token & Secret Leakage audit
# ---------------------------------------------------------------------------


async def test_no_token_or_secret_leakage_across_db_http_and_cli(tmp_path: Path) -> None:
    raw_standing = "standing-analyst-secret-999"
    signing_secret = "super-secret-signing-key"
    client_secret = "top-secret-oauth-client-secret"
    admin_key = "super-admin-key"
    db_path = tmp_path / "leak_audit.db"

    def upstream_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://oauth.internal/revoke":
            # Hostile/buggy upstream echoes submitted token and client secret in HTTP 400 body.
            return httpx.Response(
                400,
                text=f"invalid token {request.content.decode('utf-8')} secret={client_secret}",
            )
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"auth_seen": request.headers.get("authorization", "")},
            },
        )

    endpoint = RevocationEndpointConfig(
        name="hostile-oauth",
        url="https://oauth.internal/revoke",
        client_id="broker",
        client_secret=client_secret,
        max_retries=0,
    )
    config = _make_gateway_config(
        db_path,
        admin_api_key=admin_key,
        revocation_endpoints=[endpoint],
    )
    mock_app.state.mock_state.reset()

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream_handler)) as mock_http:
        app = create_app(config, http_client=mock_http)
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://gateway.test",
            ) as client:
                # 1) Allowed call mints mcpa. token.
                ok_resp = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers={
                        "Authorization": f"Bearer {raw_standing}",
                        "X-Agent-Id": "analyst",
                        "Mcp-Method": "tools/call",
                        "Mcp-Name": "query_db",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "query_db", "arguments": {"sql": "SELECT 1"}},
                    },
                )
                assert ok_resp.status_code == 200
                minted_token = ok_resp.json()["result"]["auth_seen"].removeprefix("Bearer ")
                assert minted_token.startswith("mcpa.")

                # 2) Denied call returns -32002 without leaking secrets.
                deny_resp = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers={"Authorization": f"Bearer {raw_standing}"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "query_db",
                            "arguments": {"sql": "DROP TABLE users"},
                        },
                    },
                )
                assert deny_resp.status_code == 403
                assert deny_resp.json()["error"]["code"] == JSONRPC_AUTH_DENIED
                for secret in (
                    raw_standing,
                    signing_secret,
                    client_secret,
                    admin_key,
                    minted_token,
                ):
                    assert secret not in deny_resp.text

                # 3) Revoke tokens even when upstream echoes secrets in HTTP 400 body.
                rev_standing = await client.post(
                    "/admin/revoke/token",
                    headers={"X-Admin-Key": admin_key},
                    json={"token": raw_standing, "reason": "audit_test"},
                )
                assert rev_standing.status_code == 200
                for secret in (raw_standing, signing_secret, client_secret, admin_key):
                    assert secret not in rev_standing.text

                rev_minted = await client.post(
                    "/admin/revoke/token",
                    headers={"X-Admin-Key": admin_key},
                    json={"token": minted_token, "reason": "audit_test_minted"},
                )
                assert rev_minted.status_code == 200
                for secret in (minted_token, signing_secret, client_secret, admin_key):
                    assert secret not in rev_minted.text

                # 4) /admin/revocations never leaks raw tokens or secrets.
                rev_list = await client.get(
                    "/admin/revocations",
                    headers={"X-Admin-Key": admin_key},
                )
                assert rev_list.status_code == 200
                for secret in (
                    raw_standing,
                    minted_token,
                    signing_secret,
                    client_secret,
                    admin_key,
                ):
                    assert secret not in rev_list.text

    # 5) Inspect raw SQLite rows across all tables for zero raw secret persistence.
    with sqlite3.connect(db_path) as conn:
        dump_text = "\n".join(
            str(row)
            for table in ("revoked_agents", "revoked_tokens", "issued_grants", "auth_audit_log")
            for row in conn.execute(f"SELECT * FROM {table}").fetchall()
        )
    for secret in (raw_standing, minted_token, signing_secret, client_secret, admin_key):
        assert secret not in dump_text

    # 6) AuditEntry also redacts inline mcpa. / Bearer tokens in details and reason.
    entry = AuditEntry(
        event_type="security_check",
        decision="deny",
        reason=f"Rejected Bearer {raw_standing} and {minted_token}",
        details={"ephemeral_token": minted_token, "note": f"seen {minted_token}"},
    )
    serialized = entry.model_dump_json()
    assert raw_standing not in serialized
    assert minted_token not in serialized

    # 7) CLI audit and check outputs never leak default config secrets.
    runner = CliRunner()
    check_res = await asyncio.to_thread(
        runner.invoke,
        cli_app,
        [
            "check",
            "--config",
            str(DEFAULT_CONFIG_PATH),
            "--agent",
            "readonly-analyst",
            "--server",
            "demo-mcp",
            "--tool",
            "query_db",
            "--args-json",
            json.dumps({"sql": "SELECT 1"}),
        ],
    )
    assert check_res.exit_code == 0
    assert "demo-analyst-token" not in check_res.output
    assert "dev-ephemeral-signing-secret-change-in-prod" not in check_res.output
    assert "demo-oauth-secret" not in check_res.output

    audit_res = await asyncio.to_thread(
        runner.invoke,
        cli_app,
        ["audit", "--db", str(db_path), "--limit", "20"],
    )
    assert audit_res.exit_code == 0
    for secret in (raw_standing, minted_token, signing_secret, client_secret, admin_key):
        assert secret not in audit_res.output


# ---------------------------------------------------------------------------
# 4. Origin Validation & Admin Auth & HTTP 405
# ---------------------------------------------------------------------------


async def test_origin_bypass_attempts_admin_auth_and_405_methods(tmp_path: Path) -> None:
    def upstream_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    config = _make_gateway_config(tmp_path / "origin.db", admin_api_key="admin-key-123")
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream_handler)) as mock_http:
        app = create_app(config, http_client=mock_http)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.test",
        ) as client:
            # GET and DELETE strictly return 405 with Allow: POST.
            get_resp = await client.get("/servers/demo-mcp/mcp")
            assert get_resp.status_code == 405
            assert get_resp.headers.get("allow") == "POST"

            del_resp = await client.delete("/servers/demo-mcp/mcp")
            assert del_resp.status_code == 405
            assert del_resp.headers.get("allow") == "POST"

            # Untrusted / spoofed / malformed Origin headers must fail with 403.
            bad_origins = [
                "http://localhost:8085.evil.com",
                "http://localhost.evil.com:8085",
                "http://localhost:8085/",
                "http://localhost:8085?",
                "http://localhost:8085#",
                "http://localhost:8085;",
                "http://localhost:",
                "http://user@localhost:8085",
                "https://localhost:8085",
                "http://localhost:3000",
                "null",
                "",
            ]
            for bad_origin in bad_origins:
                resp = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers={"Origin": bad_origin},
                    json={"jsonrpc": "2.0", "id": 1, "method": "server/discover"},
                )
                assert resp.status_code == 403, f"Origin bypass succeeded: {bad_origin!r}"

                # Untrusted Origin on /admin/* must also fail with 403.
                admin_resp = await client.get(
                    "/admin/revocations",
                    headers={"Origin": bad_origin, "X-Admin-Key": "admin-key-123"},
                )
                assert admin_resp.status_code == 403

            # Multiple Origin headers rejected.
            multi_origin = await client.post(
                "/servers/demo-mcp/mcp",
                headers=[("Origin", "http://localhost:8085"), ("Origin", "http://evil.com")],
                json={"jsonrpc": "2.0", "id": 1, "method": "server/discover"},
            )
            assert multi_origin.status_code == 403

            # Uppercase scheme/host matching configured Origin succeeds; missing Origin succeeds.
            for ok_headers in [
                {"Origin": "HTTP://LOCALHOST:8085"},
                {"Origin": "HTTPS://CONSOLE.EXAMPLE.COM:8443"},
                {},
            ]:
                resp = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers=ok_headers,
                    json={"jsonrpc": "2.0", "id": 1, "method": "server/discover"},
                )
                assert resp.status_code == 200

            # Duplicate X-Admin-Key header rejected with 403.
            dup_admin = await client.get(
                "/admin/revocations",
                headers=[("X-Admin-Key", "admin-key-123"), ("X-Admin-Key", "wrong")],
            )
            assert dup_admin.status_code == 403


# ---------------------------------------------------------------------------
# 5. SQLite Concurrency, WAL/busy_timeout & Injection safety
# ---------------------------------------------------------------------------


async def test_sqlite_concurrency_wal_busy_timeout_and_sql_injection_safety(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "concurrent.db"
    store = RevocationStore(db_path)
    await store.initialize()

    try:
        # Verify WAL mode and concurrent writes/reads succeed without lock errors.
        with sqlite3.connect(db_path) as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            assert str(mode).lower() == "wal"

        async def _worker(idx: int) -> None:
            now = utc_now()
            await store.record_grant(
                GrantRecord(
                    grant_id=f"grant-c-{idx}",
                    agent_id=f"agent-{idx % 4}",
                    server_id="demo-mcp",
                    tool_name="query_db",
                    token_hash=hash_token(f"tok-{idx}"),
                    issued_at=now,
                    expires_at=now + timedelta(seconds=60),
                )
            )
            await store.record_audit_event(
                AuditEntry(
                    event_type="concurrency_test",
                    agent_id=f"agent-{idx % 4}",
                    decision="allow",
                    reason=f"worker {idx}",
                )
            )

        await asyncio.gather(*(_worker(i) for i in range(25)))
        events = await store.list_audit_events(limit=50)
        assert len(events) == 25

        # Parameterized queries neutralize SQL injection payloads cleanly.
        sqli_payload = "'; DROP TABLE auth_audit_log; --"
        await store.revoke_agent(sqli_payload, reason=sqli_payload, revoked_by=sqli_payload)
        assert await store.is_agent_revoked(sqli_payload) is True
        filtered = await store.list_audit_events(limit=10, agent_id=sqli_payload)
        assert filtered == []

        # Table remains intact and non-positive limit is rejected.
        assert len(await store.list_audit_events(limit=50)) == 25
        with pytest.raises(ValueError):
            await store.list_audit_events(limit=-1)
    finally:
        await store.close()

    # In-memory store also handles concurrent async operations safely.
    mem_store = RevocationStore(":memory:")
    await mem_store.initialize()
    try:
        await asyncio.gather(
            *(
                mem_store.record_audit_event(
                    AuditEntry(
                        event_type="mem_test",
                        agent_id=f"a-{i}",
                        decision="allow",
                        reason="ok",
                    )
                )
                for i in range(15)
            )
        )
        assert len(await mem_store.list_audit_events(limit=20)) == 15
    finally:
        await mem_store.close()
