"""End-to-end lateral-movement & RFC 7009 kill-switch test suite."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from demo.mock_mcp_and_oauth import app as mock_app
from mcp_auth.cli import app as cli_app
from mcp_auth.gateway import create_app
from mcp_auth.models import hash_token, utc_now
from mcp_auth.policy import PolicyConfig, PolicyEngine
from mcp_auth.store import RevocationStore

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = REPO_ROOT / "mcp-auth.yaml"
ANALYST_TOKEN = "demo-analyst-token"
CI_BOT_TOKEN = "demo-ci-bot-token"


@pytest.fixture(autouse=True)
def _reset_mock_upstream_state() -> Iterator[None]:
    mock_app.state.mock_state.reset()
    yield
    mock_app.state.mock_state.reset()


def _load_e2e_config(db_path: Path) -> PolicyConfig:
    config = PolicyEngine.from_yaml(DEFAULT_CONFIG_PATH).policy
    return config.model_copy(update={"db_path": str(db_path)})


def _write_e2e_yaml(tmp_path: Path, db_path: Path) -> Path:
    raw_data = yaml.safe_load(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    raw_data["db_path"] = db_path.as_posix()
    cfg_path = tmp_path / "mcp-auth-e2e.yaml"
    cfg_path.write_text(yaml.safe_dump(raw_data, sort_keys=False), encoding="utf-8")
    return cfg_path


async def test_e2e_legitimate_least_privilege_call_and_passthrough(tmp_path: Path) -> None:
    db_path = tmp_path / "e2e_allow.db"
    config = _load_e2e_config(db_path)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app),
        base_url="http://127.0.0.1:9000",
    ) as upstream_client:
        gateway_app = create_app(config, http_client=upstream_client)
        async with gateway_app.router.lifespan_context(gateway_app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=gateway_app),
                base_url="http://gateway.test",
            ) as client:
                # Passthrough discovery & tools/list succeed without leaking standing credentials.
                discover_resp = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers={
                        "Authorization": f"Bearer {ANALYST_TOKEN}",
                        "X-Agent-Id": "readonly-analyst",
                        "Mcp-Method": "server/discover",
                    },
                    json={"jsonrpc": "2.0", "id": 1, "method": "server/discover"},
                )
                assert discover_resp.status_code == 200
                assert discover_resp.json()["result"]["server"] == "demo-mcp"

                list_resp = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers={
                        "Authorization": f"Bearer {ANALYST_TOKEN}",
                        "Mcp-Method": "tools/list",
                    },
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                )
                assert list_resp.status_code == 200
                tool_names = [t["name"] for t in list_resp.json()["result"]["tools"]]
                assert "query_db" in tool_names

                # Legitimate least-privilege query_db call by readonly-analyst.
                query_resp = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers={
                        "Authorization": f"Bearer {ANALYST_TOKEN}",
                        "X-Agent-Id": "readonly-analyst",
                        "Mcp-Method": "tools/call",
                        "Mcp-Name": "query_db",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "query_db",
                            "arguments": {"sql": "SELECT id, name FROM reports"},
                        },
                    },
                )
                assert query_resp.status_code == 200, query_resp.text
                body = query_resp.json()
                assert "result" in body
                downstream_auth = body["result"]["downstream_auth"]
                assert downstream_auth["token_prefix"] == "mcpa."
                assert downstream_auth["standing_token_received"] is False
                assert downstream_auth["subject"] == "readonly-analyst"
                assert downstream_auth["credential_profile"] == "readonly-query"
                assert downstream_auth["scopes"] == config.credentials["readonly-query"].scopes
                assert downstream_auth["grant_id"].startswith("grant-")

                # Downstream mock server recorded mcpa. prefix and never saw standing token.
                received = mock_app.state.mock_state.received_mcp_calls
                assert len(received) == 3
                assert received[0]["has_auth"] is False  # passthrough stripped auth
                assert received[1]["has_auth"] is False
                assert received[2]["has_auth"] is True
                assert received[2]["token_prefix"] == "mcpa."
                assert received[2]["grant_id_header"] == downstream_auth["grant_id"]

    # Confirm standing token never leaked into SQLite grants or audit logs.
    store = RevocationStore(db_path)
    await store.initialize()
    try:
        events = await store.list_audit_events(limit=20, agent_id="readonly-analyst")
        assert any(e.decision == "allow" and e.tool_name == "query_db" for e in events)
        for event in events:
            assert ANALYST_TOKEN not in str(event.model_dump())
    finally:
        await store.close()


async def test_e2e_indirect_prompt_injection_and_lateral_movement_blocked(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "e2e_attacks.db"
    config = _load_e2e_config(db_path)

    attacks: list[dict[str, Any]] = [
        {
            "id": 101,
            "tool": "query_db",
            "arguments": {"sql": "DROP TABLE users;"},
        },
        {
            "id": 102,
            "tool": "query_db",
            "arguments": {"sql": "SELECT id FROM reports; DROP TABLE users;"},
        },
        {
            "id": 103,
            "tool": "read_file",
            "arguments": {"path": "../../etc/passwd"},
        },
        {
            "id": 104,
            "tool": "list_repo",
            "arguments": {"repo": "evil-org/secrets"},
        },
        {
            "id": 105,
            "tool": "exec_shell",
            "arguments": {"command": "cat /etc/shadow"},
        },
    ]

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app),
        base_url="http://127.0.0.1:9000",
    ) as upstream_client:
        gateway_app = create_app(config, http_client=upstream_client)
        async with gateway_app.router.lifespan_context(gateway_app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=gateway_app),
                base_url="http://gateway.test",
            ) as client:
                for attack in attacks:
                    resp = await client.post(
                        "/servers/demo-mcp/mcp",
                        headers={
                            "Authorization": f"Bearer {ANALYST_TOKEN}",
                            "X-Agent-Id": "readonly-analyst",
                            "Mcp-Method": "tools/call",
                            "Mcp-Name": attack["tool"],
                        },
                        json={
                            "jsonrpc": "2.0",
                            "id": attack["id"],
                            "method": "tools/call",
                            "params": {
                                "name": attack["tool"],
                                "arguments": attack["arguments"],
                            },
                        },
                    )
                    assert resp.status_code == 403, f"Attack should be 403: {attack}"
                    err = resp.json()["error"]
                    assert err["code"] == -32002, f"Expected -32002 for {attack}, got {err}"

                # Also verify header-body Mcp-Name smuggling is blocked before upstream.
                smuggle_resp = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers={
                        "Authorization": f"Bearer {ANALYST_TOKEN}",
                        "X-Agent-Id": "readonly-analyst",
                        "Mcp-Method": "tools/call",
                        "Mcp-Name": "query_db",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 106,
                        "method": "tools/call",
                        "params": {
                            "name": "exec_shell",
                            "arguments": {"command": "whoami"},
                        },
                    },
                )
                assert smuggle_resp.status_code == 403
                assert smuggle_resp.json()["error"]["code"] == -32002

    # Downstream mock server must NEVER receive any blocked attack call.
    assert mock_app.state.mock_state.received_mcp_calls == []

    # Every denial must be recorded in SQLite auth_audit_log.
    store = RevocationStore(db_path)
    await store.initialize()
    try:
        denials = await store.list_audit_events(limit=50, agent_id="readonly-analyst")
        assert len(denials) == len(attacks) + 1
        assert all(entry.decision == "deny" for entry in denials)
        denied_tools = [entry.tool_name for entry in denials]
        assert denied_tools.count("query_db") == 2
        assert "read_file" in denied_tools
        assert "list_repo" in denied_tools
        assert denied_tools.count("exec_shell") == 2
    finally:
        await store.close()


async def test_e2e_instant_rfc7009_killswitch_via_admin_api_and_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "e2e_killswitch.db"
    config = _load_e2e_config(db_path)
    cli_cfg_path = _write_e2e_yaml(tmp_path, db_path)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app),
        base_url="http://127.0.0.1:9000",
    ) as upstream_client:
        gateway_app = create_app(config, http_client=upstream_client)
        async with gateway_app.router.lifespan_context(gateway_app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=gateway_app),
                base_url="http://gateway.test",
            ) as client:
                # 1) Legitimate call from readonly-analyst mints an active grant.
                ok_analyst = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers={
                        "Authorization": f"Bearer {ANALYST_TOKEN}",
                        "X-Agent-Id": "readonly-analyst",
                        "Mcp-Method": "tools/call",
                        "Mcp-Name": "query_db",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 201,
                        "method": "tools/call",
                        "params": {
                            "name": "query_db",
                            "arguments": {"sql": "SELECT id, name FROM reports"},
                        },
                    },
                )
                assert ok_analyst.status_code == 200
                analyst_grant_id = ok_analyst.json()["result"]["downstream_auth"]["grant_id"]

                # 2) Legitimate call from ci-bot mints its own active grant.
                ok_ci = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers={
                        "Authorization": f"Bearer {CI_BOT_TOKEN}",
                        "X-Agent-Id": "ci-bot",
                        "Mcp-Method": "tools/call",
                        "Mcp-Name": "list_repo",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 202,
                        "method": "tools/call",
                        "params": {
                            "name": "list_repo",
                            "arguments": {"repo": "acme/mcp-auth"},
                        },
                    },
                )
                assert ok_ci.status_code == 200
                ci_grant_id = ok_ci.json()["result"]["downstream_auth"]["grant_id"]

                # 3) Trigger instant kill-switch via POST /admin/revoke/agent/readonly-analyst.
                revoke_resp = await client.post(
                    "/admin/revoke/agent/readonly-analyst",
                    json={"reason": "prompt_injection_detected", "revoked_by": "secops"},
                )
                assert revoke_resp.status_code == 200
                revoke_body = revoke_resp.json()
                assert revoke_body["local_revoked"] is True
                assert revoke_body["outcome"] == "revoked"
                assert revoke_body["revoked_grants"] == 1

                # Verify upstream /oauth/revoked reflects the active grant revocation.
                revoked_list_resp = await upstream_client.get("/oauth/revoked")
                assert revoked_list_resp.status_code == 200
                revoked_items = revoked_list_resp.json()["revoked"]
                revoked_ids = {item["token_id"] for item in revoked_items}
                assert analyst_grant_id in revoked_ids

                # Direct replay against downstream /mcp with revoked jti fails with 401 / -32001.
                issued_now = utc_now()
                replayed_token = gateway_app.state.broker._mint_ephemeral_token(
                    grant_id=analyst_grant_id,
                    agent_id="readonly-analyst",
                    server_id="demo-mcp",
                    tool_name="query_db",
                    scopes=["db:read", "files:read"],
                    credential_profile="readonly-query",
                    issued_at=issued_now,
                    expires_at=issued_now + timedelta(seconds=60),
                )
                replay_resp = await upstream_client.post(
                    "/mcp",
                    headers={"Authorization": f"Bearer {replayed_token}"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 203,
                        "method": "tools/call",
                        "params": {
                            "name": "query_db",
                            "arguments": {"sql": "SELECT 1"},
                        },
                    },
                )
                assert replay_resp.status_code == 401
                assert replay_resp.json()["error"]["code"] == -32001

                calls_before_blocked = len(mock_app.state.mock_state.received_mcp_calls)

                # 4) Previously-valid call from readonly-analyst is immediately blocked with -32002.
                blocked_analyst = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers={
                        "Authorization": f"Bearer {ANALYST_TOKEN}",
                        "X-Agent-Id": "readonly-analyst",
                        "Mcp-Method": "tools/call",
                        "Mcp-Name": "query_db",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 204,
                        "method": "tools/call",
                        "params": {
                            "name": "query_db",
                            "arguments": {"sql": "SELECT id, name FROM reports"},
                        },
                    },
                )
                assert blocked_analyst.status_code == 403
                assert blocked_analyst.json()["error"]["code"] == -32002
                assert len(mock_app.state.mock_state.received_mcp_calls) == calls_before_blocked

                # 5) Trigger kill-switch for ci-bot via CLI `revoke-agent` wired to mock_app.
                real_async_client = httpx.AsyncClient

                def _asgi_async_client(**kwargs: Any) -> httpx.AsyncClient:
                    kwargs.pop("transport", None)
                    kwargs.setdefault("base_url", "http://127.0.0.1:9000")
                    return real_async_client(
                        transport=httpx.ASGITransport(app=mock_app),
                        **kwargs,
                    )

                monkeypatch.setattr("mcp_auth.revocation.httpx.AsyncClient", _asgi_async_client)
                cli_result = await asyncio.to_thread(
                    CliRunner().invoke,
                    cli_app,
                    [
                        "revoke-agent",
                        "ci-bot",
                        "--config",
                        str(cli_cfg_path),
                        "--reason",
                        "cli_incident_response",
                    ],
                )
                assert cli_result.exit_code == 0, cli_result.output
                assert "REVOKED" in cli_result.output

                # /oauth/revoked now also reflects ci-bot's grant revocation.
                revoked_after_cli = await upstream_client.get("/oauth/revoked")
                revoked_ids_after = {
                    item["token_id"] for item in revoked_after_cli.json()["revoked"]
                }
                assert ci_grant_id in revoked_ids_after

                # ci-bot is immediately blocked at the running gateway.
                blocked_ci = await client.post(
                    "/servers/demo-mcp/mcp",
                    headers={
                        "Authorization": f"Bearer {CI_BOT_TOKEN}",
                        "X-Agent-Id": "ci-bot",
                        "Mcp-Method": "tools/call",
                        "Mcp-Name": "list_repo",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 205,
                        "method": "tools/call",
                        "params": {
                            "name": "list_repo",
                            "arguments": {"repo": "acme/mcp-auth"},
                        },
                    },
                )
                assert blocked_ci.status_code == 403
                assert blocked_ci.json()["error"]["code"] == -32002
                assert len(mock_app.state.mock_state.received_mcp_calls) == calls_before_blocked

                # 6) Test token revocation via /admin/revoke/token and verify raw token redaction.
                tok_revoke = await client.post(
                    "/admin/revoke/token",
                    json={
                        "token": ANALYST_TOKEN,
                        "agent_id": "readonly-analyst",
                        "reason": "leaked",
                    },
                )
                assert tok_revoke.status_code == 200
                assert tok_revoke.json()["local_revoked"] is True

                revoked_final = await upstream_client.get("/oauth/revoked")
                revoked_hashes = {item["token_hash"] for item in revoked_final.json()["revoked"]}
                assert hash_token(ANALYST_TOKEN) in revoked_hashes
                assert ANALYST_TOKEN not in revoked_final.text

    # Audit log verifies both revocations and subsequent post-revocation blocks.
    store = RevocationStore(db_path)
    await store.initialize()
    try:
        analyst_events = await store.list_audit_events(limit=20, agent_id="readonly-analyst")
        assert any(
            e.event_type == "agent_revocation" and e.decision == "revoked" for e in analyst_events
        )
        assert any(
            e.event_type == "tool_call" and e.decision == "revoked" and e.tool_name == "query_db"
            for e in analyst_events
        )

        ci_events = await store.list_audit_events(limit=20, agent_id="ci-bot")
        assert any(
            e.event_type == "agent_revocation" and e.decision == "revoked" for e in ci_events
        )
        assert any(
            e.event_type == "tool_call" and e.decision == "revoked" and e.tool_name == "list_repo"
            for e in ci_events
        )
    finally:
        await store.close()


async def test_mock_upstream_direct_endpoints_and_security_guards() -> None:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app),
        base_url="http://127.0.0.1:9000",
    ) as client:
        health = await client.get("/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}

        bad_revoke = await client.post("/oauth/revoke", data={})
        assert bad_revoke.status_code == 400

        missing_auth = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "query_db", "arguments": {"sql": "SELECT 1"}},
            },
        )
        assert missing_auth.status_code == 401
        assert missing_auth.json()["error"]["code"] == -32001

        standing_rejected = await client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {ANALYST_TOKEN}"},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "query_db", "arguments": {"sql": "SELECT 1"}},
            },
        )
        assert standing_rejected.status_code == 401
        assert standing_rejected.json()["error"]["code"] == -32001

        bad_sig = await client.post(
            "/mcp",
            headers={"Authorization": "Bearer mcpa.eyJqdGkiOiJnMSJ9.invalidsig"},
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "query_db", "arguments": {"sql": "SELECT 1"}},
            },
        )
        assert bad_sig.status_code == 401
        assert bad_sig.json()["error"]["code"] == -32001
