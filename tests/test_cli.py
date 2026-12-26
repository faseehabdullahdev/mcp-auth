"""Tests for Typer CLI commands and default mcp-auth.yaml configuration."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from typer.testing import CliRunner

from mcp_auth.cli import app
from mcp_auth.models import AuditEntry, GrantRecord, hash_token, utc_now
from mcp_auth.store import RevocationStore

runner = CliRunner()
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = REPO_ROOT / "mcp-auth.yaml"


def _write_test_config(tmp_path: Path, *, db_path: Path | None = None) -> Path:
    db_file = db_path or (tmp_path / "cli_test.db")
    cfg_path = tmp_path / "mcp-auth.yaml"
    cfg_path.write_text(
        f"""
version: "1"
db_path: "{db_file.as_posix()}"
signing_secret: "cli-test-signing-secret"
allowed_origins:
  - "http://localhost:8085"
revocation:
  fail_open_on_upstream_error: true
  endpoints:
    - name: test-oauth
      url: "https://auth.example.test/oauth/revoke"
      client_id: "broker-client"
      client_secret: "broker-secret"
      timeout_seconds: 2.0
      max_retries: 0
servers:
  demo-mcp:
    upstream_url: "http://127.0.0.1:9000/mcp"
credentials:
  readonly-query:
    scopes: ["db:read"]
    ttl_seconds: 120
agents:
  readonly-analyst:
    bearer_token: "analyst-secret-token"
    allowed_servers: ["demo-mcp"]
rules:
  - id: deny-drop-table
    effect: deny
    agent_id: "*"
    server_id: "demo-mcp"
    tool_name: "drop_table"
  - id: allow-query-db
    effect: allow
    agent_id: "readonly-analyst"
    server_id: "demo-mcp"
    tool_name: "query_db"
    credential_profile: "readonly-query"
    constraints:
      readonly_sql_fields: ["sql"]
""",
        encoding="utf-8",
    )
    return cfg_path


def test_validate_default_config_succeeds_without_leaking_secrets() -> None:
    result = runner.invoke(app, ["validate", "--config", str(DEFAULT_CONFIG_PATH)])
    assert result.exit_code == 0, result.output
    assert "Configuration Valid" in result.output
    assert "demo-mcp" in result.output
    assert "readonly-analyst" in result.output
    assert "ci-bot" in result.output
    assert "demo-oauth" in result.output
    assert "configured" in result.output
    assert "dev-ephemeral-signing-secret-change-in-prod" not in result.output
    assert "demo-analyst-token" not in result.output


def test_validate_errors_on_missing_invalid_or_broken_configs(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.yaml"
    res_missing = runner.invoke(app, ["validate", "--config", str(missing)])
    assert res_missing.exit_code == 1

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("servers:\n  demo: [unclosed\n", encoding="utf-8")
    res_yaml = runner.invoke(app, ["validate", "--config", str(bad_yaml)])
    assert res_yaml.exit_code == 1

    broken_ref = tmp_path / "broken-ref.yaml"
    broken_ref.write_text(
        """
version: "1"
signing_secret: "secret"
servers:
  demo-mcp:
    upstream_url: "http://127.0.0.1:9000/mcp"
credentials:
  ro:
    scopes: ["read"]
agents:
  analyst:
    allowed_servers: ["demo-mcp"]
rules:
  - id: bad-cred-ref
    effect: allow
    agent_id: "analyst"
    server_id: "demo-mcp"
    tool_name: "query_db"
    credential_profile: "nonexistent-profile"
""",
        encoding="utf-8",
    )
    res_ref = runner.invoke(app, ["validate", "--config", str(broken_ref)])
    assert res_ref.exit_code == 1
    assert "nonexistent-profile" in res_ref.output

    no_secret = tmp_path / "no-secret.yaml"
    no_secret.write_text(
        """
version: "1"
signing_secret: ""
servers:
  demo-mcp:
    upstream_url: "http://127.0.0.1:9000/mcp"
""",
        encoding="utf-8",
    )
    res_secret = runner.invoke(app, ["validate", "--config", str(no_secret)])
    assert res_secret.exit_code == 1
    assert "signing_secret" in res_secret.output


def test_check_allow_and_deny_decisions(tmp_path: Path) -> None:
    res_allow_sql = runner.invoke(
        app,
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
            json.dumps({"sql": "SELECT id, name FROM reports"}),
        ],
    )
    assert res_allow_sql.exit_code == 0, res_allow_sql.output
    assert "ALLOW" in res_allow_sql.output
    assert "allow-analyst-query-db" in res_allow_sql.output

    res_allow_repo = runner.invoke(
        app,
        [
            "check",
            "--config",
            str(DEFAULT_CONFIG_PATH),
            "--agent",
            "ci-bot",
            "--server",
            "demo-mcp",
            "--tool",
            "list_repo",
            "--args-json",
            json.dumps({"repo": "acme/mcp-auth"}),
        ],
    )
    assert res_allow_repo.exit_code == 0, res_allow_repo.output
    assert "ALLOW" in res_allow_repo.output
    assert "allow-ci-list-repo" in res_allow_repo.output

    res_deny_sql = runner.invoke(
        app,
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
            json.dumps({"sql": "DELETE FROM reports"}),
        ],
    )
    assert res_deny_sql.exit_code == 1
    assert "DENY" in res_deny_sql.output

    res_deny_tool = runner.invoke(
        app,
        [
            "check",
            "--config",
            str(DEFAULT_CONFIG_PATH),
            "--agent",
            "ci-bot",
            "--server",
            "demo-mcp",
            "--tool",
            "drop_table",
            "--args-json",
            "{}",
        ],
    )
    assert res_deny_tool.exit_code == 1
    assert "DENY" in res_deny_tool.output
    assert "deny-drop-table" in res_deny_tool.output

    res_deny_path = runner.invoke(
        app,
        [
            "check",
            "--config",
            str(DEFAULT_CONFIG_PATH),
            "--agent",
            "readonly-analyst",
            "--server",
            "demo-mcp",
            "--tool",
            "read_file",
            "--args-json",
            json.dumps({"path": "/etc/passwd"}),
        ],
    )
    assert res_deny_path.exit_code == 1
    assert "DENY" in res_deny_path.output

    # Verify check honors existing SQLite revocation state
    db_path = tmp_path / "revoked_check.db"
    cfg_path = _write_test_config(tmp_path, db_path=db_path)
    store = RevocationStore(db_path)
    store.initialize_sync()
    store.revoke_agent_sync("readonly-analyst", reason="compromised_key")
    store.close_sync()

    res_revoked = runner.invoke(
        app,
        [
            "check",
            "--config",
            str(cfg_path),
            "--agent",
            "readonly-analyst",
            "--server",
            "demo-mcp",
            "--tool",
            "query_db",
            "--args-json",
            '{"sql": "SELECT 1"}',
        ],
    )
    assert res_revoked.exit_code == 1
    assert "DENY" in res_revoked.output
    assert "compromised_key" in res_revoked.output


def test_check_exits_2_on_invalid_json_or_config(tmp_path: Path) -> None:
    res_bad_json = runner.invoke(
        app,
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
            "{not-valid-json",
        ],
    )
    assert res_bad_json.exit_code == 2

    res_list_json = runner.invoke(
        app,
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
            "[1, 2, 3]",
        ],
    )
    assert res_list_json.exit_code == 2

    res_missing_cfg = runner.invoke(
        app,
        [
            "check",
            "--config",
            str(tmp_path / "missing.yaml"),
            "--agent",
            "readonly-analyst",
            "--server",
            "demo-mcp",
            "--tool",
            "query_db",
        ],
    )
    assert res_missing_cfg.exit_code == 2


def test_revoke_agent_revokes_locally_and_dispatches_rfc7009(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "revoke_agent.db"
    cfg_path = _write_test_config(tmp_path, db_path=db_path)

    now = utc_now()
    store = RevocationStore(db_path)
    store.initialize_sync()
    store.record_grant_sync(
        GrantRecord(
            grant_id="grant-active-123",
            agent_id="readonly-analyst",
            server_id="demo-mcp",
            tool_name="query_db",
            scopes=["db:read"],
            credential_profile="readonly-query",
            token_hash=hash_token("ephemeral-tok-123"),
            issued_at=now,
            expires_at=now + timedelta(minutes=5),
            revoked=False,
        )
    )
    store.close_sync()

    captured_calls: list[dict[str, Any]] = []

    async def fake_post(self: httpx.AsyncClient, url: str, **kwargs: Any) -> httpx.Response:
        captured_calls.append({"url": url, "data": kwargs.get("data"), "auth": kwargs.get("auth")})
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)

    result = runner.invoke(
        app,
        [
            "revoke-agent",
            "--config",
            str(cfg_path),
            "readonly-analyst",
            "--reason",
            "incident_42",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "readonly-analyst" in result.output
    assert "test-oauth" in result.output
    assert "revoked" in result.output.lower()

    assert len(captured_calls) == 1
    assert captured_calls[0]["url"] == "https://auth.example.test/oauth/revoke"
    assert captured_calls[0]["data"]["token"] == "grant-active-123"

    verify_store = RevocationStore(db_path)
    verify_store.initialize_sync()
    assert verify_store.is_agent_revoked_sync("readonly-analyst") is True
    grant = verify_store.get_grant_sync("grant-active-123")
    assert grant is not None and grant.revoked is True
    events = verify_store.list_audit_events_sync(limit=10)
    assert any(ev.event_type == "agent_revocation" and ev.reason == "incident_42" for ev in events)
    verify_store.close_sync()


def test_revoke_token_validation_and_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "revoke_token.db"
    cfg_path = _write_test_config(tmp_path, db_path=db_path)

    # Missing both --token-id and --token must exit non-zero
    res_missing = runner.invoke(app, ["revoke-token", "--config", str(cfg_path)])
    assert res_missing.exit_code != 0

    captured_calls: list[dict[str, Any]] = []

    async def fake_post(self: httpx.AsyncClient, url: str, **kwargs: Any) -> httpx.Response:
        captured_calls.append({"url": url, "data": kwargs.get("data")})
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)

    raw_secret = "super-sensitive-raw-bearer-value"
    res_token = runner.invoke(
        app,
        [
            "revoke-token",
            "--config",
            str(cfg_path),
            "--token",
            raw_secret,
            "--agent-id",
            "readonly-analyst",
            "--reason",
            "leaked_token",
        ],
    )
    assert res_token.exit_code == 0, res_token.output
    assert raw_secret not in res_token.output
    assert "test-oauth" in res_token.output
    assert len(captured_calls) == 1
    assert captured_calls[0]["data"]["token"] == raw_secret

    res_token_id = runner.invoke(
        app,
        [
            "revoke-token",
            "--config",
            str(cfg_path),
            "--token-id",
            "grant-xyz-789",
            "--reason",
            "manual_id_revoke",
        ],
    )
    assert res_token_id.exit_code == 0, res_token_id.output

    verify_store = RevocationStore(db_path)
    verify_store.initialize_sync()
    assert verify_store.is_token_revoked_sync(token_hash=hash_token(raw_secret)) is True
    assert verify_store.is_token_revoked_sync(token_id="grant-xyz-789") is True
    verify_store.close_sync()


def test_audit_renders_events_without_raw_tokens(tmp_path: Path) -> None:
    db_path = tmp_path / "audit_test.db"

    res_no_db = runner.invoke(app, ["audit", "--db", str(tmp_path / "absent.db")])
    assert res_no_db.exit_code == 0
    assert "No audit database found" in res_no_db.output

    store = RevocationStore(db_path)
    store.initialize_sync()
    store.record_audit_event_sync(
        AuditEntry(
            event_type="tool_call",
            agent_id="readonly-analyst",
            server_id="demo-mcp",
            tool_name="query_db",
            decision="allow",
            reason="Allowed by policy rule 'allow-analyst-query-db'",
            matched_rule="allow-analyst-query-db",
            grant_id="grant-1",
            details={"raw_token": "must-never-appear"},
        )
    )
    store.record_audit_event_sync(
        AuditEntry(
            event_type="agent_revocation",
            agent_id="ci-bot",
            decision="revoked",
            reason="emergency_stop",
            upstream_status=200,
            details={"token": "also-never-appear"},
        )
    )
    store.close_sync()

    res_audit = runner.invoke(app, ["audit", "--db", str(db_path), "--limit", "10"])
    assert res_audit.exit_code == 0, res_audit.output
    assert "readonly-analyst" in res_audit.output
    assert "query_db" in res_audit.output
    assert "agent_revocation" in res_audit.output
    assert "emergency_stop" in res_audit.output
    assert "must-never-appear" not in res_audit.output
    assert "also-never-appear" not in res_audit.output

    res_bad_limit = runner.invoke(app, ["audit", "--db", str(db_path), "--limit", "0"])
    assert res_bad_limit.exit_code != 0


def test_serve_invokes_uvicorn_and_rejects_bad_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_path = _write_test_config(tmp_path)
    run_calls: list[dict[str, Any]] = []

    def fake_uvicorn_run(app_obj: Any, *, host: str, port: int) -> None:
        run_calls.append({"app": app_obj, "host": host, "port": port})

    monkeypatch.setattr("mcp_auth.cli.uvicorn.run", fake_uvicorn_run)

    result = runner.invoke(
        app,
        ["serve", "--config", str(cfg_path), "--host", "127.0.0.1", "--port", "9099"],
    )
    assert result.exit_code == 0, result.output
    assert len(run_calls) == 1
    assert isinstance(run_calls[0]["app"], FastAPI)
    assert run_calls[0]["host"] == "127.0.0.1"
    assert run_calls[0]["port"] == 9099

    bad_res = runner.invoke(
        app,
        ["serve", "--config", str(tmp_path / "missing.yaml")],
    )
    assert bad_res.exit_code == 1
    assert len(run_calls) == 1
