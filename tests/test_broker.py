"""Tests for CapabilityBroker auth, smuggling guards, policy enforcement, and token minting."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from mcp_auth.broker import (
    JSONRPC_AUTH_DENIED,
    JSONRPC_INVALID_REQUEST,
    CapabilityBroker,
    verify_ephemeral_token,
)
from mcp_auth.models import hash_token, utc_now
from mcp_auth.policy import (
    AgentProfile,
    ArgumentConstraints,
    CredentialProfile,
    PolicyConfig,
    PolicyEngine,
    ServerConfig,
    ToolRule,
)
from mcp_auth.revocation import RevocationManager
from mcp_auth.store import RevocationStore


async def _setup_broker(
    tmp_path: Path,
) -> tuple[CapabilityBroker, RevocationManager, RevocationStore]:
    config = PolicyConfig(
        db_path=str(tmp_path / "broker.db"),
        signing_secret="broker-hmac-signing-secret",
        servers={
            "files": ServerConfig(upstream_url="http://127.0.0.1:9001/mcp"),
            "sql": ServerConfig(upstream_url="http://127.0.0.1:9002/mcp"),
            "github": ServerConfig(upstream_url="http://127.0.0.1:9003/mcp"),
        },
        credentials={
            "files_ro": CredentialProfile(scopes=["files:read"], ttl_seconds=60),
            "sql_ro": CredentialProfile(scopes=["sql:select"], ttl_seconds=90),
        },
        agents={
            "reader-bot": AgentProfile(
                bearer_token="standing-reader-secret",
                allowed_servers=["files", "sql"],
                enabled=True,
            ),
            "hashed-bot": AgentProfile(
                token_hash=hash_token("standing-hashed-secret"),
                allowed_servers=["files"],
                enabled=True,
            ),
            "disabled-bot": AgentProfile(
                bearer_token="standing-disabled-secret",
                allowed_servers=["files"],
                enabled=False,
            ),
        },
        rules=[
            ToolRule(
                id="allow-files-read",
                effect="allow",
                agent_id="reader-bot",
                server_id="files",
                tool_name="read_file",
                credential_profile="files_ro",
                constraints=ArgumentConstraints(allowed_path_prefixes=["/workspace/public"]),
            ),
            ToolRule(
                id="allow-hashed-files-read",
                effect="allow",
                agent_id="hashed-bot",
                server_id="files",
                tool_name="read_file",
                credential_profile="files_ro",
            ),
            ToolRule(
                id="allow-sql-select",
                effect="allow",
                agent_id="reader-bot",
                server_id="sql",
                tool_name="query",
                credential_profile="sql_ro",
                constraints=ArgumentConstraints(readonly_sql_fields=["sql"]),
            ),
        ],
    )
    store = RevocationStore(config.db_path)
    await store.initialize()
    rev_mgr = RevocationManager(config, store)
    engine = PolicyEngine(config)
    broker = CapabilityBroker(config, engine, store, rev_mgr)
    return broker, rev_mgr, store


async def test_allow_mints_scoped_ephemeral_token_and_never_stores_raw_token(
    tmp_path: Path,
) -> None:
    broker, _, store = await _setup_broker(tmp_path)

    payload = {
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": {"path": "/workspace/public/readme.md"},
        },
    }
    headers = {
        "X-Agent-Id": "reader-bot",
        "Authorization": "Bearer standing-reader-secret",
        "Mcp-Method": "tools/call",
        "Mcp-Name": "read_file",
    }

    decision = await broker.authorize_call("files", payload, headers)
    assert decision.allowed is True
    assert decision.passthrough is False
    assert decision.decision == "allow"
    assert decision.agent_id == "reader-bot"
    assert decision.grant_id is not None
    assert decision.ephemeral_token is not None
    assert decision.ephemeral_token != "standing-reader-secret"
    assert decision.ephemeral_token.startswith("mcpa.")

    claims = verify_ephemeral_token(decision.ephemeral_token, "broker-hmac-signing-secret")
    assert claims["jti"] == decision.grant_id
    assert claims["sub"] == "reader-bot"
    assert claims["srv"] == "files"
    assert claims["tool"] == "read_file"
    assert claims["scp"] == ["files:read"]
    assert claims["prf"] == "files_ro"
    assert claims["iss"] == "mcp-auth"
    assert claims["exp"] - claims["iat"] == 60

    # Tampering or expiration fails verification.
    parts = decision.ephemeral_token.split(".")
    tampered = f"{parts[0]}.{parts[1]}.tampered_sig"
    with pytest.raises(ValueError):
        verify_ephemeral_token(tampered, "broker-hmac-signing-secret")
    with pytest.raises(ValueError):
        verify_ephemeral_token(
            decision.ephemeral_token,
            "broker-hmac-signing-secret",
            now=utc_now() + timedelta(seconds=120),
        )

    # Grant stored as hash only; audit log has no raw tokens.
    grant = await store.get_grant(decision.grant_id)
    assert grant is not None
    assert grant.token_hash == hash_token(decision.ephemeral_token)
    assert decision.ephemeral_token not in grant.model_dump_json()

    audits = await store.list_audit_events(agent_id="reader-bot")
    assert len(audits) == 1
    audit_json = audits[0].model_dump_json()
    assert "standing-reader-secret" not in audit_json
    assert decision.ephemeral_token not in audit_json


async def test_authentication_variants_and_fail_closed_defaults(tmp_path: Path) -> None:
    broker, _, _ = await _setup_broker(tmp_path)
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "/workspace/public/a.txt"}},
    }

    # Token-only auth without X-Agent-Id succeeds via token_hash too.
    ok_hashed = await broker.authorize_call(
        "files",
        payload,
        {"Authorization": "Bearer standing-hashed-secret"},
    )
    assert ok_hashed.allowed is True
    assert ok_hashed.agent_id == "hashed-bot"

    # Missing auth fails closed.
    no_auth = await broker.authorize_call("files", payload, {})
    assert no_auth.allowed is False
    assert no_auth.error_code == JSONRPC_AUTH_DENIED

    # X-Agent-Id without Bearer token fails closed.
    id_only = await broker.authorize_call("files", payload, {"X-Agent-Id": "reader-bot"})
    assert id_only.allowed is False
    assert id_only.error_code == JSONRPC_AUTH_DENIED

    # X-Agent-Id + mismatched Bearer token from another agent fails closed.
    mismatch = await broker.authorize_call(
        "files",
        payload,
        {"X-Agent-Id": "reader-bot", "Authorization": "Bearer standing-hashed-secret"},
    )
    assert mismatch.allowed is False
    assert mismatch.error_code == JSONRPC_AUTH_DENIED

    # Disabled agent fails closed.
    disabled = await broker.authorize_call(
        "files",
        payload,
        {"X-Agent-Id": "disabled-bot", "Authorization": "Bearer standing-disabled-secret"},
    )
    assert disabled.allowed is False
    assert disabled.error_code == JSONRPC_AUTH_DENIED


async def test_mcp_method_and_name_smuggling_and_batch_rejection(tmp_path: Path) -> None:
    broker, _, _ = await _setup_broker(tmp_path)
    auth_headers = {
        "X-Agent-Id": "reader-bot",
        "Authorization": "Bearer standing-reader-secret",
    }

    # JSON-RPC batch array rejected.
    batch_decision = await broker.authorize_call(
        "files",
        [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}],
        auth_headers,
    )
    assert batch_decision.allowed is False
    assert batch_decision.error_code == JSONRPC_INVALID_REQUEST

    # Mcp-Method mismatch blocked with -32002.
    method_mismatch = await broker.authorize_call(
        "files",
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/workspace/public/x"}},
        },
        {**auth_headers, "Mcp-Method": "tools/list"},
    )
    assert method_mismatch.allowed is False
    assert method_mismatch.error_code == JSONRPC_AUTH_DENIED

    # Mcp-Name mismatch blocked with -32002.
    name_mismatch = await broker.authorize_call(
        "files",
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "write_file", "arguments": {"path": "/workspace/public/x"}},
        },
        {**auth_headers, "Mcp-Method": "tools/call", "Mcp-Name": "read_file"},
    )
    assert name_mismatch.allowed is False
    assert name_mismatch.error_code == JSONRPC_AUTH_DENIED

    # Trimmed Mcp-Method / Mcp-Name exact match is accepted.
    trimmed_ok = await broker.authorize_call(
        "files",
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/workspace/public/x"}},
        },
        {**auth_headers, "Mcp-Method": " tools/call ", "Mcp-Name": " read_file "},
    )
    assert trimmed_ok.allowed is True

    # Duplicate Mcp-Method header rejected via multi-header container.
    dup_headers = httpx.Headers(
        [
            ("Authorization", "Bearer standing-reader-secret"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Method", "tools/list"),
        ]
    )
    dup_decision = await broker.authorize_call(
        "files",
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/workspace/public/x"}},
        },
        dup_headers,
    )
    assert dup_decision.allowed is False
    assert dup_decision.error_code == JSONRPC_AUTH_DENIED


async def test_least_privilege_and_lateral_movement_blocking(tmp_path: Path) -> None:
    broker, _, _ = await _setup_broker(tmp_path)
    headers = {"Authorization": "Bearer standing-reader-secret"}

    # Lateral movement to unauthorized server 'github' blocked.
    cross_server = await broker.authorize_call(
        "github",
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "get_repo", "arguments": {"repo": "acme/api"}},
        },
        headers,
    )
    assert cross_server.allowed is False
    assert cross_server.error_code == JSONRPC_AUTH_DENIED

    # Lateral movement to disallowed tool 'write_file' on authorized server blocked.
    cross_tool = await broker.authorize_call(
        "files",
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "write_file", "arguments": {"path": "/workspace/public/x"}},
        },
        headers,
    )
    assert cross_tool.allowed is False
    assert cross_tool.error_code == JSONRPC_AUTH_DENIED

    # Argument guard blocks path traversal and SQL mutation.
    bad_path = await broker.authorize_call(
        "files",
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {"path": "/workspace/public/../etc/passwd"},
            },
        },
        headers,
    )
    assert bad_path.allowed is False
    assert bad_path.error_code == JSONRPC_AUTH_DENIED

    bad_sql = await broker.authorize_call(
        "sql",
        {
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {"name": "query", "arguments": {"sql": "DELETE FROM users"}},
        },
        headers,
    )
    assert bad_sql.allowed is False
    assert bad_sql.error_code == JSONRPC_AUTH_DENIED


async def test_instant_revocation_blocks_subsequent_calls_and_discovery(tmp_path: Path) -> None:
    broker, rev_mgr, store = await _setup_broker(tmp_path)

    # Unauthenticated server/discover passes through before revocation.
    discover = await broker.authorize_call(
        "files",
        {"jsonrpc": "2.0", "id": 1, "method": "server/discover"},
        {},
    )
    assert discover.allowed is True
    assert discover.passthrough is True
    assert discover.ephemeral_token is None

    # Revoke reader-bot via kill-switch.
    await rev_mgr.revoke_agent("reader-bot", reason="compromised_key", revoked_by="soc")

    # Subsequent call using token-only auth is blocked immediately as revoked.
    blocked = await broker.authorize_call(
        "files",
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/workspace/public/a.txt"}},
        },
        {"Authorization": "Bearer standing-reader-secret"},
    )
    assert blocked.allowed is False
    assert blocked.decision == "revoked"
    assert blocked.error_code == JSONRPC_AUTH_DENIED

    audits = await store.list_audit_events(agent_id="reader-bot", event_type="tool_call")
    assert audits[0].decision == "revoked"
