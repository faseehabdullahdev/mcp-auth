"""Tests for SQLite-backed RevocationStore."""

from __future__ import annotations

import sqlite3
from datetime import timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from mcp_auth.models import AuditEntry, GrantRecord, hash_token, utc_now
from mcp_auth.store import RevocationStore


async def test_wal_mode_and_agent_revocation_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "revocation.db"
    store = RevocationStore(db_path)
    await store.initialize()

    with sqlite3.connect(db_path) as conn:
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(journal_mode).lower() == "wal"

    assert await store.is_agent_revoked("agent-a") is False
    rec = await store.revoke_agent("agent-a", reason="compromised", revoked_by="secops")
    assert rec.agent_id == "agent-a"

    # Verify persistence across fresh store instance
    reopened = RevocationStore(db_path)
    assert await reopened.is_agent_revoked("agent-a") is True
    fetched = await reopened.get_revoked_agent("agent-a")
    assert fetched is not None
    assert fetched.reason == "compromised"
    assert fetched.revoked_by == "secops"

    listed = await reopened.list_revoked_agents()
    assert len(listed) == 1
    assert listed[0].agent_id == "agent-a"

    assert await reopened.unrevoke_agent("agent-a") is True
    assert await reopened.is_agent_revoked("agent-a") is False


async def test_token_revocation_and_raw_token_exclusion(tmp_path: Path) -> None:
    db_path = tmp_path / "tokens.db"
    store = RevocationStore(db_path)
    await store.initialize()

    raw_token = "ephemeral-secret-token-xyz"
    tok_hash = hash_token(raw_token)

    assert await store.is_token_revoked(token_hash=tok_hash) is False
    await store.revoke_token(
        token_id="tok-1",
        token_hash=tok_hash,
        agent_id="agent-a",
        reason="rotated",
        revoked_by="admin",
    )

    assert await store.is_token_revoked(token_hash=tok_hash) is True
    assert await store.is_token_revoked(token_id="tok-1") is True
    assert await store.is_token_revoked(token_hash=hash_token("other")) is False

    tokens = await store.list_revoked_tokens()
    assert len(tokens) == 1
    assert tokens[0].token_hash == tok_hash
    assert raw_token not in tokens[0].model_dump_json()

    # GrantRecord forbids raw token fields
    with pytest.raises(ValidationError):
        GrantRecord(
            grant_id="g-1",
            agent_id="agent-a",
            server_id="github",
            tool_name="get_issue",
            token_hash=tok_hash,
            expires_at=utc_now() + timedelta(minutes=5),
            raw_token=raw_token,  # type: ignore[call-arg]
        )


async def test_grant_tracking_and_revocation(tmp_path: Path) -> None:
    db_path = tmp_path / "grants.db"
    store = RevocationStore(db_path)
    await store.initialize()

    now = utc_now()
    active_grant = GrantRecord(
        grant_id="g-active",
        agent_id="agent-1",
        server_id="github",
        tool_name="list_issues",
        scopes=["repo:read"],
        credential_profile="gh_ro",
        token_hash=hash_token("token-1"),
        issued_at=now - timedelta(seconds=10),
        expires_at=now + timedelta(seconds=300),
    )
    expired_grant = GrantRecord(
        grant_id="g-expired",
        agent_id="agent-1",
        server_id="github",
        tool_name="list_issues",
        scopes=["repo:read"],
        credential_profile="gh_ro",
        token_hash=hash_token("token-2"),
        issued_at=now - timedelta(seconds=400),
        expires_at=now - timedelta(seconds=10),
    )
    other_agent_grant = GrantRecord(
        grant_id="g-other",
        agent_id="agent-2",
        server_id="files",
        tool_name="read_file",
        token_hash=hash_token("token-3"),
        issued_at=now,
        expires_at=now + timedelta(seconds=300),
    )

    await store.record_grant(active_grant)
    await store.record_grant(expired_grant)
    await store.record_grant(other_agent_grant)

    fetched = await store.get_grant("g-active")
    assert fetched is not None
    assert fetched.scopes == ["repo:read"]

    active = await store.list_active_grants_for_agent("agent-1", now=now)
    assert [g.grant_id for g in active] == ["g-active"]

    assert await store.mark_grant_revoked("g-active") is True
    assert await store.mark_grant_revoked("g-active") is False
    assert await store.list_active_grants_for_agent("agent-1", now=now) == []


async def test_audit_logging_and_redaction(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    store = RevocationStore(db_path)
    await store.initialize()

    entry1 = await store.record_audit_event(
        AuditEntry(
            event_type="tool_call",
            agent_id="agent-1",
            server_id="github",
            tool_name="get_issue",
            decision="allow",
            reason="Allowed by rule",
            matched_rule="allow-gh",
            grant_id="g-1",
            upstream_status=200,
            details={"token": "super-secret", "nested": {"bearer_token": "abc"}, "issue": 42},
        )
    )
    entry2 = await store.record_audit_event(
        AuditEntry(
            event_type="revocation",
            agent_id="agent-2",
            decision="revoke",
            reason="Manual kill-switch",
            details={"revoked_by": "cli"},
        )
    )

    assert entry1.id is not None
    assert entry2.id is not None
    assert entry1.details["token"] == "[REDACTED]"
    assert entry1.details["nested"]["bearer_token"] == "[REDACTED]"
    assert entry1.details["issue"] == 42

    all_events = await store.list_audit_events(limit=10)
    assert [e.id for e in all_events] == [entry2.id, entry1.id]

    filtered = await store.list_audit_events(agent_id="agent-1", event_type="tool_call")
    assert len(filtered) == 1
    assert filtered[0].grant_id == "g-1"
    assert filtered[0].details["token"] == "[REDACTED]"


def test_sync_cli_helpers(tmp_path: Path) -> None:
    db_path = tmp_path / "sync.db"
    store = RevocationStore(db_path)
    store.initialize_sync()

    store.revoke_agent_sync("cli-agent", reason="cli_test", revoked_by="operator")
    assert store.is_agent_revoked_sync("cli-agent") is True
    assert len(store.list_revoked_agents_sync()) == 1

    tok_hash = hash_token("cli-raw-token")
    store.revoke_token_sync("tok-cli", tok_hash, agent_id="cli-agent")
    assert store.is_token_revoked_sync(token_hash=tok_hash) is True
    assert len(store.list_revoked_tokens_sync()) == 1

    grant = GrantRecord(
        grant_id="g-sync",
        agent_id="cli-agent",
        server_id="files",
        tool_name="read_file",
        token_hash=tok_hash,
        expires_at=utc_now() + timedelta(minutes=5),
    )
    store.record_grant_sync(grant)
    assert store.get_grant_sync("g-sync") is not None
    assert len(store.list_active_grants_for_agent_sync("cli-agent")) == 1
    assert store.mark_grant_revoked_sync("g-sync") is True

    store.record_audit_event_sync(
        AuditEntry(
            event_type="cli_action",
            agent_id="cli-agent",
            decision="revoke",
            reason="sync helper test",
        )
    )
    assert len(store.list_audit_events_sync()) == 1
