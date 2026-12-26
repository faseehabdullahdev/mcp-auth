"""Tests for RevocationManager local kill-switch and RFC 7009 upstream revocation."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from mcp_auth.models import GrantRecord, RevocationOutcome, hash_token, utc_now
from mcp_auth.policy import PolicyConfig, RevocationConfig, RevocationEndpointConfig
from mcp_auth.revocation import RevocationManager
from mcp_auth.store import RevocationStore


def _make_config(
    db_path: Path,
    endpoints: list[RevocationEndpointConfig] | None = None,
) -> PolicyConfig:
    return PolicyConfig(
        db_path=str(db_path),
        signing_secret="revocation-test-secret",
        revocation=RevocationConfig(endpoints=endpoints or []),
    )


async def test_revoke_token_local_and_rfc7009_dispatch(tmp_path: Path) -> None:
    captured_requests: list[tuple[httpx.Request, dict[str, list[str]]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        parsed_body = parse_qs(request.content.decode("utf-8"))
        captured_requests.append((request, parsed_body))
        return httpx.Response(200, json={"revoked": True})

    endpoint = RevocationEndpointConfig(
        name="oauth-idp",
        url="https://idp.example.com/oauth/revoke",
        client_id="mcp-gateway",
        client_secret="super-client-secret",
    )
    config = _make_config(tmp_path / "rev.db", [endpoint])
    store = RevocationStore(config.db_path)
    await store.initialize()

    raw_token = "mcpa.sample-ephemeral-token-raw"
    tok_hash = hash_token(raw_token)
    await store.record_grant(
        GrantRecord(
            grant_id="grant-123",
            agent_id="agent-1",
            server_id="github",
            tool_name="get_issue",
            scopes=["repo:read"],
            token_hash=tok_hash,
            expires_at=utc_now() + timedelta(minutes=5),
        )
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        manager = RevocationManager(config, store, http_client=client)
        result = await manager.revoke_token(
            raw_token=raw_token,
            reason="suspected_leak",
            revoked_by="secops",
        )

    assert result.outcome == RevocationOutcome.REVOKED
    assert result.endpoint == "oauth-idp"
    assert result.status_code == 200
    assert result.local_revoked is True
    assert result.revoked_grants == 1
    assert result.token_id == "grant-123"

    # Local revocation check blocks both by raw_token and by grant_id/token_id.
    revoked_by_raw, reason_raw = await manager.is_revoked(None, raw_token=raw_token)
    revoked_by_id, _ = await manager.is_revoked(None, token_id="grant-123")
    assert revoked_by_raw is True
    assert reason_raw is not None
    assert revoked_by_id is True

    grant = await store.get_grant("grant-123")
    assert grant is not None and grant.revoked is True

    # Verify RFC 7009 form payload and Basic Auth header.
    assert len(captured_requests) == 1
    req, form = captured_requests[0]
    assert req.method == "POST"
    assert req.headers["content-type"].startswith("application/x-www-form-urlencoded")
    assert req.headers["authorization"].startswith("Basic ")
    assert form["token"] == [raw_token]
    assert form["token_type_hint"] == ["access_token"]

    # Verify audit log recorded outcome without storing raw token.
    audits = await store.list_audit_events(event_type="token_revocation")
    assert len(audits) == 1
    assert raw_token not in audits[0].model_dump_json()
    assert audits[0].details["token_hash"] == tok_hash
    assert audits[0].upstream_status == 200


async def test_revoke_token_by_id_blocks_subsequent_raw_token_check(tmp_path: Path) -> None:
    config = _make_config(tmp_path / "by_id.db")
    store = RevocationStore(config.db_path)
    await store.initialize()

    raw_token = "ephemeral-token-known-only-by-caller"
    await store.record_grant(
        GrantRecord(
            grant_id="grant-by-id",
            agent_id="agent-x",
            server_id="files",
            tool_name="read_file",
            token_hash=hash_token(raw_token),
            expires_at=utc_now() + timedelta(minutes=5),
        )
    )

    manager = RevocationManager(config, store)
    result = await manager.revoke_token(token_id="grant-by-id", reason="manual_id_revoke")
    assert result.outcome == RevocationOutcome.REVOKED
    assert result.revoked_grants == 1

    is_rev, _ = await manager.is_revoked(None, raw_token=raw_token)
    assert is_rev is True


async def test_revoke_token_retries_and_survives_unreachable_upstream(tmp_path: Path) -> None:
    attempts = 0

    def flaky_then_ok(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            return httpx.Response(503, text="Service Unavailable")
        return httpx.Response(200)

    endpoint_flaky = RevocationEndpointConfig(
        name="flaky",
        url="https://flaky.example.com/revoke",
        max_retries=2,
    )
    config1 = _make_config(tmp_path / "retry.db", [endpoint_flaky])
    store1 = RevocationStore(config1.db_path)
    await store1.initialize()

    async with httpx.AsyncClient(transport=httpx.MockTransport(flaky_then_ok)) as client:
        mgr1 = RevocationManager(config1, store1, http_client=client, retry_backoff_seconds=0.0)
        res1 = await mgr1.revoke_token(raw_token="tok-flaky")
    assert res1.outcome == RevocationOutcome.REVOKED
    assert res1.attempts == 3

    # Unreachable upstream endpoint: must NOT crash and MUST record local revocation immediately.
    def always_down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("upstream down", request=request)

    endpoint_down = RevocationEndpointConfig(
        name="down-idp",
        url="https://down.example.com/revoke",
        max_retries=1,
    )
    config2 = _make_config(tmp_path / "down.db", [endpoint_down])
    store2 = RevocationStore(config2.db_path)
    await store2.initialize()

    async with httpx.AsyncClient(transport=httpx.MockTransport(always_down)) as client:
        mgr2 = RevocationManager(config2, store2, http_client=client, retry_backoff_seconds=0.0)
        res2 = await mgr2.revoke_token(raw_token="tok-urgent", agent_id="agent-down")

    assert res2.local_revoked is True
    assert res2.outcome == RevocationOutcome.FAILED
    assert res2.attempts == 2
    assert "ConnectError" in (res2.error or "")

    revoked, _ = await mgr2.is_revoked(None, raw_token="tok-urgent")
    assert revoked is True


async def test_revoke_token_unsupported_token_type(tmp_path: Path) -> None:
    def unsupported_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "unsupported_token_type"})

    endpoint = RevocationEndpointConfig(name="idp", url="https://idp.example.com/revoke")
    config = _make_config(tmp_path / "unsup.db", [endpoint])
    store = RevocationStore(config.db_path)
    await store.initialize()

    async with httpx.AsyncClient(transport=httpx.MockTransport(unsupported_handler)) as client:
        mgr = RevocationManager(config, store, http_client=client)
        res = await mgr.revoke_token(token_id="opaque-id")

    assert res.outcome == RevocationOutcome.UNSUPPORTED
    assert res.status_code == 400
    assert res.local_revoked is True


async def test_revoke_agent_killswitch_revokes_active_grants_and_dispatches_rfc7009(
    tmp_path: Path,
) -> None:
    sent_forms: list[dict[str, list[str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_forms.append(parse_qs(request.content.decode("utf-8")))
        return httpx.Response(200)

    endpoint = RevocationEndpointConfig(name="oauth", url="https://auth.example.com/revoke")
    config = _make_config(tmp_path / "agent_ks.db", [endpoint])
    store = RevocationStore(config.db_path)
    await store.initialize()

    now = utc_now()
    raw_active_1 = "ephemeral-active-1"
    raw_active_2 = "ephemeral-active-2"
    await store.record_grant(
        GrantRecord(
            grant_id="grant-a1",
            agent_id="rogue-agent",
            server_id="files",
            tool_name="read_file",
            token_hash=hash_token(raw_active_1),
            issued_at=now - timedelta(seconds=10),
            expires_at=now + timedelta(seconds=200),
        )
    )
    await store.record_grant(
        GrantRecord(
            grant_id="grant-a2",
            agent_id="rogue-agent",
            server_id="github",
            tool_name="get_repo",
            token_hash=hash_token(raw_active_2),
            issued_at=now - timedelta(seconds=5),
            expires_at=now + timedelta(seconds=200),
        )
    )
    await store.record_grant(
        GrantRecord(
            grant_id="grant-expired",
            agent_id="rogue-agent",
            server_id="files",
            tool_name="read_file",
            token_hash=hash_token("expired-raw"),
            issued_at=now - timedelta(seconds=500),
            expires_at=now - timedelta(seconds=50),
        )
    )
    await store.record_grant(
        GrantRecord(
            grant_id="grant-other-agent",
            agent_id="good-agent",
            server_id="files",
            tool_name="read_file",
            token_hash=hash_token("good-raw"),
            issued_at=now,
            expires_at=now + timedelta(seconds=200),
        )
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        mgr = RevocationManager(config, store, http_client=client)
        result = await mgr.revoke_agent("rogue-agent", reason="compromised", revoked_by="admin")

    assert result.local_revoked is True
    assert result.outcome == RevocationOutcome.REVOKED
    assert result.revoked_grants == 2
    assert len(sent_forms) == 2
    dispatched_tokens = {form["token"][0] for form in sent_forms}
    assert dispatched_tokens == {"grant-a1", "grant-a2"}
    assert all(form["token_type_hint"] == ["access_token"] for form in sent_forms)

    # Agent, active grants, and their token hashes are all immediately revoked.
    assert (await mgr.is_revoked("rogue-agent"))[0] is True
    assert (await mgr.is_revoked(None, raw_token=raw_active_1))[0] is True
    assert (await mgr.is_revoked(None, token_id="grant-a2"))[0] is True
    assert (await mgr.is_revoked("good-agent"))[0] is False
    assert (await mgr.is_revoked(None, token_id="grant-other-agent"))[0] is False

    audits = await store.list_audit_events(event_type="agent_revocation")
    assert len(audits) == 1
    assert audits[0].agent_id == "rogue-agent"
    assert audits[0].details["revoked_grants"] == 2


async def test_revoke_token_requires_identifier(tmp_path: Path) -> None:
    config = _make_config(tmp_path / "err.db")
    store = RevocationStore(config.db_path)
    await store.initialize()
    mgr = RevocationManager(config, store)
    with pytest.raises(ValueError):
        await mgr.revoke_token()
