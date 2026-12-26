"""Local kill-switch enforcement and upstream RFC 7009 token revocation."""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any

import httpx

from mcp_auth.models import (
    AuditEntry,
    RevocationOutcome,
    RevocationResult,
    Rfc7009Payload,
    _redact_sensitive_string,
    hash_token,
    utc_now,
)
from mcp_auth.policy import PolicyConfig, RevocationEndpointConfig
from mcp_auth.store import RevocationStore


class RevocationManager:
    """Coordinates instant SQLite kill-switch state and upstream RFC 7009 revocations."""

    def __init__(
        self,
        config: PolicyConfig,
        store: RevocationStore,
        http_client: httpx.AsyncClient | None = None,
        retry_backoff_seconds: float = 0.01,
    ) -> None:
        self.config = config
        self.store = store
        self._http_client = http_client
        self._retry_backoff_seconds = retry_backoff_seconds

    async def is_revoked(
        self,
        agent_id: str | None,
        token_id: str | None = None,
        raw_token: str | None = None,
    ) -> tuple[bool, str | None]:
        """Check SQLite store immediately for revoked agent, token, or grant."""
        if agent_id:
            revoked_agent = await self.store.get_revoked_agent(agent_id)
            if revoked_agent is not None:
                return True, f"Agent '{agent_id}' is revoked ({revoked_agent.reason})"

        token_hash = hash_token(raw_token) if raw_token else None
        if token_hash is not None or token_id is not None:
            if await self.store.is_token_revoked(token_hash=token_hash, token_id=token_id):
                return True, "Token has been revoked"

        if token_id is not None:
            grant = await self.store.get_grant(token_id)
            if grant is not None:
                if grant.revoked:
                    return True, f"Grant '{grant.grant_id}' has been revoked"
                revoked_owner = await self.store.get_revoked_agent(grant.agent_id)
                if revoked_owner is not None:
                    return (
                        True,
                        f"Agent '{grant.agent_id}' is revoked ({revoked_owner.reason})",
                    )

        if token_hash is not None:
            grant = await self.store.get_grant_by_token_hash(token_hash)
            if grant is not None:
                if grant.revoked:
                    return True, f"Grant '{grant.grant_id}' has been revoked"
                revoked_owner = await self.store.get_revoked_agent(grant.agent_id)
                if revoked_owner is not None:
                    return (
                        True,
                        f"Agent '{grant.agent_id}' is revoked ({revoked_owner.reason})",
                    )

        return False, None

    async def revoke_token(
        self,
        token_id: str | None = None,
        raw_token: str | None = None,
        agent_id: str | None = None,
        reason: str = "manual_revocation",
        revoked_by: str = "operator",
        token_type_hint: str = "access_token",
    ) -> RevocationResult:
        """Immediately revoke a token locally, then dispatch RFC 7009 revocations upstream."""
        if not token_id and not raw_token:
            raise ValueError("Either token_id or raw_token must be provided")

        revoked_at = utc_now()
        grant = None
        if raw_token:
            tok_hash = hash_token(raw_token)
            grant = (
                await self.store.get_grant(token_id)
                if token_id
                else await self.store.get_grant_by_token_hash(tok_hash)
            )
            effective_token_id = token_id or (grant.grant_id if grant else f"tok-{tok_hash[:16]}")
        else:
            assert token_id is not None
            grant = await self.store.get_grant(token_id)
            tok_hash = grant.token_hash if grant else hash_token(f"token_id:{token_id}")
            effective_token_id = token_id

        effective_agent_id = agent_id or (grant.agent_id if grant else None)

        # 1) Local revocation FIRST so subsequent/mid-flight checks block immediately.
        await self.store.revoke_token(
            token_id=effective_token_id,
            token_hash=tok_hash,
            agent_id=effective_agent_id,
            reason=reason,
            revoked_by=revoked_by,
            revoked_at=revoked_at,
        )
        revoked_grants = 0
        if grant is not None and await self.store.mark_grant_revoked(grant.grant_id):
            revoked_grants = 1

        # 2) Dispatch RFC 7009 revocation requests to configured upstream endpoints.
        rfc_token = raw_token or effective_token_id
        payload = Rfc7009Payload(token=rfc_token, token_type_hint=token_type_hint)
        upstream_results = await self._dispatch_to_endpoints([payload], raw_secrets=(raw_token,))

        # 3) Record audit event (never storing raw token values).
        upstream_status = next(
            (res.status_code for res in upstream_results if res.status_code is not None),
            None,
        )
        await self.store.record_audit_event(
            AuditEntry(
                event_type="token_revocation",
                agent_id=effective_agent_id,
                decision="revoked",
                reason=reason,
                grant_id=grant.grant_id if grant else None,
                upstream_status=upstream_status,
                details={
                    "token_id": effective_token_id,
                    "token_hash": tok_hash,
                    "revoked_by": revoked_by,
                    "revoked_grants": revoked_grants,
                    "upstream_outcomes": [r.model_dump(mode="json") for r in upstream_results],
                },
            )
        )

        return self._summarize_results(
            upstream_results=upstream_results,
            revoked_at=revoked_at,
            agent_id=effective_agent_id,
            token_id=effective_token_id,
            revoked_grants=revoked_grants,
        )

    async def revoke_agent(
        self,
        agent_id: str,
        reason: str = "agent_killswitch",
        revoked_by: str = "operator",
    ) -> RevocationResult:
        """Immediately activate kill-switch for an agent and revoke its active grants."""
        revoked_at = utc_now()

        # 1) Local kill-switch FIRST.
        await self.store.revoke_agent(
            agent_id=agent_id,
            reason=reason,
            revoked_by=revoked_by,
            revoked_at=revoked_at,
        )

        # 2) Revoke all active (unrevoked, unexpired) grants locally and upstream.
        active_grants = await self.store.list_active_grants_for_agent(agent_id, now=revoked_at)
        for grant in active_grants:
            await self.store.mark_grant_revoked(grant.grant_id)
            await self.store.revoke_token(
                token_id=grant.grant_id,
                token_hash=grant.token_hash,
                agent_id=agent_id,
                reason=reason,
                revoked_by=revoked_by,
                revoked_at=revoked_at,
            )

        payloads = [
            Rfc7009Payload(token=grant.grant_id, token_type_hint="access_token")
            for grant in active_grants
        ]
        if payloads:
            upstream_results = await self._dispatch_to_endpoints(payloads)
        elif self.config.revocation.endpoints:
            upstream_results = [
                RevocationResult(
                    endpoint=ep.name or ep.url,
                    outcome=RevocationOutcome.SKIPPED,
                    attempts=0,
                    error="No active grants to revoke upstream",
                    revoked_at=revoked_at,
                )
                for ep in self.config.revocation.endpoints
            ]
        else:
            upstream_results = []

        # 3) Record audit event.
        upstream_status = next(
            (res.status_code for res in upstream_results if res.status_code is not None),
            None,
        )
        await self.store.record_audit_event(
            AuditEntry(
                event_type="agent_revocation",
                agent_id=agent_id,
                decision="revoked",
                reason=reason,
                upstream_status=upstream_status,
                details={
                    "revoked_by": revoked_by,
                    "revoked_grants": len(active_grants),
                    "grant_ids": [grant.grant_id for grant in active_grants],
                    "upstream_outcomes": [r.model_dump(mode="json") for r in upstream_results],
                },
            )
        )

        return self._summarize_results(
            upstream_results=upstream_results,
            revoked_at=revoked_at,
            agent_id=agent_id,
            revoked_grants=len(active_grants),
            local_only_success_when_skipped=True,
        )

    async def _dispatch_to_endpoints(
        self,
        payloads: list[Rfc7009Payload],
        *,
        raw_secrets: tuple[str | None, ...] = (),
    ) -> list[RevocationResult]:
        endpoints = self.config.revocation.endpoints
        if not endpoints or not payloads:
            return []

        results: list[RevocationResult] = []
        if self._http_client is not None:
            for payload in payloads:
                for endpoint in endpoints:
                    results.append(
                        await self._revoke_at_endpoint(
                            self._http_client, endpoint, payload, raw_secrets=raw_secrets
                        )
                    )
            return results

        async with httpx.AsyncClient() as client:
            for payload in payloads:
                for endpoint in endpoints:
                    results.append(
                        await self._revoke_at_endpoint(
                            client, endpoint, payload, raw_secrets=raw_secrets
                        )
                    )
        return results

    async def _revoke_at_endpoint(
        self,
        client: httpx.AsyncClient,
        endpoint: RevocationEndpointConfig,
        payload: Rfc7009Payload,
        *,
        raw_secrets: tuple[str | None, ...] = (),
    ) -> RevocationResult:
        endpoint_label = endpoint.name or endpoint.url
        secrets_to_scrub = tuple(
            s for s in (*raw_secrets, endpoint.client_secret) if isinstance(s, str) and len(s) >= 4
        )
        form_data: dict[str, str] = {"token": payload.token}
        if payload.token_type_hint is not None:
            form_data["token_type_hint"] = payload.token_type_hint

        auth: httpx.BasicAuth | None = None
        if endpoint.client_id is not None and endpoint.client_secret is not None:
            auth = httpx.BasicAuth(endpoint.client_id, endpoint.client_secret)
        elif endpoint.client_id is not None:
            form_data["client_id"] = endpoint.client_id

        max_attempts = max(1, 1 + endpoint.max_retries)
        last_status: int | None = None
        last_error: str | None = None

        for attempt in range(1, max_attempts + 1):
            try:
                response = await client.post(
                    endpoint.url,
                    data=form_data,
                    headers={"Accept": "application/json"},
                    auth=auth,
                    timeout=endpoint.timeout_seconds,
                )
            except (httpx.TimeoutException, httpx.HTTPError) as exc:
                last_error = _sanitize_error_text(f"{type(exc).__name__}: {exc}", secrets_to_scrub)
                if attempt < max_attempts and self._retry_backoff_seconds > 0:
                    await asyncio.sleep(self._retry_backoff_seconds * attempt)
                continue

            last_status = response.status_code
            if response.status_code in (200, 204):
                return RevocationResult(
                    endpoint=endpoint_label,
                    outcome=RevocationOutcome.REVOKED,
                    status_code=response.status_code,
                    attempts=attempt,
                    revoked_at=utc_now(),
                )

            if response.status_code == 400:
                if _is_unsupported_token_type(response):
                    return RevocationResult(
                        endpoint=endpoint_label,
                        outcome=RevocationOutcome.UNSUPPORTED,
                        status_code=response.status_code,
                        attempts=attempt,
                        error="unsupported_token_type",
                        revoked_at=utc_now(),
                    )
                return RevocationResult(
                    endpoint=endpoint_label,
                    outcome=RevocationOutcome.FAILED,
                    status_code=response.status_code,
                    attempts=attempt,
                    error=_sanitize_error_text(
                        f"HTTP 400: {response.text[:200]}", secrets_to_scrub
                    ),
                )

            if response.status_code == 501:
                return RevocationResult(
                    endpoint=endpoint_label,
                    outcome=RevocationOutcome.UNSUPPORTED,
                    status_code=response.status_code,
                    attempts=attempt,
                    error="HTTP 501 Not Implemented",
                )

            if response.status_code >= 500 or response.status_code == 429:
                last_error = _sanitize_error_text(
                    f"HTTP {response.status_code}: {response.text[:200]}", secrets_to_scrub
                )
                if attempt < max_attempts and self._retry_backoff_seconds > 0:
                    await asyncio.sleep(self._retry_backoff_seconds * attempt)
                continue

            return RevocationResult(
                endpoint=endpoint_label,
                outcome=RevocationOutcome.FAILED,
                status_code=response.status_code,
                attempts=attempt,
                error=_sanitize_error_text(
                    f"HTTP {response.status_code}: {response.text[:200]}", secrets_to_scrub
                ),
            )

        return RevocationResult(
            endpoint=endpoint_label,
            outcome=RevocationOutcome.FAILED,
            status_code=last_status,
            attempts=max_attempts,
            error=last_error or "Upstream revocation failed",
        )

    @staticmethod
    def _summarize_results(
        *,
        upstream_results: list[RevocationResult],
        revoked_at: datetime,
        agent_id: str | None = None,
        token_id: str | None = None,
        revoked_grants: int = 0,
        local_only_success_when_skipped: bool = False,
    ) -> RevocationResult:
        if not upstream_results:
            return RevocationResult(
                endpoint="local",
                outcome=RevocationOutcome.REVOKED,
                attempts=0,
                revoked_at=revoked_at,
                local_revoked=True,
                agent_id=agent_id,
                token_id=token_id,
                revoked_grants=revoked_grants,
                upstream_results=[],
            )

        if len(upstream_results) == 1 and not (
            local_only_success_when_skipped
            and upstream_results[0].outcome == RevocationOutcome.SKIPPED
        ):
            single = upstream_results[0]
            return RevocationResult(
                endpoint=single.endpoint,
                outcome=single.outcome,
                status_code=single.status_code,
                attempts=single.attempts,
                error=single.error,
                revoked_at=single.revoked_at or revoked_at,
                local_revoked=True,
                agent_id=agent_id,
                token_id=token_id,
                revoked_grants=revoked_grants,
                upstream_results=upstream_results,
            )

        outcomes = {res.outcome for res in upstream_results}
        if RevocationOutcome.FAILED in outcomes:
            overall_outcome = RevocationOutcome.FAILED
        elif outcomes == {RevocationOutcome.SKIPPED}:
            overall_outcome = (
                RevocationOutcome.REVOKED
                if local_only_success_when_skipped
                else RevocationOutcome.SKIPPED
            )
        elif (
            RevocationOutcome.UNSUPPORTED in outcomes and RevocationOutcome.REVOKED not in outcomes
        ):
            overall_outcome = RevocationOutcome.UNSUPPORTED
        else:
            overall_outcome = RevocationOutcome.REVOKED

        unique_endpoints = list(dict.fromkeys(res.endpoint for res in upstream_results))
        errors = [res.error for res in upstream_results if res.error]
        last_status = next(
            (res.status_code for res in reversed(upstream_results) if res.status_code is not None),
            None,
        )

        return RevocationResult(
            endpoint=", ".join(unique_endpoints),
            outcome=overall_outcome,
            status_code=last_status,
            attempts=sum(res.attempts for res in upstream_results),
            error="; ".join(errors) if errors else None,
            revoked_at=revoked_at,
            local_revoked=True,
            agent_id=agent_id,
            token_id=token_id,
            revoked_grants=revoked_grants,
            upstream_results=upstream_results,
        )


def _sanitize_error_text(text: str, secrets_to_scrub: tuple[str, ...] = ()) -> str:
    cleaned = _redact_sensitive_string(text)
    for secret in secrets_to_scrub:
        if secret in cleaned:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def _is_unsupported_token_type(response: httpx.Response) -> bool:
    try:
        data: Any = response.json()
    except ValueError:
        return False
    return isinstance(data, dict) and data.get("error") == "unsupported_token_type"
