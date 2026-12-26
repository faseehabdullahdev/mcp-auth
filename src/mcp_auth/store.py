"""SQLite-backed revocation, grant, and audit store using aiosqlite."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Coroutine
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite

from mcp_auth.models import (
    AuditEntry,
    GrantRecord,
    RevokedAgentRecord,
    RevokedTokenRecord,
    utc_now,
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS revoked_agents (
    agent_id TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    revoked_by TEXT NOT NULL,
    revoked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    token_id TEXT PRIMARY KEY,
    token_hash TEXT UNIQUE NOT NULL,
    agent_id TEXT,
    reason TEXT NOT NULL,
    revoked_by TEXT NOT NULL,
    revoked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS issued_grants (
    grant_id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    server_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    credential_profile TEXT,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_issued_grants_agent_revoked
    ON issued_grants (agent_id, revoked);

CREATE INDEX IF NOT EXISTS idx_issued_grants_token_hash
    ON issued_grants (token_hash);

CREATE TABLE IF NOT EXISTS auth_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    agent_id TEXT,
    server_id TEXT,
    tool_name TEXT,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    matched_rule TEXT,
    grant_id TEXT,
    upstream_status INTEGER,
    details_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp
    ON auth_audit_log (timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_audit_agent
    ON auth_audit_log (agent_id);
"""


def _to_iso_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat()


def _from_iso_utc(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _run_sync[T](coro: Coroutine[Any, Any, T]) -> T:
    """Execute an async coroutine safely from synchronous contexts (e.g., Typer CLI)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


class RevocationStore:
    """Async SQLite persistence for revocations, grants, and audit events."""

    def __init__(self, db_path: str | Path = "mcp_auth.db") -> None:
        self.db_path = str(db_path)
        self._is_memory = self.db_path == ":memory:"
        self._memory_conn: aiosqlite.Connection | None = None
        self._memory_lock: asyncio.Lock | None = None
        self._memory_loop: asyncio.AbstractEventLoop | None = None

    def _get_memory_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._memory_lock is None or self._memory_loop is not loop:
            self._memory_lock = asyncio.Lock()
            self._memory_loop = loop
        return self._memory_lock

    @asynccontextmanager
    async def _connect(self) -> AsyncIterator[aiosqlite.Connection]:
        if self._is_memory:
            async with self._get_memory_lock():
                if self._memory_conn is None:
                    self._memory_conn = await aiosqlite.connect(self.db_path, timeout=10.0)
                    self._memory_conn.row_factory = aiosqlite.Row
                    await self._configure_connection(self._memory_conn)
                yield self._memory_conn
            return

        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(self.db_path, timeout=10.0) as db:
            db.row_factory = aiosqlite.Row
            await self._configure_connection(db)
            yield db

    @staticmethod
    async def _configure_connection(db: aiosqlite.Connection) -> None:
        await db.execute("PRAGMA busy_timeout=5000")
        await db.execute("PRAGMA journal_mode=WAL")

    async def close(self) -> None:
        """Close persistent connection if running in-memory."""
        if self._memory_conn is not None:
            await self._memory_conn.close()
            self._memory_conn = None

    def close_sync(self) -> None:
        """Synchronous wrapper for close()."""
        _run_sync(self.close())

    async def initialize(self) -> None:
        """Create tables and indexes if they do not exist."""
        async with self._connect() as db:
            await db.executescript(_SCHEMA_SQL)
            await db.commit()

    def initialize_sync(self) -> None:
        """Synchronous wrapper for initialize()."""
        _run_sync(self.initialize())

    # ------------------------------------------------------------------
    # Agent revocations
    # ------------------------------------------------------------------

    async def revoke_agent(
        self,
        agent_id: str,
        reason: str = "manual_revocation",
        revoked_by: str = "admin",
        revoked_at: datetime | None = None,
    ) -> RevokedAgentRecord:
        """Record or update an agent kill-switch revocation."""
        ts = revoked_at or utc_now()
        async with self._connect() as db:
            await db.execute(
                """
                INSERT INTO revoked_agents (agent_id, reason, revoked_by, revoked_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    reason = excluded.reason,
                    revoked_by = excluded.revoked_by,
                    revoked_at = excluded.revoked_at
                """,
                (agent_id, reason, revoked_by, _to_iso_utc(ts)),
            )
            await db.commit()
        return RevokedAgentRecord(
            agent_id=agent_id,
            reason=reason,
            revoked_by=revoked_by,
            revoked_at=ts,
        )

    def revoke_agent_sync(
        self,
        agent_id: str,
        reason: str = "manual_revocation",
        revoked_by: str = "admin",
    ) -> RevokedAgentRecord:
        """Synchronous wrapper for revoke_agent()."""
        return _run_sync(self.revoke_agent(agent_id, reason=reason, revoked_by=revoked_by))

    async def unrevoke_agent(self, agent_id: str) -> bool:
        """Remove an agent from the local kill-switch table."""
        async with self._connect() as db:
            cursor = await db.execute(
                "DELETE FROM revoked_agents WHERE agent_id = ?",
                (agent_id,),
            )
            await db.commit()
            return cursor.rowcount > 0

    def unrevoke_agent_sync(self, agent_id: str) -> bool:
        """Synchronous wrapper for unrevoke_agent()."""
        return _run_sync(self.unrevoke_agent(agent_id))

    async def is_agent_revoked(self, agent_id: str) -> bool:
        """Return True if the agent is currently revoked."""
        async with self._connect() as db:
            async with db.execute(
                "SELECT 1 FROM revoked_agents WHERE agent_id = ? LIMIT 1",
                (agent_id,),
            ) as cursor:
                row = await cursor.fetchone()
                return row is not None

    def is_agent_revoked_sync(self, agent_id: str) -> bool:
        """Synchronous wrapper for is_agent_revoked()."""
        return _run_sync(self.is_agent_revoked(agent_id))

    async def get_revoked_agent(self, agent_id: str) -> RevokedAgentRecord | None:
        """Return revocation record for an agent if revoked."""
        async with self._connect() as db:
            async with db.execute(
                """
                SELECT agent_id, reason, revoked_by, revoked_at
                FROM revoked_agents
                WHERE agent_id = ?
                """,
                (agent_id,),
            ) as cursor:
                row = await cursor.fetchone()
                if row is None:
                    return None
                return RevokedAgentRecord(
                    agent_id=row["agent_id"],
                    reason=row["reason"],
                    revoked_by=row["revoked_by"],
                    revoked_at=_from_iso_utc(row["revoked_at"]),
                )

    async def list_revoked_agents(self) -> list[RevokedAgentRecord]:
        """List all revoked agents ordered by revocation time descending."""
        async with self._connect() as db:
            async with db.execute(
                """
                SELECT agent_id, reason, revoked_by, revoked_at
                FROM revoked_agents
                ORDER BY revoked_at DESC
                """
            ) as cursor:
                rows = await cursor.fetchall()
                return [
                    RevokedAgentRecord(
                        agent_id=row["agent_id"],
                        reason=row["reason"],
                        revoked_by=row["revoked_by"],
                        revoked_at=_from_iso_utc(row["revoked_at"]),
                    )
                    for row in rows
                ]

    def list_revoked_agents_sync(self) -> list[RevokedAgentRecord]:
        """Synchronous wrapper for list_revoked_agents()."""
        return _run_sync(self.list_revoked_agents())

    # ------------------------------------------------------------------
    # Token revocations
    # ------------------------------------------------------------------

    async def revoke_token(
        self,
        token_id: str,
        token_hash: str,
        agent_id: str | None = None,
        reason: str = "manual_revocation",
        revoked_by: str = "admin",
        revoked_at: datetime | None = None,
    ) -> RevokedTokenRecord:
        """Record a revoked token hash."""
        ts = revoked_at or utc_now()
        async with self._connect() as db:
            await db.execute(
                """
                INSERT INTO revoked_tokens (
                    token_id, token_hash, agent_id, reason, revoked_by, revoked_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(token_hash) DO UPDATE SET
                    token_id = excluded.token_id,
                    agent_id = excluded.agent_id,
                    reason = excluded.reason,
                    revoked_by = excluded.revoked_by,
                    revoked_at = excluded.revoked_at
                """,
                (token_id, token_hash, agent_id, reason, revoked_by, _to_iso_utc(ts)),
            )
            await db.commit()
        return RevokedTokenRecord(
            token_id=token_id,
            token_hash=token_hash,
            agent_id=agent_id,
            reason=reason,
            revoked_by=revoked_by,
            revoked_at=ts,
        )

    def revoke_token_sync(
        self,
        token_id: str,
        token_hash: str,
        agent_id: str | None = None,
        reason: str = "manual_revocation",
        revoked_by: str = "admin",
    ) -> RevokedTokenRecord:
        """Synchronous wrapper for revoke_token()."""
        return _run_sync(
            self.revoke_token(
                token_id=token_id,
                token_hash=token_hash,
                agent_id=agent_id,
                reason=reason,
                revoked_by=revoked_by,
            )
        )

    async def is_token_revoked(
        self,
        token_hash: str | None = None,
        token_id: str | None = None,
    ) -> bool:
        """Return True if a token hash or token_id has been revoked."""
        if token_hash is None and token_id is None:
            return False
        async with self._connect() as db:
            if token_hash is not None and token_id is not None:
                query = "SELECT 1 FROM revoked_tokens WHERE token_hash = ? OR token_id = ? LIMIT 1"
                params: tuple[Any, ...] = (token_hash, token_id)
            elif token_hash is not None:
                query = "SELECT 1 FROM revoked_tokens WHERE token_hash = ? LIMIT 1"
                params = (token_hash,)
            else:
                query = "SELECT 1 FROM revoked_tokens WHERE token_id = ? LIMIT 1"
                params = (token_id,)
            async with db.execute(query, params) as cursor:
                row = await cursor.fetchone()
                return row is not None

    def is_token_revoked_sync(
        self,
        token_hash: str | None = None,
        token_id: str | None = None,
    ) -> bool:
        """Synchronous wrapper for is_token_revoked()."""
        return _run_sync(self.is_token_revoked(token_hash=token_hash, token_id=token_id))

    async def list_revoked_tokens(self) -> list[RevokedTokenRecord]:
        """List all revoked token records ordered by revocation time descending."""
        async with self._connect() as db:
            async with db.execute(
                """
                SELECT token_id, token_hash, agent_id, reason, revoked_by, revoked_at
                FROM revoked_tokens
                ORDER BY revoked_at DESC
                """
            ) as cursor:
                rows = await cursor.fetchall()
                return [
                    RevokedTokenRecord(
                        token_id=row["token_id"],
                        token_hash=row["token_hash"],
                        agent_id=row["agent_id"],
                        reason=row["reason"],
                        revoked_by=row["revoked_by"],
                        revoked_at=_from_iso_utc(row["revoked_at"]),
                    )
                    for row in rows
                ]

    def list_revoked_tokens_sync(self) -> list[RevokedTokenRecord]:
        """Synchronous wrapper for list_revoked_tokens()."""
        return _run_sync(self.list_revoked_tokens())

    # ------------------------------------------------------------------
    # Issued grants
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_grant(row: aiosqlite.Row) -> GrantRecord:
        return GrantRecord(
            grant_id=row["grant_id"],
            token_hash=row["token_hash"],
            agent_id=row["agent_id"],
            server_id=row["server_id"],
            tool_name=row["tool_name"],
            scopes=json.loads(row["scopes_json"]),
            credential_profile=row["credential_profile"],
            issued_at=_from_iso_utc(row["issued_at"]),
            expires_at=_from_iso_utc(row["expires_at"]),
            revoked=bool(row["revoked"]),
        )

    async def record_grant(self, grant: GrantRecord) -> GrantRecord:
        """Persist an issued capability grant record (stores only token_hash)."""
        async with self._connect() as db:
            await db.execute(
                """
                INSERT INTO issued_grants (
                    grant_id, token_hash, agent_id, server_id, tool_name,
                    scopes_json, credential_profile, issued_at, expires_at, revoked
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    grant.grant_id,
                    grant.token_hash,
                    grant.agent_id,
                    grant.server_id,
                    grant.tool_name,
                    json.dumps(grant.scopes),
                    grant.credential_profile,
                    _to_iso_utc(grant.issued_at),
                    _to_iso_utc(grant.expires_at),
                    int(grant.revoked),
                ),
            )
            await db.commit()
        return grant

    def record_grant_sync(self, grant: GrantRecord) -> GrantRecord:
        """Synchronous wrapper for record_grant()."""
        return _run_sync(self.record_grant(grant))

    async def get_grant(self, grant_id: str) -> GrantRecord | None:
        """Fetch a grant record by grant_id."""
        async with self._connect() as db:
            async with db.execute(
                """
                SELECT grant_id, token_hash, agent_id, server_id, tool_name,
                       scopes_json, credential_profile, issued_at, expires_at, revoked
                FROM issued_grants
                WHERE grant_id = ?
                """,
                (grant_id,),
            ) as cursor:
                row = await cursor.fetchone()
                return self._row_to_grant(row) if row is not None else None

    def get_grant_sync(self, grant_id: str) -> GrantRecord | None:
        """Synchronous wrapper for get_grant()."""
        return _run_sync(self.get_grant(grant_id))

    async def get_grant_by_token_hash(self, token_hash: str) -> GrantRecord | None:
        """Fetch a grant record by SHA-256 token hash."""
        async with self._connect() as db:
            async with db.execute(
                """
                SELECT grant_id, token_hash, agent_id, server_id, tool_name,
                       scopes_json, credential_profile, issued_at, expires_at, revoked
                FROM issued_grants
                WHERE token_hash = ?
                LIMIT 1
                """,
                (token_hash,),
            ) as cursor:
                row = await cursor.fetchone()
                return self._row_to_grant(row) if row is not None else None

    async def list_active_grants_for_agent(
        self,
        agent_id: str,
        now: datetime | None = None,
    ) -> list[GrantRecord]:
        """List unrevoked, unexpired grants for an agent."""
        ref_now = now or utc_now()
        if ref_now.tzinfo is None:
            ref_now = ref_now.replace(tzinfo=UTC)
        async with self._connect() as db:
            async with db.execute(
                """
                SELECT grant_id, token_hash, agent_id, server_id, tool_name,
                       scopes_json, credential_profile, issued_at, expires_at, revoked
                FROM issued_grants
                WHERE agent_id = ? AND revoked = 0
                ORDER BY issued_at DESC
                """,
                (agent_id,),
            ) as cursor:
                rows = await cursor.fetchall()
        grants = [self._row_to_grant(row) for row in rows]
        return [grant for grant in grants if grant.expires_at > ref_now]

    def list_active_grants_for_agent_sync(
        self,
        agent_id: str,
        now: datetime | None = None,
    ) -> list[GrantRecord]:
        """Synchronous wrapper for list_active_grants_for_agent()."""
        return _run_sync(self.list_active_grants_for_agent(agent_id, now=now))

    async def mark_grant_revoked(self, grant_id: str) -> bool:
        """Mark a grant record as revoked."""
        async with self._connect() as db:
            cursor = await db.execute(
                "UPDATE issued_grants SET revoked = 1 WHERE grant_id = ? AND revoked = 0",
                (grant_id,),
            )
            await db.commit()
            return cursor.rowcount > 0

    def mark_grant_revoked_sync(self, grant_id: str) -> bool:
        """Synchronous wrapper for mark_grant_revoked()."""
        return _run_sync(self.mark_grant_revoked(grant_id))

    # ------------------------------------------------------------------
    # Audit log
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_audit(row: aiosqlite.Row) -> AuditEntry:
        return AuditEntry(
            id=row["id"],
            timestamp=_from_iso_utc(row["timestamp"]),
            event_type=row["event_type"],
            agent_id=row["agent_id"],
            server_id=row["server_id"],
            tool_name=row["tool_name"],
            decision=row["decision"],
            reason=row["reason"],
            matched_rule=row["matched_rule"],
            grant_id=row["grant_id"],
            upstream_status=row["upstream_status"],
            details=json.loads(row["details_json"]),
        )

    async def record_audit_event(self, entry: AuditEntry) -> AuditEntry:
        """Append an audit log entry and return it with assigned database ID."""
        async with self._connect() as db:
            cursor = await db.execute(
                """
                INSERT INTO auth_audit_log (
                    timestamp, event_type, agent_id, server_id, tool_name,
                    decision, reason, matched_rule, grant_id, upstream_status, details_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _to_iso_utc(entry.timestamp),
                    entry.event_type,
                    entry.agent_id,
                    entry.server_id,
                    entry.tool_name,
                    entry.decision,
                    entry.reason,
                    entry.matched_rule,
                    entry.grant_id,
                    entry.upstream_status,
                    json.dumps(entry.details),
                ),
            )
            await db.commit()
            entry_id = cursor.lastrowid
        return entry.model_copy(update={"id": entry_id})

    def record_audit_event_sync(self, entry: AuditEntry) -> AuditEntry:
        """Synchronous wrapper for record_audit_event()."""
        return _run_sync(self.record_audit_event(entry))

    async def list_audit_events(
        self,
        limit: int = 100,
        agent_id: str | None = None,
        event_type: str | None = None,
    ) -> list[AuditEntry]:
        """Query audit events ordered newest-first with optional filters."""
        if limit <= 0:
            raise ValueError("limit must be a positive integer")
        clauses: list[str] = []
        params: list[Any] = []
        if agent_id is not None:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        query = (
            "SELECT id, timestamp, event_type, agent_id, server_id, tool_name, "
            "decision, reason, matched_rule, grant_id, upstream_status, details_json "
            f"FROM auth_audit_log {where_sql} ORDER BY id DESC LIMIT ?"
        )
        async with self._connect() as db:
            async with db.execute(query, tuple(params)) as cursor:
                rows = await cursor.fetchall()
                return [self._row_to_audit(row) for row in rows]

    def list_audit_events_sync(
        self,
        limit: int = 100,
        agent_id: str | None = None,
        event_type: str | None = None,
    ) -> list[AuditEntry]:
        """Synchronous wrapper for list_audit_events()."""
        return _run_sync(
            self.list_audit_events(limit=limit, agent_id=agent_id, event_type=event_type)
        )
