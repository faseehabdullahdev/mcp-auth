"""Tests for capability policy YAML loading, evaluation, and argument constraints."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_auth.policy import (
    AgentProfile,
    ArgumentConstraints,
    CredentialProfile,
    PolicyConfig,
    PolicyEngine,
    ServerConfig,
    ToolRule,
)


def _base_engine(
    rules: list[ToolRule],
    *,
    agents: dict[str, AgentProfile] | None = None,
    servers: dict[str, ServerConfig] | None = None,
    credentials: dict[str, CredentialProfile] | None = None,
) -> PolicyEngine:
    config = PolicyConfig(
        signing_secret="test-secret",
        servers=servers
        if servers is not None
        else {
            "files": ServerConfig(upstream_url="http://localhost:9001"),
            "github": ServerConfig(upstream_url="http://localhost:9002"),
            "sql": ServerConfig(upstream_url="http://localhost:9003"),
            "web": ServerConfig(upstream_url="http://localhost:9004"),
        },
        credentials=credentials
        if credentials is not None
        else {
            "ro_profile": CredentialProfile(scopes=["read"], ttl_seconds=120),
        },
        agents=agents
        if agents is not None
        else {
            "agent-1": AgentProfile(
                allowed_servers=["files", "github", "sql", "web"],
                enabled=True,
            ),
            "disabled-agent": AgentProfile(
                allowed_servers=["files"],
                enabled=False,
            ),
        },
        rules=rules,
    )
    return PolicyEngine(config)


def test_yaml_loading_and_env_expansion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_AUTH_SECRET", "prod-secret-value")
    monkeypatch.delenv("CUSTOM_UPSTREAM_URL", raising=False)

    yaml_path = tmp_path / "mcp-auth.yaml"
    yaml_path.write_text(
        """
version: "1"
db_path: "${MCP_DB_PATH:-/tmp/mcp_auth.db}"
signing_secret: "${MCP_AUTH_SECRET:-dev-secret}"
allowed_origins:
  - "http://localhost:3000"
revocation:
  fail_open_on_upstream_error: true
  endpoints:
    - name: oauth
      url: "https://auth.example.com/revoke"
      client_id: "${OAUTH_CLIENT_ID:-client-1}"
      timeout_seconds: "${REV_TIMEOUT:-7.5}"
servers:
  github:
    upstream_url: "${CUSTOM_UPSTREAM_URL:-http://127.0.0.1:9100}"
credentials:
  gh_read:
    scopes: ["repo:read"]
    ttl_seconds: 180
agents:
  ci-bot:
    bearer_token: "bot-token"
    allowed_servers: ["github"]
rules:
  - id: allow-gh-get
    effect: allow
    agent_id: "ci-bot"
    server_id: "github"
    tool_name: "get_*"
    credential_profile: "gh_read"
""",
        encoding="utf-8",
    )

    engine = PolicyEngine.from_yaml(yaml_path)
    assert engine.policy.db_path == "/tmp/mcp_auth.db"
    assert engine.policy.signing_secret == "prod-secret-value"
    assert engine.policy.servers["github"].upstream_url == "http://127.0.0.1:9100"
    assert engine.policy.revocation.endpoints[0].client_id == "client-1"
    assert engine.policy.revocation.endpoints[0].timeout_seconds == 7.5
    assert engine.policy.agents["ci-bot"].agent_id == "ci-bot"

    decision = engine.evaluate("ci-bot", "github", "get_issue", {"id": 1})
    assert decision.allowed is True
    assert decision.matched_rule == "allow-gh-get"
    assert decision.scopes == ["repo:read"]
    assert decision.ttl_seconds == 180


def test_fail_closed_defaults() -> None:
    engine = _base_engine(
        rules=[
            ToolRule(
                id="allow-read",
                effect="allow",
                agent_id="*",
                server_id="files",
                tool_name="read_file",
                credential_profile="ro_profile",
            )
        ]
    )

    assert engine.evaluate(None, "files", "read_file", {}).allowed is False
    assert engine.evaluate("unknown", "files", "read_file", {}).allowed is False
    assert engine.evaluate("disabled-agent", "files", "read_file", {}).allowed is False
    assert engine.evaluate("agent-1", "unknown-server", "read_file", {}).allowed is False
    assert engine.evaluate("agent-1", "github", "read_file", {}).allowed is False

    # Agent without server authorization fails even if wildcard rule exists
    restricted_engine = _base_engine(
        agents={"limited": AgentProfile(allowed_servers=["github"], enabled=True)},
        rules=[
            ToolRule(
                id="allow-all-files",
                effect="allow",
                agent_id="*",
                server_id="files",
                tool_name="*",
            )
        ],
    )
    assert restricted_engine.evaluate("limited", "files", "read_file", {}).allowed is False


def test_deny_overrides_allow_and_rule_overrides_profile() -> None:
    engine = _base_engine(
        rules=[
            ToolRule(
                id="allow-all-gh",
                effect="allow",
                agent_id="agent-1",
                server_id="github",
                tool_name="*",
                credential_profile="ro_profile",
                scopes=["custom:scope"],
                ttl_seconds=45,
            ),
            ToolRule(
                id="deny-delete",
                effect="deny",
                agent_id="*",
                server_id="github",
                tool_name="delete_*",
            ),
        ]
    )

    allowed = engine.evaluate("agent-1", "github", "list_repos", {})
    assert allowed.allowed is True
    assert allowed.matched_rule == "allow-all-gh"
    assert allowed.scopes == ["custom:scope"]
    assert allowed.ttl_seconds == 45

    denied = engine.evaluate("agent-1", "github", "delete_repo", {})
    assert denied.allowed is False
    assert denied.matched_rule == "deny-delete"


def test_allowed_fields_and_blocked_fields() -> None:
    engine = _base_engine(
        rules=[
            ToolRule(
                id="strict-fields",
                effect="allow",
                server_id="files",
                tool_name="read_file",
                constraints=ArgumentConstraints(
                    allowed_fields=["path", "options"],
                    blocked_fields=["admin", "override"],
                ),
            )
        ]
    )

    assert engine.evaluate("agent-1", "files", "read_file", {"path": "/a"}).allowed is True
    assert (
        engine.evaluate("agent-1", "files", "read_file", {"path": "/a", "extra": 1}).allowed
        is False
    )
    assert (
        engine.evaluate(
            "agent-1",
            "files",
            "read_file",
            {"path": "/a", "options": {"nested": {"override": True}}},
        ).allowed
        is False
    )


def test_blocked_flags() -> None:
    engine = _base_engine(
        rules=[
            ToolRule(
                id="git-cmd",
                effect="allow",
                server_id="github",
                tool_name="run_git",
                constraints=ArgumentConstraints(
                    blocked_flags=["--force", "-rf", "--delete", "--no-verify", "-f"]
                ),
            )
        ]
    )

    assert (
        engine.evaluate("agent-1", "github", "run_git", {"args": ["status", "-s"]}).allowed is True
    )
    assert engine.evaluate("agent-1", "github", "run_git", {"branch": "feature-rf"}).allowed is True

    for bad_args in [
        {"args": ["push", "--force"]},
        {"cmd": "git commit --no-verify"},
        {"cmd": "rm -rf /"},
        {"args": ["--delete=true"]},
        {"args": ["-xf"]},
    ]:
        decision = engine.evaluate("agent-1", "github", "run_git", bad_args)
        assert decision.allowed is False, f"Expected deny for {bad_args}"


def test_readonly_sql_constraints() -> None:
    engine = _base_engine(
        rules=[
            ToolRule(
                id="sql-ro",
                effect="allow",
                server_id="sql",
                tool_name="query",
                constraints=ArgumentConstraints(readonly_sql_fields=["sql"]),
            )
        ]
    )

    valid_queries = [
        "SELECT id, name FROM users WHERE active = 1",
        "WITH recent AS (SELECT id FROM logs) SELECT * FROM recent",
        "SELECT '--not-a-comment' AS marker, 'a;b' AS semi FROM dual",
        "SELECT count(*) FROM items;",
    ]
    for q in valid_queries:
        assert engine.evaluate("agent-1", "sql", "query", {"sql": q}).allowed is True, q

    invalid_queries = [
        "",
        "   ",
        "SELECT 1; DROP TABLE users",
        "SELECT 1; SELECT 2",
        "SELECT * FROM users -- bypass",
        "SELECT * FROM users /* comment */",
        "DROP TABLE users",
        "DELETE FROM users WHERE id = 1",
        "INSERT INTO users VALUES (1, 'a')",
        "UPDATE users SET role = 'admin'",
        "ALTER TABLE users ADD COLUMN x TEXT",
        "CREATE TABLE evil (id INT)",
        "TRUNCATE TABLE users",
        "REPLACE INTO users VALUES (1, 'a')",
        "ATTACH DATABASE '/tmp/x.db' AS x",
        "DETACH DATABASE x",
        "PRAGMA table_info(users)",
        "EXEC sp_executesql N'SELECT 1'",
        "COPY users TO '/tmp/out.csv'",
        "GRANT ALL ON users TO public",
        "REVOKE SELECT ON users FROM public",
        "VACUUM",
        "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
        "WITH cte AS (SELECT 1)",
        "SELECT 'unclosed",
        "SELECT * FROM users\x00",
    ]
    for q in invalid_queries:
        decision = engine.evaluate("agent-1", "sql", "query", {"sql": q})
        assert decision.allowed is False, f"Expected SQL rejection for: {q!r}"


def test_allowed_path_prefixes() -> None:
    engine = _base_engine(
        rules=[
            ToolRule(
                id="fs-ro",
                effect="allow",
                server_id="files",
                tool_name="read_file",
                constraints=ArgumentConstraints(allowed_path_prefixes=["/workspace/project"]),
            )
        ]
    )

    assert (
        engine.evaluate("agent-1", "files", "read_file", {"path": "/workspace/project"}).allowed
        is True
    )
    assert (
        engine.evaluate(
            "agent-1", "files", "read_file", {"path": "/workspace/project/src/main.py"}
        ).allowed
        is True
    )
    assert (
        engine.evaluate(
            "agent-1", "files", "read_file", {"path": "\\workspace\\project\\README.md"}
        ).allowed
        is True
    )

    for bad_path in [
        "/workspace/project_evil/secret",
        "/workspace/project/../secret",
        "\\workspace\\project\\..\\secret",
        "/workspace/project/%2e%2e/secret",
        "/workspace/project/%2E%2E/secret",
        "/workspace/project/a\x00.txt",
        "/etc/passwd",
        "",
    ]:
        decision = engine.evaluate("agent-1", "files", "read_file", {"path": bad_path})
        assert decision.allowed is False, f"Expected path rejection for: {bad_path!r}"


def test_allowed_repo_prefixes() -> None:
    engine = _base_engine(
        rules=[
            ToolRule(
                id="gh-repo",
                effect="allow",
                server_id="github",
                tool_name="get_repo",
                constraints=ArgumentConstraints(
                    allowed_repo_prefixes=["acme/", "partner/shared-lib"]
                ),
            )
        ]
    )

    assert engine.evaluate("agent-1", "github", "get_repo", {"repo": "acme/api"}).allowed is True
    assert (
        engine.evaluate("agent-1", "github", "get_repo", {"repo": "partner/shared-lib"}).allowed
        is True
    )

    for bad_repo in [
        "acme",
        "acme-evil/api",
        "partner/shared-lib-2",
        "partner/other",
        "acme/../secret",
        "acme/%2e%2e/secret",
        "acme/api\x00",
    ]:
        decision = engine.evaluate("agent-1", "github", "get_repo", {"repo": bad_repo})
        assert decision.allowed is False, f"Expected repo rejection for: {bad_repo!r}"


def test_allowed_url_prefixes() -> None:
    engine = _base_engine(
        rules=[
            ToolRule(
                id="web-fetch",
                effect="allow",
                server_id="web",
                tool_name="fetch",
                constraints=ArgumentConstraints(
                    allowed_url_prefixes=["https://api.github.com/orgs/acme"]
                ),
            )
        ]
    )

    assert (
        engine.evaluate(
            "agent-1",
            "web",
            "fetch",
            {"url": "https://API.GITHUB.COM/orgs/acme/repos"},
        ).allowed
        is True
    )
    assert (
        engine.evaluate(
            "agent-1",
            "web",
            "fetch",
            {"url": "https://api.github.com/orgs/acme"},
        ).allowed
        is True
    )

    for bad_url in [
        "http://api.github.com/orgs/acme/repos",
        "https://api.github.com/orgs/acme-evil/repos",
        "https://api.github.com.evil.com/orgs/acme",
        "https://api.github.com@evil.com/orgs/acme",
        "https://user:pass@api.github.com/orgs/acme",
        "https://api.github.com/orgs/acme/../other",
        "https://api.github.com/orgs/%2e%2e/other",
        "https://api.github.com\\orgs\\acme",
    ]:
        decision = engine.evaluate("agent-1", "web", "fetch", {"url": bad_url})
        assert decision.allowed is False, f"Expected URL rejection for: {bad_url!r}"


def test_blocked_patterns_and_allowed_values() -> None:
    engine = _base_engine(
        rules=[
            ToolRule(
                id="pattern-and-enum",
                effect="allow",
                server_id="github",
                tool_name="list_issues",
                constraints=ArgumentConstraints(
                    blocked_patterns=[r"(?i)password\s*="],
                    allowed_values={"state": ["open", "closed"]},
                ),
            )
        ]
    )

    assert (
        engine.evaluate("agent-1", "github", "list_issues", {"state": "open", "q": "bug"}).allowed
        is True
    )
    assert (
        engine.evaluate("agent-1", "github", "list_issues", {"state": "all", "q": "bug"}).allowed
        is False
    )
    assert (
        engine.evaluate(
            "agent-1", "github", "list_issues", {"state": "open", "q": "password=123"}
        ).allowed
        is False
    )
