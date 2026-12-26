<div align="center">

<img src="docs/assets/logo.svg" alt="mcp-auth logo" width="88" height="88" />

# **mcp-auth**

*The Open Source Capability Broker &amp; RFC 7009 Kill-Switch for MCP*

[Quickstart](#60-second-quickstart) · [Architecture](#architecture) · [CLI](#cli-reference) · [Policy](#yaml-policy) · [Security](#security)

<br />

[![License: MIT](https://img.shields.io/badge/License-MIT-1AEBFF?style=for-the-badge)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-2B7FFF?style=for-the-badge&logo=python&logoColor=white)](pyproject.toml)
[![FastAPI](https://img.shields.io/badge/FastAPI-Gateway-009688?style=for-the-badge&logo=fastapi&logoColor=white)](src/mcp_auth/gateway.py)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](Dockerfile)

[![MCP 2026-07-28 Spec](https://img.shields.io/badge/MCP-2026--07--28_Spec-1AEBFF?style=for-the-badge)](src/mcp_auth/gateway.py)
[![RFC 7009 Revocation](https://img.shields.io/badge/RFC_7009-Kill--Switch-2B7FFF?style=for-the-badge)](src/mcp_auth/revocation.py)
[![CI](https://img.shields.io/github/actions/workflow/status/faseehabdullahdev/mcp-auth/ci.yml?branch=main&style=for-the-badge&label=CI)](.github/workflows/ci.yml)
[![PRs Welcome](https://img.shields.io/badge/PRs-Welcome-10B981?style=for-the-badge)](#contributing)

<br />

<img src="docs/assets/hero-preview.svg" alt="mcp-auth live capability check and RFC 7009 kill-switch preview" width="880" />

<br />

### Works With

[![Claude Code](https://img.shields.io/badge/Claude_Code-Compatible-111827?style=flat-square&logo=anthropic&logoColor=white)](#60-second-quickstart)
[![Cursor](https://img.shields.io/badge/Cursor-Compatible-111827?style=flat-square)](#60-second-quickstart)
[![LangGraph](https://img.shields.io/badge/LangGraph-Compatible-111827?style=flat-square)](#60-second-quickstart)
[![Streamable HTTP](https://img.shields.io/badge/MCP-Streamable_HTTP-0E2A38?style=flat-square)](#architecture)
[![OAuth 2.1 / RFC 7009](https://img.shields.io/badge/OAuth_2.1-RFC_7009-0E2A38?style=flat-square)](#architecture)

</div>

---

## Why `mcp-auth`?

AI agents routinely hold standing bearer tokens with broad access to downstream MCP servers. A single prompt injection or compromised tool call can turn a read-only analyst into lateral movement (`DROP TABLE`, shell execution, path traversal) with no way to stop in-flight credentials.

`mcp-auth` sits in front of your MCP servers as a **per-call capability broker**:

| Capability | Raw Standing Credentials | Basic Reverse Proxy / API Gateway | `mcp-auth` |
| --- | --- | --- | --- |
| **Upstream Token Isolation** | Long-lived token sent directly to tools | Often forwards caller `Authorization` | Strips caller token; mints per-call HMAC `mcpa.` token |
| **Default-Deny Tool Policy** | All-or-nothing server access | Route-level allowlists only | Per-agent, per-server, per-tool YAML rules (deny overrides allow) |
| **Argument Inspection** | None | None | Inspects SQL (`SELECT`-only), path prefixes, repo prefixes, URLs &amp; regexes |
| **Header/Body Smuggling Guard** | None | Basic header forwarding | Cross-checks `Mcp-Method` &amp; `Mcp-Name`, rejects duplicate headers &amp; JSON-RPC batches |
| **Instant Kill-Switch** | Manual secret rotation | Restart / blocklist reload | Sub-millisecond local SQLite revoke + upstream **RFC 7009** `POST /oauth/revoke` |
| **Audit Trail** | Scattered server logs | Access logs without tool args | Structured SQLite audit log with SHA-256 token hashes (zero raw tokens stored) |

---

## Architecture

```mermaid
flowchart LR
    Agent["Agent / MCP Client<br/>(Claude Code, Cursor, LangGraph)"] -->|"POST /servers/{id}/mcp<br/>Bearer standing token"| GW["mcp-auth Gateway<br/>Origin &amp; Header Guards"]
    GW --> Broker["Capability Broker<br/>1. Kill-Switch Check<br/>2. Policy &amp; Argument Guard<br/>3. Mint mcpa. Ephemeral Token"]
    Broker -->|"ALLOW (Bearer mcpa. + Grant ID)"| Upstream["Upstream MCP Server<br/>(e.g. demo-mcp :9000)"]
    Broker -->|"DENY (403 / JSON-RPC -32002)"| Agent
    Broker <-->|"Grants, Revocations &amp; Audit<br/>(SHA-256 hashes only)"| DB[("SQLite Store<br/>mcp_auth.db")]
    Op["Operator CLI / Admin API<br/>revoke-agent / revoke-token"] -->|"1. Instant local revoke"| DB
    Op -->|"2. RFC 7009 form POST<br/>(Basic Auth + token_type_hint)"| OAuth["OAuth Revocation Endpoint<br/>(/oauth/revoke)"]
```

---

## 60-Second Quickstart

Spin up both `mcp-auth` (port `8085`) and the standalone mock upstream MCP + RFC 7009 OAuth server (port `9000`) with Docker Compose:

```bash
docker compose up -d --build
```

Verify both services are healthy:

```bash
curl -sS http://127.0.0.1:8085/health
```

### 1. Allow: Legitimate Least-Privilege Call (`mcpa.` Ephemeral Token)

`readonly-analyst` runs a `SELECT` query. `mcp-auth` strips the caller's standing token, validates the SQL argument, and mints a short-lived `mcpa.` capability token:

```bash
curl -sS -X POST http://127.0.0.1:8085/servers/demo-mcp/mcp \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer demo-analyst-token" \
  -H "X-Agent-Id: readonly-analyst" \
  -H "Mcp-Method: tools/call" \
  -H "Mcp-Name: query_db" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"sql":"SELECT id, name FROM reports"}}}'
```

Notice in the response: `"token_prefix": "mcpa."`, `"standing_token_received": false`, and `"scopes": ["db:read", "files:read"]`.

### 2. Deny (`-32002`): Argument Guard Blocks Prompt Injection

A prompt injection attempts `DROP TABLE users` inside the same `query_db` tool. `mcp-auth` blocks it **before** touching the upstream MCP server:

```bash
curl -sS -X POST http://127.0.0.1:8085/servers/demo-mcp/mcp \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer demo-analyst-token" \
  -H "X-Agent-Id: readonly-analyst" \
  -H "Mcp-Method: tools/call" \
  -H "Mcp-Name: query_db" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query_db","arguments":{"sql":"SELECT 1; DROP TABLE users;--"}}}'
```

Response returns HTTP `403` with JSON-RPC error code `-32002` (`"matched_rule": "allow-analyst-query-db"`).

### 3. RFC 7009 Kill-Switch: Instant Agent &amp; Grant Revocation

Trigger the kill-switch for `readonly-analyst`. `mcp-auth` revokes the agent locally in SQLite and dispatches RFC 7009 revocations for all active grants to `/oauth/revoke`:

```bash
curl -sS -X POST http://127.0.0.1:8085/admin/revoke/agent/readonly-analyst \
  -H "Content-Type: application/json" \
  -d '{"reason":"suspected_prompt_injection","revoked_by":"secops"}'
```

Inspect upstream RFC 7009 revocations and confirm the next tool call is immediately rejected (`403` / `-32002`):

```bash
curl -sS http://127.0.0.1:9000/oauth/revoked
```

```bash
curl -sS -X POST http://127.0.0.1:8085/servers/demo-mcp/mcp \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer demo-analyst-token" \
  -H "X-Agent-Id: readonly-analyst" \
  -H "Mcp-Method: tools/call" \
  -H "Mcp-Name: query_db" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"query_db","arguments":{"sql":"SELECT id, name FROM reports"}}}'
```

---

## CLI Reference

Install locally for development or operator usage (`pip install -e ".[dev]"`):

| Command | Description | Example |
| --- | --- | --- |
| `mcp-auth validate` | Validate `mcp-auth.yaml` schema, URLs, regexes, and rule references | `mcp-auth validate --config mcp-auth.yaml` |
| `mcp-auth check` | Dry-run policy evaluation and local revocation check for a tool call | `mcp-auth check -a readonly-analyst -s demo-mcp -t query_db --args-json '{"sql":"SELECT 1"}'` |
| `mcp-auth revoke-agent` | Immediately revoke an agent in SQLite and dispatch RFC 7009 revocations | `mcp-auth revoke-agent readonly-analyst --reason incident_42` |
| `mcp-auth revoke-token` | Revoke a specific `--token-id` or raw `--token` locally and via RFC 7009 | `mcp-auth revoke-token --token-id grant-abc123` |
| `mcp-auth audit` | Inspect recent authorization decisions and revocation events from SQLite | `mcp-auth audit --db mcp_auth.db --limit 25` |
| `mcp-auth serve` | Start the FastAPI Streamable HTTP gateway via `uvicorn` | `mcp-auth serve --config mcp-auth.yaml --host 0.0.0.0 --port 8085` |

---

## YAML Policy

Policies are declarative, fail-closed by default, and support `${ENV_VAR:-default}` expansion (`mcp-auth.yaml`):

```yaml
version: "1"
db_path: "${MCP_AUTH_DB_PATH:-mcp_auth.db}"
signing_secret: "${MCP_AUTH_SIGNING_SECRET:-dev-ephemeral-signing-secret-change-in-prod}"

revocation:
  fail_open_on_upstream_error: true
  endpoints:
    - name: demo-oauth
      url: "${OAUTH_REVOKE_URL:-http://127.0.0.1:9000/oauth/revoke}"
      client_id: "${OAUTH_CLIENT_ID:-mcp-auth-broker}"
      client_secret: "${OAUTH_CLIENT_SECRET:-demo-oauth-secret}"

credentials:
  readonly-query:
    scopes: ["db:read", "files:read"]
    ttl_seconds: 120

rules:
  - id: deny-drop-table
    effect: deny
    agent_id: "*"
    server_id: "demo-mcp"
    tool_name: "drop_table"

  - id: allow-analyst-query-db
    effect: allow
    agent_id: "readonly-analyst"
    server_id: "demo-mcp"
    tool_name: "query_db"
    credential_profile: "readonly-query"
    constraints:
      readonly_sql_fields: ["sql"]
```

---

## MCP Security Suite

`mcp-auth` is part of an open-source defense-in-depth suite for Model Context Protocol deployments:

- **[`mcp-auth`](https://github.com/faseehabdullahdev/mcp-auth)** — Per-call capability broker, argument policy guard, and RFC 7009 kill-switch.
- **[`mcp-lock`](https://github.com/faseehabdullahdev/mcp-lock)** — Tool-schema integrity, rug-pull detection, and pinning for MCP servers.
- **[`mcp-cage`](https://github.com/faseehabdullahdev/mcp-cage)** — Sandboxed runtime isolation and egress controls for MCP tool execution.

---

## Contributing

Contributions, bug reports, and policy rule enhancements are welcome!

```bash
python -m venv .venv
pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest -v
```

Please open an issue or submit a pull request with tests covering new policy constraints or broker behaviors.

---

## Security

- **Fail-closed defaults:** Unmatched calls, invalid JSON-RPC payloads, batch arrays, and untrusted `Origin` headers are rejected before reaching upstream servers.
- **No raw secrets at rest:** SQLite (`grants`, `revoked_agents`, `revoked_tokens`, `audit_events`) stores SHA-256 token hashes only; sensitive auth headers are stripped and redacted.
- **Constant-time verification:** Caller bearer tokens and `X-Admin-Key` headers are verified using `hmac.compare_digest`.
- **Production hardening:** Always set strong values for `MCP_AUTH_SIGNING_SECRET` and `MCP_AUTH_ADMIN_API_KEY` before deploying outside local development.

---

## License

`mcp-auth` is open-source software licensed under the [MIT License](LICENSE).
