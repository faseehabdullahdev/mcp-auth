"""Typer CLI and Rich operator UX for mcp-auth."""

from __future__ import annotations

import asyncio
import json
import re
import sys
from collections.abc import Coroutine
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse

import typer
import uvicorn
import yaml
from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from mcp_auth import __version__
from mcp_auth.gateway import create_app
from mcp_auth.models import RevocationOutcome, RevocationResult
from mcp_auth.policy import PolicyConfig, PolicyEngine, expand_env_vars
from mcp_auth.revocation import RevocationManager
from mcp_auth.store import RevocationStore

app = typer.Typer(
    name="mcp-auth",
    help="Per-Call Capability Broker, Argument Policy Engine & RFC 7009 Kill-Switch for MCP",
    no_args_is_help=True,
)


class ConfigValidationError(Exception):
    """Raised when mcp-auth.yaml fails parsing, schema, or reference validation."""


def _console() -> Console:
    """Create a Rich console bound to the current stdout."""
    width = None if sys.stdout.isatty() else 160
    return Console(width=width, soft_wrap=True)


def _run_async[T](coro: Coroutine[Any, Any, T]) -> T:
    """Run an async coroutine cleanly from CLI commands."""
    return asyncio.run(coro)


def _is_valid_http_url(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc)


def _load_and_validate_config(config_path: Path) -> PolicyConfig:
    """Load YAML config with env expansion and validate schema + cross-references."""
    if not config_path.exists():
        raise ConfigValidationError(f"Configuration file not found: {config_path}")
    if not config_path.is_file():
        raise ConfigValidationError(f"Configuration path is not a file: {config_path}")

    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigValidationError(f"Unable to read '{config_path}': {exc}") from exc

    try:
        raw_data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ConfigValidationError(f"Invalid YAML in '{config_path}': {exc}") from exc

    if raw_data is None or not isinstance(raw_data, dict):
        raise ConfigValidationError(
            f"Configuration in '{config_path}' must be a non-empty YAML mapping"
        )

    expanded = expand_env_vars(raw_data)
    try:
        config = PolicyConfig.model_validate(expanded)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or 'root'}: {err['msg']}"
            for err in exc.errors()
        )
        raise ConfigValidationError(f"Schema validation failed: {details}") from exc

    errors = _validate_config_references(config)
    if errors:
        raise ConfigValidationError("; ".join(errors))

    return config


def _validate_config_references(config: PolicyConfig) -> list[str]:
    """Validate signing secret, URLs, credential profiles, and rule cross-references."""
    errors: list[str] = []

    if not config.signing_secret or not config.signing_secret.strip():
        errors.append("signing_secret must be non-empty")

    for server_id, server in config.servers.items():
        if not _is_valid_http_url(server.upstream_url):
            errors.append(f"Server '{server_id}' has invalid upstream_url '{server.upstream_url}'")
        if server.timeout_seconds <= 0:
            errors.append(f"Server '{server_id}' timeout_seconds must be > 0")

    for cred_name, cred in config.credentials.items():
        if cred.ttl_seconds <= 0:
            errors.append(f"Credential profile '{cred_name}' ttl_seconds must be > 0")

    for idx, endpoint in enumerate(config.revocation.endpoints):
        label = endpoint.name or f"endpoint[{idx}]"
        if not endpoint.name.strip():
            errors.append(f"Revocation endpoint at index {idx} must have a non-empty name")
        if not _is_valid_http_url(endpoint.url):
            errors.append(f"Revocation endpoint '{label}' has invalid url '{endpoint.url}'")
        if endpoint.timeout_seconds <= 0:
            errors.append(f"Revocation endpoint '{label}' timeout_seconds must be > 0")
        if endpoint.max_retries < 0:
            errors.append(f"Revocation endpoint '{label}' max_retries must be >= 0")

    for agent_key, agent in config.agents.items():
        for srv in agent.allowed_servers:
            if srv != "*" and srv not in config.servers:
                errors.append(
                    f"Agent '{agent_key}' references unknown server '{srv}' in allowed_servers"
                )

    seen_rule_ids: set[str] = set()
    for rule in config.rules:
        if rule.id in seen_rule_ids:
            errors.append(f"Duplicate rule id '{rule.id}'")
        seen_rule_ids.add(rule.id)

        if (
            rule.credential_profile is not None
            and rule.credential_profile not in config.credentials
        ):
            errors.append(
                f"Rule '{rule.id}' references unknown credential_profile "
                f"'{rule.credential_profile}'"
            )

        if rule.agent_id != "*" and rule.agent_id not in config.agents:
            errors.append(f"Rule '{rule.id}' references unknown agent_id '{rule.agent_id}'")

        if (
            rule.server_id != "*"
            and not any(ch in rule.server_id for ch in "*?[")
            and rule.server_id not in config.servers
        ):
            errors.append(f"Rule '{rule.id}' references unknown server_id '{rule.server_id}'")

        if rule.ttl_seconds is not None and rule.ttl_seconds <= 0:
            errors.append(f"Rule '{rule.id}' ttl_seconds must be > 0")

        for pat in rule.constraints.blocked_patterns:
            try:
                re.compile(pat)
            except re.error as exc:
                errors.append(f"Rule '{rule.id}' has invalid blocked_patterns regex '{pat}': {exc}")

    return errors


def _render_revocation_result(console: Console, title: str, result: RevocationResult) -> None:
    """Render local revocation and upstream RFC 7009 outcomes without leaking secrets."""
    summary_lines = [
        f"[bold]Local Store Revoked:[/bold] {'yes' if result.local_revoked else 'no'}",
        f"[bold]Overall Outcome:[/bold] {result.outcome.value.upper()}",
        f"[bold]Revoked Grants:[/bold] {result.revoked_grants}",
    ]
    if result.agent_id:
        summary_lines.append(f"[bold]Agent ID:[/bold] {result.agent_id}")
    if result.token_id:
        summary_lines.append(f"[bold]Token ID:[/bold] {result.token_id}")
    if result.revoked_at:
        summary_lines.append(f"[bold]Revoked At:[/bold] {result.revoked_at.isoformat()}")
    if result.error:
        summary_lines.append(f"[bold]Notes:[/bold] {result.error}")

    border_style = "green" if result.outcome != RevocationOutcome.FAILED else "yellow"
    console.print(Panel("\n".join(summary_lines), title=title, border_style=border_style))

    if result.upstream_results:
        table = Table(title="Upstream RFC 7009 Revocation Results")
        table.add_column("Endpoint", overflow="fold")
        table.add_column("Outcome", overflow="fold")
        table.add_column("Status", justify="right")
        table.add_column("Attempts", justify="right")
        table.add_column("Details", overflow="fold")

        for item in result.upstream_results:
            table.add_row(
                item.endpoint,
                item.outcome.value,
                str(item.status_code) if item.status_code is not None else "-",
                str(item.attempts),
                item.error or "ok",
            )
        console.print(table)


@app.command()
def validate(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to mcp-auth YAML configuration file."),
    ] = Path("mcp-auth.yaml"),
) -> None:
    """Validate mcp-auth.yaml schema, references, and revocation endpoints."""
    console = _console()
    try:
        parsed = _load_and_validate_config(config)
    except ConfigValidationError as exc:
        console.print(Panel(str(exc), title="Configuration Invalid", border_style="red"))
        raise typer.Exit(code=1) from exc

    summary = Table(title=f"mcp-auth Configuration Valid ({config})")
    summary.add_column("Component", style="cyan", overflow="fold")
    summary.add_column("Count / Value", overflow="fold")
    summary.add_row("Policy Version", parsed.version)
    summary.add_row("Database Path", parsed.db_path)
    summary.add_row("Signing Secret", "configured (redacted)")
    summary.add_row("Servers", f"{len(parsed.servers)} ({', '.join(parsed.servers) or 'none'})")
    summary.add_row("Agents", f"{len(parsed.agents)} ({', '.join(parsed.agents) or 'none'})")
    summary.add_row(
        "Credential Profiles",
        f"{len(parsed.credentials)} ({', '.join(parsed.credentials) or 'none'})",
    )
    summary.add_row("Policy Rules", str(len(parsed.rules)))
    summary.add_row(
        "RFC 7009 Endpoints",
        f"{len(parsed.revocation.endpoints)} "
        f"({', '.join(ep.name for ep in parsed.revocation.endpoints) or 'none'})",
    )
    summary.add_row("Allowed Origins", ", ".join(parsed.allowed_origins) or "none")
    console.print(summary)


@app.command()
def check(
    agent: Annotated[str, typer.Option("--agent", "-a", help="Agent ID to evaluate.")],
    server: Annotated[str, typer.Option("--server", "-s", help="Target MCP server ID.")],
    tool: Annotated[str, typer.Option("--tool", "-t", help="MCP tool name.")],
    args_json: Annotated[
        str,
        typer.Option("--args-json", help="JSON object of tool call arguments."),
    ] = "{}",
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to mcp-auth YAML configuration file."),
    ] = Path("mcp-auth.yaml"),
) -> None:
    """Dry-run per-call policy evaluation (and local revocation status if DB exists)."""
    console = _console()
    try:
        parsed_config = _load_and_validate_config(config)
    except ConfigValidationError as exc:
        console.print(Panel(str(exc), title="Configuration Error", border_style="red"))
        raise typer.Exit(code=2) from exc

    try:
        arguments = json.loads(args_json)
    except json.JSONDecodeError as exc:
        console.print(
            Panel(f"Invalid --args-json payload: {exc}", title="Invalid JSON", border_style="red")
        )
        raise typer.Exit(code=2) from exc

    if not isinstance(arguments, dict):
        console.print(
            Panel(
                "--args-json must decode to a JSON object",
                title="Invalid Arguments",
                border_style="red",
            )
        )
        raise typer.Exit(code=2)

    db_file = Path(parsed_config.db_path)
    if db_file.exists() and db_file.is_file() and db_file.stat().st_size > 0:

        async def _check_revoked() -> tuple[bool, str | None]:
            store = RevocationStore(db_file)
            await store.initialize()
            try:
                rec = await store.get_revoked_agent(agent)
                if rec is not None:
                    return True, f"Agent '{agent}' is revoked ({rec.reason})"
                return False, None
            finally:
                await store.close()

        is_revoked, revoke_reason = _run_async(_check_revoked())
        if is_revoked:
            body = (
                f"[bold red]DENY[/bold red]\n"
                f"[bold]Matched Rule:[/bold] kill-switch\n"
                f"[bold]Reason:[/bold] {revoke_reason}"
            )
            console.print(Panel(body, title="Policy Check Result", border_style="red"))
            raise typer.Exit(code=1)

    engine = PolicyEngine(parsed_config)
    decision = engine.evaluate(
        agent_id=agent,
        server_id=server,
        tool_name=tool,
        arguments=arguments,
    )

    verdict = "ALLOW" if decision.allowed else "DENY"
    color = "green" if decision.allowed else "red"
    lines = [
        f"[bold {color}]{verdict}[/bold {color}]",
        f"[bold]Matched Rule:[/bold] {decision.matched_rule or 'none'}",
        f"[bold]Reason:[/bold] {decision.reason}",
    ]
    if decision.allowed:
        lines.append(f"[bold]Credential Profile:[/bold] {decision.credential_profile or 'none'}")
        lines.append(f"[bold]Scopes:[/bold] {', '.join(decision.scopes) or 'none'}")
        if decision.ttl_seconds is not None:
            lines.append(f"[bold]TTL Seconds:[/bold] {decision.ttl_seconds}")

    console.print(Panel("\n".join(lines), title="Policy Check Result", border_style=color))
    if not decision.allowed:
        raise typer.Exit(code=1)


@app.command("revoke-agent")
def revoke_agent(
    agent_id: Annotated[str, typer.Argument(help="Agent ID to revoke immediately.")],
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to mcp-auth YAML configuration file."),
    ] = Path("mcp-auth.yaml"),
    reason: Annotated[
        str,
        typer.Option("--reason", "-r", help="Reason recorded in local store and audit log."),
    ] = "agent_killswitch",
    revoked_by: Annotated[
        str,
        typer.Option("--revoked-by", help="Operator identity recorded in audit log."),
    ] = "operator",
) -> None:
    """Immediately revoke an agent in SQLite and dispatch RFC 7009 revocations."""
    console = _console()
    try:
        parsed_config = _load_and_validate_config(config)
    except ConfigValidationError as exc:
        console.print(Panel(str(exc), title="Configuration Error", border_style="red"))
        raise typer.Exit(code=1) from exc

    async def _run_revoke() -> RevocationResult:
        store = RevocationStore(parsed_config.db_path)
        await store.initialize()
        try:
            manager = RevocationManager(parsed_config, store)
            return await manager.revoke_agent(
                agent_id=agent_id,
                reason=reason,
                revoked_by=revoked_by,
            )
        finally:
            await store.close()

    result = _run_async(_run_revoke())
    _render_revocation_result(console, f"Agent Kill-Switch: {agent_id}", result)


@app.command("revoke-token")
def revoke_token(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to mcp-auth YAML configuration file."),
    ] = Path("mcp-auth.yaml"),
    token_id: Annotated[
        str | None,
        typer.Option("--token-id", help="Grant/token ID to revoke."),
    ] = None,
    token: Annotated[
        str | None,
        typer.Option("--token", help="Raw token value to hash locally and revoke via RFC 7009."),
    ] = None,
    agent_id: Annotated[
        str | None,
        typer.Option("--agent-id", help="Optional agent ID associated with the token."),
    ] = None,
    reason: Annotated[
        str,
        typer.Option("--reason", "-r", help="Reason recorded in local store and audit log."),
    ] = "manual_revocation",
    revoked_by: Annotated[
        str,
        typer.Option("--revoked-by", help="Operator identity recorded in audit log."),
    ] = "operator",
) -> None:
    """Revoke a specific token by --token-id and/or --token locally and via RFC 7009."""
    console = _console()
    clean_token_id = token_id.strip() if token_id else None
    clean_token = token.strip() if token else None
    if not clean_token_id and not clean_token:
        console.print(
            Panel(
                "At least one of --token-id or --token must be provided.",
                title="Missing Token Identifier",
                border_style="red",
            )
        )
        raise typer.Exit(code=2)

    try:
        parsed_config = _load_and_validate_config(config)
    except ConfigValidationError as exc:
        console.print(Panel(str(exc), title="Configuration Error", border_style="red"))
        raise typer.Exit(code=1) from exc

    async def _run_revoke() -> RevocationResult:
        store = RevocationStore(parsed_config.db_path)
        await store.initialize()
        try:
            manager = RevocationManager(parsed_config, store)
            return await manager.revoke_token(
                token_id=clean_token_id,
                raw_token=clean_token,
                agent_id=agent_id,
                reason=reason,
                revoked_by=revoked_by,
            )
        finally:
            await store.close()

    result = _run_async(_run_revoke())
    _render_revocation_result(console, "Token Revocation Result", result)


@app.command()
def audit(
    db: Annotated[
        Path,
        typer.Option("--db", help="Path to mcp-auth SQLite database file."),
    ] = Path("mcp_auth.db"),
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", help="Maximum number of recent audit events to display."),
    ] = 25,
    agent_id: Annotated[
        str | None,
        typer.Option("--agent", "-a", help="Optional agent ID filter."),
    ] = None,
    event_type: Annotated[
        str | None,
        typer.Option("--event-type", "-e", help="Optional event_type filter."),
    ] = None,
) -> None:
    """Display recent authorization decisions and revocation events from SQLite."""
    console = _console()
    if limit <= 0:
        console.print(
            Panel("--limit must be a positive integer.", title="Error", border_style="red")
        )
        raise typer.Exit(code=2)

    if not db.exists():
        console.print(
            Panel(
                f"No audit database found at '{db}'. No events recorded yet.",
                title="Audit Log",
                border_style="yellow",
            )
        )
        return

    async def _load_events() -> list[Any]:
        store = RevocationStore(db)
        await store.initialize()
        try:
            return await store.list_audit_events(
                limit=limit,
                agent_id=agent_id,
                event_type=event_type,
            )
        finally:
            await store.close()

    entries = _run_async(_load_events())
    table = Table(title=f"mcp-auth Audit Log ({db}, showing {len(entries)} events)")
    table.add_column("ID", justify="right", no_wrap=True)
    table.add_column("Timestamp", no_wrap=True)
    table.add_column("Event", no_wrap=True)
    table.add_column("Agent", no_wrap=True)
    table.add_column("Server", no_wrap=True)
    table.add_column("Tool", no_wrap=True)
    table.add_column("Decision", no_wrap=True)
    table.add_column("Rule", overflow="fold")
    table.add_column("Upstream", justify="right", no_wrap=True)
    table.add_column("Reason", overflow="fold")

    for entry in entries:
        table.add_row(
            str(entry.id) if entry.id is not None else "-",
            entry.timestamp.strftime("%Y-%m-%d %H:%M:%SZ"),
            entry.event_type,
            entry.agent_id or "-",
            entry.server_id or "-",
            entry.tool_name or "-",
            entry.decision,
            entry.matched_rule or "-",
            str(entry.upstream_status) if entry.upstream_status is not None else "-",
            entry.reason,
        )

    console.print(table)


@app.command()
def serve(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to mcp-auth YAML configuration file."),
    ] = Path("mcp-auth.yaml"),
    host: Annotated[
        str,
        typer.Option("--host", help="Bind host for the FastAPI gateway."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", "-p", help="Bind port for the FastAPI gateway."),
    ] = 8085,
) -> None:
    """Start the mcp-auth FastAPI gateway using uvicorn."""
    console = _console()
    try:
        parsed_config = _load_and_validate_config(config)
    except ConfigValidationError as exc:
        console.print(Panel(str(exc), title="Configuration Error", border_style="red"))
        raise typer.Exit(code=1) from exc

    fastapi_app = create_app(parsed_config)
    console.print(
        Panel(
            f"Starting mcp-auth gateway v{__version__} on http://{host}:{port}\n"
            f"Config: {config} | Servers: {len(parsed_config.servers)} | "
            f"DB: {parsed_config.db_path}",
            title="mcp-auth Gateway",
            border_style="green",
        )
    )
    uvicorn.run(fastapi_app, host=host, port=port)


if __name__ == "__main__":
    app()
