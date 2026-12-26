"""Capability policy configuration, YAML loader, argument guard, and evaluation engine."""

from __future__ import annotations

import os
import re
import unicodedata
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote, urlparse

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from mcp_auth.models import PolicyDecision

_ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")

_FORBIDDEN_SQL_KEYWORDS = frozenset(
    {
        "DROP",
        "DELETE",
        "INSERT",
        "UPDATE",
        "ALTER",
        "CREATE",
        "TRUNCATE",
        "REPLACE",
        "ATTACH",
        "DETACH",
        "PRAGMA",
        "EXEC",
        "EXECUTE",
        "COPY",
        "GRANT",
        "REVOKE",
        "VACUUM",
        "MERGE",
        "CALL",
        "INTO",
        "OUTFILE",
        "DUMPFILE",
        "UPSERT",
        "LOAD_EXTENSION",
        "LO_IMPORT",
        "LO_EXPORT",
        "PG_READ_FILE",
        "PG_READ_BINARY_FILE",
        "PG_LS_DIR",
        "PG_EXECUTE_SERVER_PROGRAM",
        "XP_CMDSHELL",
    }
)

_PATH_FIELD_NAMES = frozenset(
    {
        "path",
        "paths",
        "file",
        "files",
        "filename",
        "filenames",
        "filepath",
        "filepaths",
        "file_path",
        "file_paths",
        "dir",
        "dirs",
        "dirpath",
        "dir_path",
        "directory",
        "directories",
        "folder",
        "cwd",
        "root",
        "target",
        "source",
        "src",
        "dest",
        "destination",
    }
)
_PATH_FIELD_SUFFIXES = (
    "_path",
    "_paths",
    "_file",
    "_files",
    "_dir",
    "_dirs",
    "_directory",
    "_directories",
    "_folder",
    "_root",
)

_REPO_FIELD_NAMES = frozenset(
    {
        "repo",
        "repos",
        "repository",
        "repositories",
        "repo_name",
        "full_name",
    }
)
_REPO_FIELD_SUFFIXES = ("_repo", "_repos", "_repository")

_URL_FIELD_NAMES = frozenset(
    {
        "url",
        "urls",
        "uri",
        "uris",
        "href",
        "endpoint",
        "endpoints",
        "link",
        "links",
        "webhook",
        "callback",
    }
)
_URL_FIELD_SUFFIXES = ("_url", "_urls", "_uri", "_uris", "_endpoint", "_link")

DEFAULT_PASSTHROUGH_METHODS = [
    "server/discover",
    "initialize",
    "notifications/initialized",
    "tools/list",
]


def expand_env_vars(value: Any) -> Any:
    """Recursively expand ${ENV_VAR:-default} and ${ENV_VAR} placeholders in strings."""
    if isinstance(value, str):

        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            default_val = match.group(2)
            env_val = os.environ.get(var_name)
            if env_val is not None and env_val != "":
                return env_val
            if default_val is not None:
                return default_val
            return env_val if env_val is not None else ""

        return _ENV_VAR_PATTERN.sub(_replace, value)
    if isinstance(value, list):
        return [expand_env_vars(item) for item in value]
    if isinstance(value, dict):
        return {k: expand_env_vars(v) for k, v in value.items()}
    return value


class RevocationEndpointConfig(BaseModel):
    """Configuration for an upstream RFC 7009 revocation endpoint."""

    name: str
    url: str
    client_id: str | None = None
    client_secret: str | None = None
    timeout_seconds: float = 5.0
    max_retries: int = 2


class RevocationConfig(BaseModel):
    """Configuration for upstream token revocation."""

    endpoints: list[RevocationEndpointConfig] = Field(default_factory=list)
    fail_open_on_upstream_error: bool = True


class ServerConfig(BaseModel):
    """Configuration for a proxied MCP upstream server."""

    upstream_url: str
    description: str = ""
    timeout_seconds: float = 30.0
    passthrough_methods: list[str] = Field(
        default_factory=lambda: list(DEFAULT_PASSTHROUGH_METHODS)
    )

    @field_validator("passthrough_methods")
    @classmethod
    def _forbid_tools_call_passthrough(cls, methods: list[str]) -> list[str]:
        for method in methods:
            if method.strip().lower() == "tools/call":
                raise ValueError("'tools/call' cannot be configured as a passthrough method")
        return methods


class CredentialProfile(BaseModel):
    """Ephemeral credential issuance profile."""

    scopes: list[str] = Field(default_factory=list)
    ttl_seconds: int = 300
    token_type: str = "Bearer"
    audience: str | None = None


class AgentProfile(BaseModel):
    """Authenticated agent identity and server authorization profile."""

    agent_id: str | None = None
    bearer_token: str | None = None
    token_hash: str | None = None
    allowed_servers: list[str] = Field(default_factory=list)
    description: str = ""
    enabled: bool = True


class ArgumentConstraints(BaseModel):
    """Argument-level capability constraints enforced on tool calls."""

    allowed_fields: list[str] | None = None
    blocked_fields: list[str] = Field(default_factory=list)
    blocked_flags: list[str] = Field(default_factory=list)
    readonly_sql_fields: list[str] = Field(default_factory=list)
    allowed_path_prefixes: dict[str, list[str]] | list[str] | None = None
    allowed_repo_prefixes: dict[str, list[str]] | list[str] | None = None
    allowed_url_prefixes: dict[str, list[str]] | list[str] | None = None
    blocked_patterns: list[str] = Field(default_factory=list)
    allowed_values: dict[str, list[str]] = Field(default_factory=dict)

    def has_any(self) -> bool:
        """Return True if at least one constraint is configured."""
        return any(
            [
                self.allowed_fields is not None,
                bool(self.blocked_fields),
                bool(self.blocked_flags),
                bool(self.readonly_sql_fields),
                self.allowed_path_prefixes is not None,
                self.allowed_repo_prefixes is not None,
                self.allowed_url_prefixes is not None,
                bool(self.blocked_patterns),
                bool(self.allowed_values),
            ]
        )


class ToolRule(BaseModel):
    """Capability policy rule matching agent, server, and tool name."""

    id: str
    effect: Literal["allow", "deny"]
    agent_id: str = "*"
    server_id: str = "*"
    tool_name: str = "*"
    credential_profile: str | None = None
    scopes: list[str] = Field(default_factory=list)
    ttl_seconds: int | None = None
    constraints: ArgumentConstraints = Field(default_factory=ArgumentConstraints)


class PolicyConfig(BaseModel):
    """Root policy configuration schema loaded from mcp-auth.yaml."""

    version: str = "1"
    db_path: str = "mcp_auth.db"
    signing_secret: str = ""
    admin_api_key: str | None = None
    allowed_origins: list[str] = Field(default_factory=list)
    revocation: RevocationConfig = Field(default_factory=RevocationConfig)
    servers: dict[str, ServerConfig] = Field(default_factory=dict)
    credentials: dict[str, CredentialProfile] = Field(default_factory=dict)
    agents: dict[str, AgentProfile] = Field(default_factory=dict)
    rules: list[ToolRule] = Field(default_factory=list)

    @model_validator(mode="after")
    def _populate_agent_ids(self) -> PolicyConfig:
        for key, agent in self.agents.items():
            if not agent.agent_id:
                agent.agent_id = key
        return self


def _scan_quoted_literal(stripped: str, start: int, quote_char: str) -> tuple[int, str | None]:
    """Scan a single/double/backtick quoted SQL token starting after opening quote."""
    n = len(stripped)
    i = start
    while i < n:
        ch = stripped[i]
        if ch == "\\":
            if i + 1 >= n or stripped[i + 1] in (quote_char, "\\"):
                return i, "Backslash-escaped quotes in SQL literals are not allowed"
            i += 2
            continue
        if ch == quote_char:
            if i + 1 < n and stripped[i + 1] == quote_char:
                i += 2
                continue
            return i + 1, None
        i += 1
    return i, f"Unclosed SQL {quote_char} literal"


def validate_readonly_sql(sql: Any) -> str | None:
    """Validate that SQL is a single read-only SELECT or WITH ... SELECT statement.

    Returns None when valid, or an error description when rejected.
    """
    if not isinstance(sql, str):
        return "SQL field must be a string"
    if "\x00" in sql:
        return "SQL contains null byte"
    for ch in sql:
        if (ord(ch) < 32 and ch not in ("\t", "\n", "\r")) or ord(ch) == 127:
            return "SQL contains disallowed control characters"
        if unicodedata.category(ch) == "Cf":
            return "SQL contains disallowed invisible format characters"
    stripped = sql.strip()
    if not stripped:
        return "SQL query is empty"

    tokens: list[tuple[str, int]] = []
    n = len(stripped)
    i = 0
    paren_depth = 0
    saw_semicolon = False

    while i < n:
        ch = stripped[i]

        if ch.isspace():
            i += 1
            continue

        if saw_semicolon:
            return "Stacked SQL queries with ';' are not allowed"

        # Reject line comments and block comments outside quotes
        if ch == "-" and i + 1 < n and stripped[i + 1] == "-":
            return "SQL '--' comments are not allowed"
        if ch == "/" and i + 1 < n and stripped[i + 1] == "*":
            return "SQL '/*' comments are not allowed"
        if ch == "*" and i + 1 < n and stripped[i + 1] == "/":
            return "SQL '*/' comments are not allowed"
        if ch == "#":
            return "SQL '#' comments are not allowed"

        # Reject PostgreSQL dollar-quoted strings ($tag$...$tag$ or $$...$$)
        if ch == "$":
            dollar_match = re.match(r"\$[A-Za-z0-9_]*\$", stripped[i:])
            if dollar_match:
                return "SQL dollar-quoted strings are not allowed"

        # Single-quoted string literal, double-quoted, or backtick-quoted identifier
        if ch in ("'", '"', "`"):
            next_i, err = _scan_quoted_literal(stripped, i + 1, ch)
            if err is not None:
                return err
            i = next_i
            continue

        # Bracketed identifier ([col]) without embedded quotes/comments/semicolons
        if ch == "[":
            end_idx = stripped.find("]", i + 1)
            if end_idx == -1:
                return "Unclosed SQL bracketed identifier"
            inner = stripped[i + 1 : end_idx]
            if any(bad in inner for bad in ("'", '"', "`", ";", "#", "--", "/*")) or "[" in inner:
                return "Disallowed characters inside SQL bracketed identifier"
            i = end_idx + 1
            continue
        if ch == "]":
            return "Unbalanced SQL bracketed identifier"

        if ch == ";":
            saw_semicolon = True
            i += 1
            continue

        if ch == "(":
            paren_depth += 1
            i += 1
            continue

        if ch == ")":
            paren_depth -= 1
            if paren_depth < 0:
                return "Unbalanced SQL parentheses"
            i += 1
            continue

        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (stripped[i].isalnum() or stripped[i] == "_"):
                i += 1
            word = stripped[start:i].upper()
            tokens.append((word, paren_depth))
            continue

        i += 1

    if paren_depth != 0:
        return "Unbalanced SQL parentheses"
    if not tokens:
        return "SQL query contains no statements"

    for word, _ in tokens:
        if word in _FORBIDDEN_SQL_KEYWORDS:
            return f"Forbidden SQL keyword '{word}' in read-only query"

    first_word, _ = tokens[0]
    if first_word == "SELECT":
        return None
    if first_word == "WITH":
        has_top_level_select = any(word == "SELECT" and depth == 0 for word, depth in tokens[1:])
        if not has_top_level_select:
            return "WITH query must conclude with a top-level SELECT statement"
        return None

    return f"Only SELECT or WITH ... SELECT queries are allowed (got '{first_word}')"


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 or unicodedata.category(ch) == "Cf" for ch in value)


def _has_traversal_segments(value: str) -> bool:
    segments = value.replace("\\", "/").split("/")
    for seg in segments:
        if seg == ".." or seg.startswith("..;") or ";.." in seg:
            return True
    return False


def _has_encoded_traversal(value: str) -> bool:
    """Return True if value contains null bytes, control chars, or multi-encoded traversal."""
    current = value
    for _ in range(8):
        lower = current.lower()
        if (
            "\x00" in current
            or _has_control_chars(current)
            or "%00" in lower
            or "%2e" in lower
            or "%u002e" in lower
            or "%u0000" in lower
        ):
            return True
        if _has_traversal_segments(current):
            return True
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return _has_control_chars(current) or _has_traversal_segments(current)


def _normalize_posix_path(path: str) -> str:
    """Normalize backslashes and collapse duplicate slashes."""
    normalized = re.sub(r"/+", "/", path.replace("\\", "/"))
    if len(normalized) > 1 and normalized.endswith("/"):
        normalized = normalized.rstrip("/")
    return normalized


def validate_path_prefixes(value: Any, prefixes: list[str]) -> str | None:
    """Validate that a path string has no traversal and matches an allowed prefix."""
    if not isinstance(value, str) or not value:
        return "Path argument must be a non-empty string"
    if value != value.strip() or _has_control_chars(value):
        return f"Path '{value}' contains leading/trailing whitespace or control characters"
    if _has_encoded_traversal(value):
        return f"Path '{value}' contains null byte or encoded traversal"

    norm_val = _normalize_posix_path(value)
    for prefix in prefixes:
        norm_prefix = _normalize_posix_path(prefix)
        if not norm_prefix:
            continue
        if norm_prefix == "/":
            if norm_val.startswith("/"):
                return None
        elif norm_val == norm_prefix or norm_val.startswith(f"{norm_prefix}/"):
            return None

    return f"Path '{value}' is outside allowed prefixes {prefixes}"


def validate_repo_prefixes(value: Any, prefixes: list[str]) -> str | None:
    """Validate that a repository identifier matches an allowed org/repo prefix."""
    if not isinstance(value, str) or not value:
        return "Repository argument must be a non-empty string"
    if any(ch.isspace() for ch in value) or _has_control_chars(value):
        return f"Repository '{value}' contains whitespace or control characters"
    if _has_encoded_traversal(value) or "\\" in value or ".." in value:
        return f"Repository '{value}' contains invalid traversal characters"
    if any(bad in value for bad in ("?", "#", "@", "//")) or value.endswith("/"):
        return f"Repository '{value}' contains disallowed characters or trailing slash"

    for prefix in prefixes:
        if not prefix:
            continue
        if prefix.endswith("/"):
            if (
                value.startswith(prefix)
                and len(value) > len(prefix)
                and not value[len(prefix) :].startswith("/")
            ):
                return None
        elif value == prefix or value.startswith(f"{prefix}/"):
            return None

    return f"Repository '{value}' is outside allowed prefixes {prefixes}"


def _parse_url_parts(raw_url: str) -> tuple[str, str, int, str] | None:
    """Parse URL into (scheme, lowercase_host, port, normalized_path) or None if invalid."""
    if any(ch.isspace() for ch in raw_url) or _has_control_chars(raw_url):
        return None
    if "\\" in raw_url:
        return None

    parsed = urlparse(raw_url)
    if not parsed.scheme or not parsed.netloc or not parsed.hostname:
        return None
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        return None
    if parsed.params:
        return None

    netloc_no_ipv6 = parsed.netloc.split("]", 1)[-1] if "[" in parsed.netloc else parsed.netloc
    try:
        explicit_port = parsed.port
    except ValueError:
        return None
    if ":" in netloc_no_ipv6 and explicit_port is None:
        return None

    scheme = parsed.scheme.lower()
    port = (
        explicit_port
        if explicit_port is not None
        else (443 if scheme == "https" else (80 if scheme == "http" else -1))
    )
    norm_path = re.sub(r"/+", "/", parsed.path or "/")
    return (scheme, parsed.hostname.lower(), port, norm_path)


def validate_url_prefixes(value: Any, prefixes: list[str]) -> str | None:
    """Validate a URL via urlparse against scheme, lowercase host, port, and path boundaries."""
    if not isinstance(value, str) or not value:
        return "URL argument must be a non-empty string"
    if any(ch.isspace() for ch in value) or _has_encoded_traversal(value) or "\\" in value:
        return f"URL '{value}' contains invalid characters or encoded traversal"

    parsed = urlparse(value)
    if not parsed.scheme or not parsed.netloc:
        return f"URL '{value}' must include scheme and host"
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        return f"URL '{value}' contains disallowed userinfo '@'"
    if parsed.params or _has_traversal_segments(parsed.path):
        return f"URL '{value}' contains disallowed path parameters or traversal"

    # Decode path iteratively to catch double-encoded %252e or %252f..%252f in path
    cur_path = parsed.path
    for _ in range(8):
        if _has_traversal_segments(cur_path):
            return f"URL '{value}' contains '..' path segment"
        next_path = unquote(cur_path)
        if next_path == cur_path:
            break
        cur_path = next_path
    if _has_traversal_segments(cur_path):
        return f"URL '{value}' contains '..' path segment"

    parts = _parse_url_parts(value)
    if parts is None:
        return f"URL '{value}' has invalid host, port, or path format"
    scheme, host, port, norm_path = parts

    for prefix in prefixes:
        ap_parts = _parse_url_parts(prefix)
        if ap_parts is None:
            continue
        ap_scheme, ap_host, ap_port, ap_path = ap_parts
        if scheme != ap_scheme or host != ap_host or port != ap_port:
            continue

        if ap_path == "/":
            return None
        if ap_path.endswith("/"):
            if norm_path.startswith(ap_path):
                return None
        else:
            if norm_path == ap_path or norm_path.startswith(f"{ap_path}/"):
                return None

    return f"URL '{value}' is outside allowed prefixes {prefixes}"


def _iter_dict_keys(obj: Any) -> list[str]:
    """Collect all dictionary keys recursively from nested structures."""
    keys: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.append(str(k))
            keys.extend(_iter_dict_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.extend(_iter_dict_keys(item))
    return keys


def _iter_strings(obj: Any) -> list[str]:
    """Collect all string values recursively from nested structures."""
    strings: list[str] = []
    if isinstance(obj, str):
        strings.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            strings.extend(_iter_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            strings.extend(_iter_strings(item))
    return strings


def _iter_key_values(obj: Any) -> list[tuple[str, Any]]:
    """Collect all (key, value) pairs recursively from nested dicts/lists."""
    pairs: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            pairs.append((str(k), v))
            pairs.extend(_iter_key_values(v))
    elif isinstance(obj, list):
        for item in obj:
            pairs.extend(_iter_key_values(item))
    return pairs


def _flag_matches(text: str, blocked_flags: list[str]) -> str | None:
    """Return the matched blocked flag if text contains one, else None."""
    raw_tokens = re.split(r"[\s;|&()`'\"]+", text)
    tokens = [tok for tok in raw_tokens if tok]
    for flag in blocked_flags:
        if text.strip() == flag:
            return flag
        for tok in tokens:
            if tok == flag or tok.startswith(f"{flag}="):
                return flag
            if (
                len(flag) >= 2
                and flag.startswith("-")
                and not flag.startswith("--")
                and flag[1:].isalpha()
                and tok.startswith("-")
                and not tok.startswith("--")
            ):
                if tok[1:].isalpha() and set(flag[1:]).issubset(set(tok[1:])):
                    return flag
                if len(flag) == 2 and (
                    tok.startswith(f"{flag}/")
                    or (len(tok) > 2 and tok[1] == flag[1] and not tok[2].isalpha())
                ):
                    return flag
    return None


def _is_field_match(key: str, exact_names: frozenset[str], suffixes: tuple[str, ...]) -> bool:
    lower = key.lower()
    return lower in exact_names or lower.endswith(suffixes)


def _validate_prefix_constraint(
    arguments: dict[str, Any],
    config: dict[str, list[str]] | list[str],
    validator: Any,
    exact_names: frozenset[str],
    suffixes: tuple[str, ...],
    value_predicate: Any = None,
) -> str | None:
    """Validate path/repo/url prefix constraints (dict[field, prefixes] or list[prefixes])."""
    if isinstance(config, dict):
        for field, prefixes in config.items():
            if field not in arguments:
                continue
            val = arguments[field]
            values = val if isinstance(val, list) else [val]
            for item in values:
                err = validator(item, prefixes)
                if err:
                    return f"Field '{field}': {err}"
        return None

    prefixes = config
    for key, val in _iter_key_values(arguments):
        key_matches = _is_field_match(key, exact_names, suffixes)
        items = val if isinstance(val, list) else [val]
        for item in items:
            if key_matches or (value_predicate is not None and value_predicate(item)):
                err = validator(item, prefixes)
                if err:
                    return f"Field '{key}': {err}"
    return None


def check_argument_constraints(
    arguments: dict[str, Any],
    constraints: ArgumentConstraints,
) -> str | None:
    """Evaluate all argument constraints. Returns None if allowed, or failure reason."""
    if constraints.allowed_fields is not None:
        allowed_set = set(constraints.allowed_fields)
        for key in arguments:
            if key not in allowed_set:
                return f"Argument '{key}' is not in allowed_fields"

    if constraints.blocked_fields:
        blocked_set = {f.strip().lower() for f in constraints.blocked_fields}
        for key in _iter_dict_keys(arguments):
            if key.strip().lower() in blocked_set:
                return f"Blocked field '{key}' is not allowed"

    if constraints.blocked_flags:
        for text in _iter_strings(arguments):
            matched_flag = _flag_matches(text, constraints.blocked_flags)
            if matched_flag:
                return f"Blocked CLI flag '{matched_flag}' detected"

    if constraints.readonly_sql_fields:
        sql_fields = set(constraints.readonly_sql_fields)
        for key, val in _iter_key_values(arguments):
            if key in sql_fields:
                err = validate_readonly_sql(val)
                if err:
                    return f"Field '{key}': {err}"

    if constraints.allowed_path_prefixes is not None:
        err = _validate_prefix_constraint(
            arguments,
            constraints.allowed_path_prefixes,
            validate_path_prefixes,
            _PATH_FIELD_NAMES,
            _PATH_FIELD_SUFFIXES,
        )
        if err:
            return err

    if constraints.allowed_repo_prefixes is not None:
        err = _validate_prefix_constraint(
            arguments,
            constraints.allowed_repo_prefixes,
            validate_repo_prefixes,
            _REPO_FIELD_NAMES,
            _REPO_FIELD_SUFFIXES,
        )
        if err:
            return err

    if constraints.allowed_url_prefixes is not None:
        err = _validate_prefix_constraint(
            arguments,
            constraints.allowed_url_prefixes,
            validate_url_prefixes,
            _URL_FIELD_NAMES,
            _URL_FIELD_SUFFIXES,
            value_predicate=lambda item: isinstance(item, str) and "://" in item,
        )
        if err:
            return err

    if constraints.blocked_patterns:
        compiled = [re.compile(pat) for pat in constraints.blocked_patterns]
        for text in _iter_strings(arguments):
            for pat in compiled:
                if pat.search(text):
                    return f"Argument value matched blocked pattern '{pat.pattern}'"

    for field, allowed_vals in constraints.allowed_values.items():
        if field not in arguments:
            continue
        val = arguments[field]
        items = val if isinstance(val, list) else [val]
        for item in items:
            if not any(item == allowed and type(item) is type(allowed) for allowed in allowed_vals):
                return f"Field '{field}' value {item!r} is not in allowed_values {allowed_vals}"

    return None


class PolicyEngine:
    """Capability policy evaluator enforcing fail-closed defaults and argument guards."""

    def __init__(self, policy: PolicyConfig) -> None:
        self.policy = policy

    @classmethod
    def from_yaml(cls, path: str | Path) -> PolicyEngine:
        """Load a PolicyConfig from a YAML file with ${ENV_VAR:-default} expansion."""
        raw_text = Path(path).read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_text) or {}
        expanded = expand_env_vars(raw_data)
        config = PolicyConfig.model_validate(expanded)
        return cls(config)

    @staticmethod
    def _rule_matches(rule: ToolRule, agent_id: str, server_id: str, tool_name: str) -> bool:
        agent_ok = rule.agent_id == "*" or rule.agent_id == agent_id
        server_ok = rule.server_id == "*" or fnmatchcase(server_id, rule.server_id)
        tool_ok = rule.tool_name == "*" or fnmatchcase(tool_name, rule.tool_name)
        return agent_ok and server_ok and tool_ok

    def _resolve_credential_details(
        self, rule: ToolRule
    ) -> tuple[str | None, list[str], int | None]:
        profile = (
            self.policy.credentials.get(rule.credential_profile)
            if rule.credential_profile
            else None
        )
        scopes = list(rule.scopes) if rule.scopes else (list(profile.scopes) if profile else [])
        ttl_seconds = (
            rule.ttl_seconds
            if rule.ttl_seconds is not None
            else (profile.ttl_seconds if profile else None)
        )
        return rule.credential_profile, scopes, ttl_seconds

    def evaluate(
        self,
        agent_id: str | None,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        """Evaluate whether an agent may call tool_name on server_id with arguments."""
        args = arguments if arguments is not None else {}

        if not agent_id or agent_id not in self.policy.agents:
            return PolicyDecision(
                allowed=False,
                reason=f"Unknown or missing agent '{agent_id}'",
                agent_id=agent_id,
                server_id=server_id,
                tool_name=tool_name,
            )

        agent = self.policy.agents[agent_id]
        if not agent.enabled:
            return PolicyDecision(
                allowed=False,
                reason=f"Agent '{agent_id}' is disabled",
                agent_id=agent_id,
                server_id=server_id,
                tool_name=tool_name,
            )

        if self.policy.servers and server_id not in self.policy.servers:
            return PolicyDecision(
                allowed=False,
                reason=f"Unknown server '{server_id}'",
                agent_id=agent_id,
                server_id=server_id,
                tool_name=tool_name,
            )

        if server_id not in agent.allowed_servers and "*" not in agent.allowed_servers:
            return PolicyDecision(
                allowed=False,
                reason=f"Agent '{agent_id}' is not authorized for server '{server_id}'",
                agent_id=agent_id,
                server_id=server_id,
                tool_name=tool_name,
            )

        matching_rules = [
            rule
            for rule in self.policy.rules
            if self._rule_matches(rule, agent_id, server_id, tool_name)
        ]

        # Deny rules always override allow rules.
        for rule in matching_rules:
            if rule.effect != "deny":
                continue
            if not rule.constraints.has_any():
                return PolicyDecision(
                    allowed=False,
                    reason=f"Denied by policy rule '{rule.id}'",
                    matched_rule=rule.id,
                    agent_id=agent_id,
                    server_id=server_id,
                    tool_name=tool_name,
                )
            violation = check_argument_constraints(args, rule.constraints)
            if violation is not None:
                return PolicyDecision(
                    allowed=False,
                    reason=f"Denied by policy rule '{rule.id}': {violation}",
                    matched_rule=rule.id,
                    agent_id=agent_id,
                    server_id=server_id,
                    tool_name=tool_name,
                )

        allow_rules = [rule for rule in matching_rules if rule.effect == "allow"]
        if not allow_rules:
            return PolicyDecision(
                allowed=False,
                reason=f"No matching allow rule for '{server_id}:{tool_name}'",
                agent_id=agent_id,
                server_id=server_id,
                tool_name=tool_name,
            )

        first_failure_rule: str | None = None
        first_failure_reason: str | None = None

        for rule in allow_rules:
            violation = check_argument_constraints(args, rule.constraints)
            if violation is None:
                profile_name, scopes, ttl_seconds = self._resolve_credential_details(rule)
                return PolicyDecision(
                    allowed=True,
                    reason=f"Allowed by policy rule '{rule.id}'",
                    matched_rule=rule.id,
                    agent_id=agent_id,
                    server_id=server_id,
                    tool_name=tool_name,
                    credential_profile=profile_name,
                    scopes=scopes,
                    ttl_seconds=ttl_seconds,
                )
            if first_failure_reason is None:
                first_failure_rule = rule.id
                first_failure_reason = violation

        return PolicyDecision(
            allowed=False,
            reason=f"Argument constraint failed: {first_failure_reason}",
            matched_rule=first_failure_rule,
            agent_id=agent_id,
            server_id=server_id,
            tool_name=tool_name,
        )
