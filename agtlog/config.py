from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


RETENTION_CHOICES = {
    "1": ("1_day", "1 day"),
    "2": ("1_week", "1 week"),
    "3": ("1_month", "1 month"),
    "4": ("1_year", "1 year"),
    "5": ("10_years", "10 years"),
    "6": ("forever", "forever"),
}

EMAIL_FREQUENCIES = {
    "1": "hourly",
    "2": "daily",
    "3": "weekly",
    "4": "monthly",
}


@dataclass(frozen=True)
class AgtlogConfig:
    retention: str = "1_month"
    email_enabled: bool = False
    email: str | None = None
    email_frequency: str | None = None
    telemetry_enabled: bool = False
    detail_level: str = "redacted_detailed"


DEFAULT_CONFIG_TEXT = """project:
  name: auto
  hash_project_path: true

agent:
  first_supported_agent: claude-code

mode:
  enforcement: report_only
  block_commands: false
  interrupt_claude: false

logging:
  local_only: true
  detail_level: "redacted_detailed"
  store_raw_commands: false
  store_redacted_commands: true
  store_command_hashes: true
  store_file_contents: false
  store_absolute_paths: false
  store_prompts: false
  store_responses: false
  store_secret_values: false

retention:
  local_logs: "1_month"
  delete_expired_logs_automatically: true

reports:
  markdown: true
  json: true
  local_report_enabled: true
  show_cost_estimate: true
  show_token_estimate: true
  show_sensitive_context_findings: true

email_reports:
  enabled: false
  email: null
  frequency: null
  send_aggregate_metadata_to_server: false

telemetry:
  anonymous_usage_trends:
    enabled: false
    send_code: false
    send_commands: false
    send_terminal_output: false
    send_file_contents: false
    send_absolute_paths: false
    send_environment_variables: false
    send_prompts: false
    send_responses: false
    send_aggregate_counts_only: true

sensitive_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "id_rsa"
  - "id_ed25519"
  - "credentials.json"
  - "service-account*.json"
  - ".npmrc"
  - ".pypirc"
  - ".netrc"

watch_files:
  - "CLAUDE.md"
  - ".claude/settings.json"
  - ".claude/settings.local.json"
  - ".claude/rules/*.md"
  - "package.json"
  - "pyproject.toml"
  - "requirements.txt"
  - "Dockerfile"
  - "docker-compose.yml"
  - ".github/workflows/*.yml"
"""


def write_default_config(path: Path) -> None:
    path.write_text(DEFAULT_CONFIG_TEXT, encoding="utf-8")


def load_config(root: Path) -> AgtlogConfig:
    path = root / ".agtlog" / "config.yml"
    if not path.exists():
        return AgtlogConfig()
    text = path.read_text(encoding="utf-8")
    return AgtlogConfig(
        retention=_extract_quoted(text, "local_logs", "1_month"),
        email_enabled=_extract_bool(text, "email_reports", "enabled", False),
        email=_extract_nullable(text, "email"),
        email_frequency=_extract_nullable(text, "frequency"),
        telemetry_enabled=_extract_nested_bool(
            text, "anonymous_usage_trends", "enabled", False
        ),
        detail_level=_extract_quoted(text, "detail_level", "redacted_detailed"),
    )


def set_config_value(config_path: Path, key: str, value: str | bool | None) -> None:
    text = config_path.read_text(encoding="utf-8")
    replacement = _format_yaml_value(value)
    lines = []
    changed = False
    for line in text.splitlines():
        if line.lstrip().startswith(f"{key}:"):
            indent = line[: len(line) - len(line.lstrip())]
            lines.append(f"{indent}{key}: {replacement}")
            changed = True
        else:
            lines.append(line)
    if not changed:
        lines.append(f"{key}: {replacement}")
    config_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def set_section_value(
    config_path: Path, section: str, key: str, value: str | bool | None
) -> None:
    text = config_path.read_text(encoding="utf-8")
    replacement = _format_yaml_value(value)
    lines = text.splitlines()
    output = []
    in_section = False
    changed = False
    for line in lines:
        if line.startswith(f"{section}:"):
            in_section = True
            output.append(line)
            continue
        if in_section and line and not line.startswith(" "):
            if not changed:
                output.append(f"  {key}: {replacement}")
                changed = True
            in_section = False
        if in_section and line.strip().startswith(f"{key}:"):
            indent = line[: len(line) - len(line.lstrip())]
            output.append(f"{indent}{key}: {replacement}")
            changed = True
            continue
        output.append(line)
    if in_section and not changed:
        output.append(f"  {key}: {replacement}")
    config_path.write_text("\n".join(output) + "\n", encoding="utf-8")


def set_nested_section_value(
    config_path: Path,
    parent: str,
    section: str,
    key: str,
    value: str | bool | None,
) -> None:
    text = config_path.read_text(encoding="utf-8")
    replacement = _format_yaml_value(value)
    lines = text.splitlines()
    output = []
    in_parent = False
    in_section = False
    changed = False
    for line in lines:
        if line.startswith(f"{parent}:"):
            in_parent = True
            output.append(line)
            continue
        if in_parent and line.startswith(f"  {section}:"):
            in_section = True
            output.append(line)
            continue
        if in_section and line and not line.startswith("    "):
            if not changed:
                output.append(f"    {key}: {replacement}")
                changed = True
            in_section = False
        if in_section and line.strip().startswith(f"{key}:"):
            indent = line[: len(line) - len(line.lstrip())]
            output.append(f"{indent}{key}: {replacement}")
            changed = True
            continue
        output.append(line)
    if in_section and not changed:
        output.append(f"    {key}: {replacement}")
    config_path.write_text("\n".join(output) + "\n", encoding="utf-8")


def _format_yaml_value(value: str | bool | None) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return f'"{value}"'


def _extract_quoted(text: str, key: str, default: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(f"{key}:"):
            return stripped.split(":", 1)[1].strip().strip('"') or default
    return default


def _extract_nullable(text: str, key: str) -> str | None:
    value = _extract_quoted(text, key, "null")
    return None if value in {"null", ""} else value


def _extract_bool(text: str, section: str, key: str, default: bool) -> bool:
    in_section = False
    for line in text.splitlines():
        if line.startswith(f"{section}:"):
            in_section = True
            continue
        if in_section and line and not line.startswith(" "):
            return default
        if in_section and line.strip().startswith(f"{key}:"):
            return line.split(":", 1)[1].strip().lower() == "true"
    return default


def _extract_nested_bool(text: str, section: str, key: str, default: bool) -> bool:
    in_section = False
    for line in text.splitlines():
        if line.strip() == f"{section}:":
            in_section = True
            continue
        if in_section and line and not line.startswith("    "):
            return default
        if in_section and line.strip().startswith(f"{key}:"):
            return line.split(":", 1)[1].strip().lower() == "true"
    return default
