from __future__ import annotations

import fnmatch
import hashlib
import re
from pathlib import Path


SENSITIVE_PATTERNS = [
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
    "service-account*.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
]

SECRET_PATTERNS = {
    "generic_api_key": re.compile(r"(?i)(api[_-]?key|token|secret)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{20,}"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
}

COMMAND_RISKS = [
    (re.compile(r"curl\s+[^|]+\|\s*(sh|bash)"), "remote_script_execution"),
    (re.compile(r"wget\s+[^|]+\|\s*(sh|bash)"), "remote_script_execution"),
    (re.compile(r"rm\s+-rf\s+(/|\$HOME|~)"), "destructive_delete"),
    (re.compile(r"chmod\s+777"), "unsafe_permissions"),
    (re.compile(r"sudo\s+"), "privileged_command"),
]


def path_hash(path: str) -> str:
    return "sha256:" + hashlib.sha256(path.encode("utf-8")).hexdigest()


def redact_path(path: str, *, store_absolute_paths: bool = False) -> str:
    candidate = Path(path)
    if candidate.is_absolute() and not store_absolute_paths:
        return candidate.name
    return path


def is_sensitive_path(path: str) -> bool:
    name = Path(path).name
    return any(fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(path, pattern) for pattern in SENSITIVE_PATTERNS)


def classify_command(command: str) -> list[str]:
    return [category for pattern, category in COMMAND_RISKS if pattern.search(command)]


def redact_command(command: str) -> str:
    redacted = re.sub(r"https?://\S+", "<url>", command)
    redacted = re.sub(r"(?i)(token|api[_-]?key|secret)=\S+", r"\1=<redacted>", redacted)
    return redacted


def command_hash(command: str) -> str:
    return "sha256:" + hashlib.sha256(command.encode("utf-8")).hexdigest()


def scan_text_for_secrets(text: str) -> list[str]:
    return [name for name, pattern in SECRET_PATTERNS.items() if pattern.search(text)]
