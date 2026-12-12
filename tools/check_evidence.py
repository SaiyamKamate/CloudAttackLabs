"""Check demonstration evidence for identifiers and secrets before it is committed.

    python tools/check_evidence.py evidence/m3/*.json docs/demos/*.md
    ssh cal-ec2 'grep -E "^(LAB_CONTROL_TOKEN|INTEGRATION_KEY)=" ~/shopcloud-deploy/.env' \
        | sed 's/^/EC2_/' | python tools/check_evidence.py --secrets-stdin evidence/m3/*.json docs/demos/*.md

Feed only secret settings, never identifiers such as INTEGRATION_INSTANCE_ID (its value appears in the
evidence by design). One value is kept per name, so give each source its own prefix (EC2_, LOCAL_, ...)
when combining several .env files. If ssh fails, the scan has no secrets to check, so it stops with
exit code 2. docs/aws-ec2-shopcloud.md section 11.2 has the full command, with local secrets as well.

Exit code 0: nothing found. Exit code 1: findings, each printed as file, line (or JSON path), rule and a
masked excerpt. A matched value is never printed in full, and --secrets-stdin values are never printed
at all (only the name of the setting they came from).

Rules:
  aws_account_id     a 12-digit number (UUIDs and long hex strings are ignored)
  aws_arn            arn:aws...:...
  aws_resource_id    i-, sg-, subnet-, vpc-, ami-, vol-, eni-, snap-, igw-, rtb-, acl- followed by 8 or 17 hex
  aws_hostname       *.compute.amazonaws.com, *.compute.internal, ip-a-b-c-d host names
  aws_access_key     AKIA/ASIA/AROA/AIDA... key and principal identifiers
  public_ip          an IPv4 address that is globally routable (loopback and private ranges are fine)
  bearer_token       "Bearer <value>"
  sensitive_field    a JSON field named like a token, cookie, csrf, secret, signature, nonce, password or
                     authorization whose value is a non-empty string (except the known placeholders)
  high_entropy       a 32+ character string that looks random (urlsafe base64 alphabet, mixed case, high
                     entropy; "/" splits candidates, so paths are not reported)
  known_secret       an exact value from --secrets-stdin (KEY=VALUE lines, values of 8+ characters)

This is a safety net, not a proof: read every file before committing it as well.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import math
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional

UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
LONG_HEX = re.compile(r"\b[0-9a-fA-F]{32,}\b")

PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_arn", re.compile(r"\barn:aws[a-z-]*:[^\s\"']*")),
    ("aws_resource_id", re.compile(
        r"\b(?:i|sg|subnet|vpc|ami|vol|eni|snap|igw|rtb|acl)-(?:[0-9a-f]{17}|[0-9a-f]{8})\b")),
    ("aws_hostname", re.compile(
        r"\b[a-z0-9.-]+\.compute(?:-\d)?\.amazonaws\.com\b|\b[a-z0-9.-]+\.compute\.internal\b"
        r"|\bip-\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}\b", re.IGNORECASE)),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")),
]
ACCOUNT_ID = re.compile(r"(?<![\d.:-])\d{12}(?![\d.:-])")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# Without "/": paths such as docs/architecture/PHASE0_AUDIT_AND_ROADMAP.md are not secrets, and the
# secrets this project generates (secrets.token_urlsafe) never contain one.
TOKENISH = re.compile(r"[A-Za-z0-9_\-+=]{32,}")

SENSITIVE_KEY = re.compile(
    r"^(?:x-)?(?:.*[_-])?(?:token|cookie|cookies|csrf|csrf_token|secret|signature|nonce|password|passwd|"
    r"authorization|api_key|apikey|integration_key|control_token|lab_token|private_key|session_token|"
    r"access_key|secret_access_key|session_cookie)$",
    re.IGNORECASE,
)
# Values that are known placeholders, not secrets (the demonstrations write the first one).
SAFE_VALUES = {"deliberately wrong (never a real one)", "[redacted]", "redacted", "***", "<redacted>"}


@dataclass(frozen=True)
class Finding:
    file: str
    where: str      # "line 12" or a JSON path
    rule: str
    excerpt: str    # masked

    def __str__(self) -> str:
        return f"{self.file}:{self.where}: {self.rule}: {self.excerpt}"


def mask(value: str) -> str:
    value = str(value)
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:4]}...({len(value)} chars)"


def entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def looks_random(token: str) -> bool:
    if UUID.fullmatch(token) or LONG_HEX.fullmatch(token):
        return False
    # A random base64/urlsafe string of 32+ characters has, on average, about 40% upper-case and 40%
    # lower-case letters; names, paths and timestamps (all lower case, or a single "T"/"Z") do not.
    upper = sum(c.isupper() for c in token)
    lower = sum(c.islower() for c in token)
    digits = sum(c.isdigit() for c in token)
    bits = entropy(token)
    # A 43-character token_urlsafe(32) has no digit about once in 1,500 draws; its entropy (about 5 bits
    # per character) still marks it, while long CamelCase words stay well below 4.6.
    return upper >= 4 and lower >= 4 and bits >= 4.2 and (digits >= 1 or bits >= 4.6)


def scan_text(text: str) -> Iterator[tuple[str, str]]:
    """(rule, matched value) for every pattern match in one piece of text."""
    for rule, pattern in PATTERNS:
        for match in pattern.finditer(text):
            yield rule, match.group(0)
    cleaned = LONG_HEX.sub(" ", UUID.sub(" ", text))
    for match in ACCOUNT_ID.finditer(cleaned):
        yield "aws_account_id", match.group(0)
    for match in IPV4.finditer(text):
        try:
            address = ipaddress.ip_address(match.group(0))
        except ValueError:
            continue
        if address.is_global:
            yield "public_ip", match.group(0)
    for match in TOKENISH.finditer(UUID.sub(" ", text)):
        if looks_random(match.group(0)):
            yield "high_entropy", match.group(0)


def _walk(value, path: str) -> Iterator[tuple[str, Optional[str], object]]:
    if isinstance(value, dict):
        for key, item in value.items():
            child = f"{path}.{key}"
            yield child, str(key), item
            yield from _walk(item, child)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk(item, f"{path}[{index}]")


def scan_json_fields(data) -> Iterator[tuple[str, str, str]]:
    """(path, rule, value) for sensitive field names and 12-digit numbers stored as JSON numbers."""
    for path, key, value in _walk(data, "$"):
        if key is not None and isinstance(value, str) and value.strip() and SENSITIVE_KEY.match(key):
            if value.strip().lower() not in SAFE_VALUES:
                yield path, "sensitive_field", value
        if isinstance(value, int) and not isinstance(value, bool) and len(str(abs(value))) == 12:
            yield path, "aws_account_id", str(value)


def read_secrets(lines: Iterable[str]) -> dict[str, str]:
    """KEY=VALUE lines (a .env file); only values of 8+ characters are kept."""
    secrets: dict[str, str] = {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip().strip("'\"")
        if len(value) >= 8:
            secrets[key.strip()] = value
    return secrets


def check_file(path: Path, secrets: Optional[dict[str, str]] = None) -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="replace")
    name = str(path)
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()

    def add(where: str, rule: str, excerpt: str) -> None:
        if (where, rule, excerpt) not in seen:
            seen.add((where, rule, excerpt))
            findings.append(Finding(name, where, rule, excerpt))

    for number, line in enumerate(text.splitlines(), start=1):
        for rule, value in scan_text(line):
            add(f"line {number}", rule, mask(value))
        for key, secret in (secrets or {}).items():
            if secret in line:
                add(f"line {number}", "known_secret", f"the value of {key}")
    if path.suffix.lower() == ".json":
        try:
            data = json.loads(text)
        except ValueError as exc:
            add("file", "invalid_json", str(exc)[:80])
        else:
            for where, rule, value in scan_json_fields(data):
                add(where, rule, mask(value))
    return findings


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--secrets-stdin", action="store_true",
                        help="read KEY=VALUE lines from stdin and report any exact occurrence (values never printed)")
    args = parser.parse_args(argv)
    secrets = read_secrets(sys.stdin) if args.secrets_stdin else None
    if args.secrets_stdin and not secrets:
        print("--secrets-stdin: no KEY=VALUE line with a value of 8+ characters was read", file=sys.stderr)
        return 2
    findings: list[Finding] = []
    for path in args.files:
        if not path.is_file():
            print(f"{path}: not a file", file=sys.stderr)
            return 2
        findings.extend(check_file(path, secrets))
    for finding in findings:
        print(finding)
    checked = f"{len(args.files)} file(s) checked"
    if secrets is not None:
        checked += f" against {len(secrets)} known secret(s)"
    print(f"{checked}: {len(findings)} finding(s)" if findings else f"{checked}: nothing found")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
