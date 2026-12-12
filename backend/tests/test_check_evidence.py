"""tools/check_evidence.py: the redaction check run on demonstration evidence before it is committed.

Every value below is made up (12-digit numbers, AWS's documented example key, documentation-style
addresses), or generated at run time.
"""
import base64
import io
import json
import random
import secrets
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import check_evidence as ce  # noqa: E402

EVIDENCE = sorted((ROOT / "docs" / "demos" / "evidence").glob("*.json"))
RUNBOOKS = sorted((ROOT / "docs" / "demos").glob("*.md"))


def rules(text):
    return {rule for rule, _ in ce.scan_text(text)}


@pytest.mark.parametrize("path", EVIDENCE + RUNBOOKS, ids=lambda p: p.name)
def test_the_committed_evidence_and_runbooks_are_clean(path):
    assert ce.check_file(path) == []


def test_there_is_committed_evidence_to_check():
    assert len(EVIDENCE) >= 3


@pytest.mark.parametrize(
    "text, rule",
    [
        ("account 123456789012 in us-east-1", "aws_account_id"),
        ("arn:aws:iam::123456789012:role/cal-shopcloud-ec2-role", "aws_arn"),
        ("instance i-0123456789abcdef0 is running", "aws_resource_id"),
        ("old style i-0123abcd", "aws_resource_id"),
        ("group sg-0123456789abcdef0", "aws_resource_id"),
        ("subnet-0123456789abcdef0 vpc-0123abcd ami-0123456789abcdef0 vol-0123456789abcdef0", "aws_resource_id"),
        ("ec2-54-12-34-56.compute-1.amazonaws.com", "aws_hostname"),
        ("ip-172-31-5-10.ec2.internal", "aws_hostname"),
        ("ip-172-31-5-10.eu-west-1.compute.internal", "aws_hostname"),
        ("key AKIAIOSFODNN7EXAMPLE", "aws_access_key"),
        ("connected from 54.12.34.56", "public_ip"),
        ("Authorization: Bearer abcdefghijkl", "bearer_token"),
    ],
)
def test_each_rule_finds_what_it_is_for(text, rule):
    assert rule in rules(text)


def test_a_generated_secret_is_found_by_its_entropy():
    # Same format as secrets.token_urlsafe(32), from a fixed seed so the test cannot flake. (About one
    # random token in tens of thousands escapes this rule; --secrets-stdin and the manual review remain.)
    rng = random.Random(20261206)
    for _ in range(500):
        token = base64.urlsafe_b64encode(rng.randbytes(32)).rstrip(b"=").decode()
        assert "high_entropy" in rules(f"LAB_CONTROL_TOKEN={token}")
        assert "high_entropy" in rules(f"key: {token}")


@pytest.mark.parametrize(
    "text",
    [
        "run 6052ae7f-0b57-4a9b-a251-9dd582545ce1 and request 123456789012-free text",
        "request_id e2622ed7-7198-469b-806d-123456789012",               # a UUID ending in 12 digits
        "fingerprint " + "0123456789abcdef" * 4,                          # SHA-256 hex
        "2026-12-02T16:31:48.867Z 1764693108867",                         # ISO time, epoch milliseconds
        "172.22.0.1 127.0.0.2 10.0.0.5 192.168.1.1 169.254.169.123 0.0.0.0/0",
        "app_version 1.2.0, port 8090, http://127.0.0.2:8090",
        "docs/demos/evidence/demo1-authentication-abuse-20261202T163148Z.json",
        "docs/architecture/PHASE0_AUDIT_AND_ROADMAP.md",
        "integration:shopcloud:e2622ed7-7198-469b-806d-933445398f44",
        "temporary_rate_limit suspend_test_account login_refused_account_disabled",
    ],
)
def test_ordinary_evidence_content_is_not_reported(text):
    assert rules(text) == set()


def test_sensitive_json_fields_are_reported_and_placeholders_are_not():
    data = {
        "csrf_token": "abc123",
        "headers": {"X-CAL-Signature": "deadbeef", "Authorization": "Bearer abcdefghijkl"},
        "session": {"cookie": "cal_session=xyz"},
        "check": {"password": "deliberately wrong (never a real one)"},
        "authorization_id": "6052ae7f-0b57-4a9b-a251-9dd582545ce1",
        "resource_key": "shopcloud:lab:rate_limit",
        "sessions_revoked": 4,
        "account": 123456789012,
        "empty_token": "",
    }
    found = {(path, rule) for path, rule, _ in ce.scan_json_fields(data)}
    assert found == {
        ("$.csrf_token", "sensitive_field"),
        ("$.headers.X-CAL-Signature", "sensitive_field"),
        ("$.headers.Authorization", "sensitive_field"),
        ("$.session.cookie", "sensitive_field"),
        ("$.account", "aws_account_id"),
    }


def test_findings_never_print_the_value(tmp_path):
    secret = secrets.token_urlsafe(32)
    path = tmp_path / "evidence.json"
    path.write_text(json.dumps({"token": secret, "note": f"value {secret}"}), encoding="utf-8")
    findings = ce.check_file(path)
    assert {f.rule for f in findings} == {"sensitive_field", "high_entropy"}
    assert all(secret not in str(f) for f in findings)
    assert all(len(f.excerpt) < 25 for f in findings)


def test_known_secrets_from_stdin_are_matched_by_name_only(tmp_path, monkeypatch, capsys):
    key, token = "short-but-exact-1", "a" * 9
    clean = tmp_path / "clean.json"
    clean.write_text(json.dumps({"status": "verified"}), encoding="utf-8")
    leaked = tmp_path / "leaked.md"
    leaked.write_text(f"pasted by mistake: {key}\nand {token}\n", encoding="utf-8")
    env = f"# shopcloud/.env\nINTEGRATION_KEY={key}\nLAB_CONTROL_TOKEN={token}\nINTEGRATION_INSTANCE_ID=x\n"

    monkeypatch.setattr(sys, "stdin", io.StringIO(env))
    assert ce.main(["--secrets-stdin", str(clean), str(leaked)]) == 1
    out = capsys.readouterr().out
    assert "known_secret: the value of INTEGRATION_KEY" in out
    assert "known_secret: the value of LAB_CONTROL_TOKEN" in out
    assert key not in out and token not in out
    assert "against 2 known secret(s)" in out

    monkeypatch.setattr(sys, "stdin", io.StringIO(env))
    assert ce.main(["--secrets-stdin", str(clean)]) == 0


def test_an_empty_secrets_input_is_an_error_not_a_pass(tmp_path, monkeypatch):
    path = tmp_path / "e.json"
    path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert ce.main(["--secrets-stdin", str(path)]) == 2


def test_invalid_json_is_reported(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    assert [f.rule for f in ce.check_file(path)] == ["invalid_json"]


def test_a_missing_file_is_an_error(tmp_path):
    assert ce.main([str(tmp_path / "missing.json")]) == 2
