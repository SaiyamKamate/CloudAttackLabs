"""Prepare and check the IAM policy simulator validation of the AWS IAM lab (D4).

CloudAttackLab never runs these AWS commands: this script only writes them, for you to
read and run yourself, and then reads the answers you saved. Nothing here needs AWS
credentials or network access.

    # 1. Write the filled-in templates, the expected decisions and two command scripts
    #    to a private folder OUTSIDE the repository (it will hold your account id):
    python backend/scripts/aws_iam_simulation_plan.py render \\
        --account-id <12 digits> --operator-principal-arn <your role ARN> --out ~/cal-d4-sim

    # 2. Before creating anything, as an IAM user/role allowed iam:SimulateCustomPolicy:
    bash ~/cal-d4-sim/simulate-before-create.sh
    # 3. After creating the roles (docs/aws-iam-lab.md section 6), with iam:SimulatePrincipalPolicy:
    bash ~/cal-d4-sim/simulate-after-create.sh

    # 4. Compare every saved answer with the expected decision (offline):
    python backend/scripts/aws_iam_simulation_plan.py check --out ~/cal-d4-sim

The simulate-* calls are read-only: they create, change and delete nothing. The expected
decisions come from app/cloud_lab/simulation.py, which the tests evaluate against the
same templates with a local evaluator.
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.cloud_lab import policies as p  # noqa: E402
from app.cloud_lab import simulation as sim  # noqa: E402

ACCOUNT_PATTERN = re.compile(r"^\d{12}$")
# An IAM role or user ARN (an Identity Center role keeps its /aws-reserved/... path). Never an
# sts assumed-role session ARN: a trust policy naming one session breaks at the next sign-in.
PRINCIPAL_PATTERN = re.compile(r"^arn:aws:iam::\d{12}:(role|user)/[\w+=,.@/-]{1,512}$")
STAGES = ("before", "after")


def outside_repository(folder: Path) -> Path:
    folder = folder.expanduser().resolve()
    if folder == ROOT or ROOT in folder.parents:
        raise SystemExit("Refusing to write inside the repository: the files hold your account id. "
                         "Choose a private folder outside it (for example ~/cal-d4-sim).")
    return folder


def _write(path: Path, document) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")


def _context_args(case: sim.Case, account_id: str) -> list[str]:
    if not case.context:
        return []
    entries = [f"ContextKeyName={key},ContextKeyValues={value},ContextKeyType=string"
               for key, value in case.context_for(account_id).items()]
    return ["--context-entries", *entries]


def render(account_id: str, operator: str, out: Path) -> list[str]:
    if not ACCOUNT_PATTERN.match(account_id):
        raise SystemExit("--account-id must be 12 digits.")
    if not PRINCIPAL_PATTERN.match(operator) or f"::{account_id}:" not in operator:
        raise SystemExit("--operator-principal-arn must be an IAM role or user ARN (arn:aws:iam::...:role/... or "
                         ":user/...) in that account, not an assumed-role session.")
    out = outside_repository(out)
    written = []

    # The templates with the placeholders filled in (what you create in section 6).
    export = {
        "cal-d4-lab-boundary.json": p.boundary_document(account_id),
        "cal-d4-baseline.json": p.baseline_document(account_id),
        "cal-d4-lab-trust.json": p.lab_role_trust_document(account_id),
        "cal-d4-monitor-policy.json": p.monitor_role_document(account_id),
        "cal-d4-scenario-policy.json": p.scenario_role_document(account_id),
        "cal-d4-responder-policy.json": p.responder_role_document(account_id),
        "cal-d4-platform-trust.json": p.platform_role_trust_document(operator),
        "cal-d4-platform-boundary.json": p.platform_boundary_document(account_id),
        "operator-assume-policy.json": p.operator_assume_document(account_id),
    }
    for name, document in export.items():
        _write(out / "policies" / name, document)
        written.append(f"policies/{name}")

    expected, before, after = [], [], []
    for case in sim.CASES:
        identity, boundary = sim.case_documents(case, account_id)
        files = []
        for index, document in enumerate(identity):
            name = f"inputs/{case.id}-identity-{index}.json"
            _write(out / name, document)
            files.append(f"file://{name}")
        command = ["aws", "iam", "simulate-custom-policy", "--policy-input-list", *files]
        if boundary is not None:
            name = f"inputs/{case.id}-boundary.json"
            _write(out / name, boundary)
            command += ["--permissions-boundary-policy-input-list", f"file://{name}"]
        command += ["--action-names", case.action, "--resource-arns", case.resource_for(account_id),
                    *_context_args(case, account_id), "--output", "json"]
        before.append(f"{shlex.join(command)} > results/before/{case.id}.json")
        role = sim.PRINCIPALS[case.principal].role
        if role is not None:
            arn = (p.role_arn(account_id) if role == p.c.ROLE_NAME
                   else p.role_arn(account_id, role, p.PLATFORM_ROLE_PATH))
            command = ["aws", "iam", "simulate-principal-policy", "--policy-source-arn", arn,
                       "--action-names", case.action, "--resource-arns", case.resource_for(account_id),
                       *_context_args(case, account_id), "--output", "json"]
            after.append(f"{shlex.join(command)} > results/after/{case.id}.json")
        expected.append({"id": case.id, "principal": case.principal, "action": case.action,
                         "resource": case.resource, "context": case.context, "expected": case.expected,
                         "why": case.why, "after_create": role is not None})
    _write(out / "expected.json", expected)
    written.append("expected.json")
    header = ("#!/usr/bin/env bash\n"
              "# Read-only IAM policy simulator calls for the CloudAttackLab AWS IAM lab.\n"
              "# Review before running. They create, change and delete nothing.\n"
              "# Run with the AWS profile of an administrator of the sandbox account.\n"
              "set -euo pipefail\ncd \"$(dirname \"$0\")\"\n")
    for stage, lines in (("before", before), ("after", after)):
        script = out / f"simulate-{stage}-create.sh"
        script.write_text(header + f"mkdir -p results/{stage}\n" + "\n".join(lines) + "\n",
                          encoding="utf-8", newline="\n")
        written.append(script.name)
    return written


def check(out: Path) -> tuple[list[str], list[str], list[str]]:
    """(passed, failed, missing) case ids; a stage whose folder does not exist is skipped."""
    out = out.expanduser().resolve()
    passed, failed, missing = [], [], []
    for stage in STAGES:
        folder = out / "results" / stage
        if not folder.is_dir():
            continue
        for case in sim.CASES:
            if stage == "after" and sim.PRINCIPALS[case.principal].role is None:
                continue
            label = f"{stage}:{case.id}"
            path = folder / f"{case.id}.json"
            try:
                results = json.loads(path.read_text(encoding="utf-8"))["EvaluationResults"]
                decision = results[0]["EvalDecision"]
            except FileNotFoundError:
                missing.append(label)
                continue
            except (KeyError, IndexError, ValueError):
                failed.append(f"{label}: unreadable simulator output")
                continue
            if sim.decision_matches(case, decision):
                passed.append(label)
            else:
                failed.append(f"{label}: {case.principal} {case.action} expected {case.expected}, "
                              f"simulator says {decision} ({case.why})")
    return passed, failed, missing


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("render", help="write templates, expected decisions and simulator commands")
    r.add_argument("--account-id", required=True)
    r.add_argument("--operator-principal-arn", required=True)
    r.add_argument("--out", required=True, type=Path)
    k = sub.add_parser("check", help="compare saved simulator answers with the expected decisions")
    k.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.command == "render":
        written = render(args.account_id, args.operator_principal_arn, args.out)
        print(f"wrote {len(written)} files and {len(sim.CASES)} cases; review the two simulate-*.sh scripts "
              "before running them")
        return 0
    passed, failed, missing = check(args.out)
    for line in failed:
        print("FAIL", line)
    for label in missing:
        print("MISSING", label)
    print(f"{len(passed)} passed, {len(failed)} failed, {len(missing)} missing")
    return 0 if passed and not failed and not missing else 1


if __name__ == "__main__":
    sys.exit(main())
