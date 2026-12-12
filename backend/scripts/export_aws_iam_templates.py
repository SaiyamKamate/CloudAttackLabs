"""Write the AWS IAM lab's policy templates in lab/aws-iam/ from app/cloud_lab/policies.py.

Run from the repo root after changing a policy:
    python backend/scripts/export_aws_iam_templates.py

The templates keep ${ACCOUNT_ID} and ${OPERATOR_PRINCIPAL_ARN} as placeholders; the
user fills them in when creating the roles and policies (docs/aws-iam-lab.md). A test
(test_cloud_lab_iam.py) fails if the files and the code differ.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.cloud_lab import policies as p  # noqa: E402

ACCOUNT = "${ACCOUNT_ID}"
OPERATOR = "${OPERATOR_PRINCIPAL_ARN}"
OUT = ROOT / "lab" / "aws-iam"


def templates() -> dict[str, dict]:
    return {
        "cal-d4-lab-boundary.json": p.boundary_document(ACCOUNT),
        "cal-d4-baseline.json": p.baseline_document(ACCOUNT),
        "cal-d4-marker.json": p.marker_document(ACCOUNT),
        "cal-d4-lab-trust.json": p.lab_role_trust_document(ACCOUNT),
        "cal-d4-monitor-policy.json": p.monitor_role_document(ACCOUNT),
        "cal-d4-scenario-policy.json": p.scenario_role_document(ACCOUNT),
        "cal-d4-responder-policy.json": p.responder_role_document(ACCOUNT),
        "cal-d4-platform-trust.json": p.platform_role_trust_document(OPERATOR),
        "cal-d4-platform-boundary.json": p.platform_boundary_document(ACCOUNT),
        "operator-assume-policy.json": p.operator_assume_document(ACCOUNT),
    }


def render(document: dict) -> str:
    return json.dumps(document, indent=2) + "\n"


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for name, document in templates().items():
        (OUT / name).write_text(render(document), encoding="utf-8", newline="\n")
        print(f"wrote {(OUT / name).relative_to(ROOT)}")
