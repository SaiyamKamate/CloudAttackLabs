"""The expected IAM decisions of the AWS IAM lab, for the IAM policy simulator.

One fixed list of cases (principal, action, resource, context, expected decision). It is
used three ways, none of which calls AWS from CloudAttackLab:
- the tests evaluate every case against the templates with a local evaluator
  (tests/iam_eval.py), so the templates and this list cannot drift apart;
- backend/scripts/aws_iam_simulation_plan.py writes, for the user to read and run by hand,
  one read-only `aws iam simulate-custom-policy` command per case (before any IAM resource
  exists: the documents are passed inline) and one `aws iam simulate-principal-policy`
  command per platform-role case (after the user has created the roles);
- the same script then compares the saved simulator answers with this list, offline.

The simulator evaluates identity policies, permissions boundaries and the context keys
given; it does not evaluate SCPs, resource policies or trust policies (sts:AssumeRole is
decided by the target role's trust policy too). Trust policies are checked separately
(section 6 of docs/aws-iam-lab.md and test_cloud_lab_iam.py).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from . import constants as c
from . import policies as p

ALLOWED = "allowed"
DENIED = "denied"          # explicitDeny or implicitDeny: either is a pass for a DENIED case

AWS_DENY_ALL = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
ADMINISTRATOR_ACCESS = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


@dataclass(frozen=True)
class Principal:
    """A principal as the simulator sees it: identity policies and an optional boundary."""

    name: str                       # e.g. cal-d4-responder, or cal-d4-lab (marker state)
    role: Optional[str]             # the IAM role to simulate after creation; None: custom only
    identity: Callable[[str], list[dict[str, Any]]]
    boundary: Optional[Callable[[str], dict[str, Any]]] = None


@dataclass(frozen=True)
class Case:
    id: str
    principal: str
    action: str
    resource: str                   # may hold {account}
    expected: str
    why: str
    context: dict[str, str] = field(default_factory=dict)

    def resource_for(self, account_id: str) -> str:
        return self.resource.format(account=account_id)

    def context_for(self, account_id: str) -> dict[str, str]:
        return {key: value.format(account=account_id) for key, value in self.context.items()}


def _platform(name: str, document: Callable[[str], dict]) -> Principal:
    return Principal(name, name, lambda a: [document(a)], p.platform_boundary_document)


PRINCIPALS: dict[str, Principal] = {
    principal.name: principal for principal in (
        _platform("cal-d4-monitor", p.monitor_role_document),
        _platform("cal-d4-scenario", p.scenario_role_document),
        _platform("cal-d4-responder", p.responder_role_document),
        # A platform role that was given AdministratorAccess by mistake: the boundary still holds.
        Principal("cal-d4-responder+AdministratorAccess", None,
                  lambda a: [p.responder_role_document(a), ADMINISTRATOR_ACCESS], p.platform_boundary_document),
        # The lab role in each experiment state.
        Principal("cal-d4-lab (baseline)", c.ROLE_NAME, lambda a: [p.baseline_document(a)], p.boundary_document),
        Principal("cal-d4-lab (marker)", None, lambda a: [p.baseline_document(a), p.marker_document(a)],
                  p.boundary_document),
        Principal("cal-d4-lab (quarantined)", None,
                  lambda a: [p.baseline_document(a), p.marker_document(a), AWS_DENY_ALL], p.boundary_document),
    )
}

LAB = "arn:aws:iam::{account}:role/cal-d4/cal-d4-lab"
OTHER_ROLE = "arn:aws:iam::{account}:role/cal-d4-not-the-lab"
BASELINE = "arn:aws:iam::{account}:policy/cal-d4/cal-d4-baseline"
BOUNDARY = "arn:aws:iam::{account}:policy/cal-d4/cal-d4-lab-boundary"
PLATFORM_BOUNDARY = "arn:aws:iam::{account}:policy/cal-d4/cal-d4-platform-boundary"
MONITOR_ROLE = "arn:aws:iam::{account}:role/cal-d4/cal-d4-monitor"
DENY_ALL = {"iam:PolicyARN": p.QUARANTINE_ARN}
ADMIN = {"iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess"}
BASELINE_ARN = {"iam:PolicyARN": BASELINE}
US_EAST_1 = {"aws:RequestedRegion": c.IAM_CLOUDTRAIL_REGION}
OTHER_REGION = {"aws:RequestedRegion": "eu-west-1"}


def _cases() -> list[Case]:
    out: list[Case] = []

    def add(principal: str, action: str, resource: str, expected: str, why: str,
            context: Optional[dict[str, str]] = None) -> None:
        number = sum(1 for case in out if case.principal == principal) + 1
        slug = principal.replace(" ", "").replace("(", "-").replace(")", "").replace("+", "-")
        out.append(Case(f"{slug}-{number:02d}", principal, action, resource, expected, why, context or {}))

    m = "cal-d4-monitor"
    add(m, "cloudtrail:LookupEvents", "*", ALLOWED, "reads IAM's CloudTrail events", US_EAST_1)
    add(m, "cloudtrail:LookupEvents", "*", DENIED, "only in us-east-1", OTHER_REGION)
    for action in ("iam:GetRole", "iam:ListRoleTags", "iam:ListRolePolicies", "iam:GetRolePolicy",
                   "iam:ListAttachedRolePolicies"):
        add(m, action, LAB, ALLOWED, "reads the lab role")
    add(m, "iam:GetRole", OTHER_ROLE, DENIED, "no other role")
    add(m, "iam:GetPolicyVersion", BASELINE, ALLOWED, "reads the baseline document")
    add(m, "iam:GetPolicyVersion", BOUNDARY, ALLOWED, "reads the boundary document")
    add(m, "sts:AssumeRole", LAB, ALLOWED, "probes as the lab role (its trust policy decides too)")
    add(m, "sts:AssumeRole", OTHER_ROLE, DENIED, "assumes nothing else")
    add(m, "iam:PutRolePolicy", LAB, DENIED, "never writes")
    add(m, "iam:DeleteRolePolicy", LAB, DENIED, "never writes")
    add(m, "iam:AttachRolePolicy", LAB, DENIED, "never quarantines", DENY_ALL)
    add(m, "iam:CreatePolicyVersion", BASELINE, DENIED, "never changes the baseline")

    s = "cal-d4-scenario"
    add(s, "iam:PutRolePolicy", LAB, ALLOWED, "writes the marker on the lab role")
    add(s, "iam:PutRolePolicy", OTHER_ROLE, DENIED, "on no other role")
    add(s, "iam:PutRolePolicy", MONITOR_ROLE, DENIED, "not on a platform role")
    add(s, "iam:DeleteRolePolicy", LAB, DENIED, "cannot remove policies")
    add(s, "iam:AttachRolePolicy", LAB, DENIED, "cannot attach AdministratorAccess", ADMIN)
    add(s, "iam:DetachRolePolicy", LAB, DENIED, "cannot detach the baseline", BASELINE_ARN)
    add(s, "iam:CreatePolicyVersion", BASELINE, DENIED, "cannot rewrite the baseline")
    add(s, "iam:SetDefaultPolicyVersion", BASELINE, DENIED, "cannot switch the baseline's version")
    add(s, "iam:PutRolePermissionsBoundary", LAB, DENIED, "cannot change the lab boundary")
    add(s, "iam:DeleteRolePermissionsBoundary", LAB, DENIED, "cannot remove the lab boundary")
    add(s, "iam:UpdateAssumeRolePolicy", LAB, DENIED, "cannot change who may assume the lab role")
    add(s, "iam:GetRole", LAB, DENIED, "does not even read")
    add(s, "sts:AssumeRole", LAB, DENIED, "cannot become the lab role")
    add(s, "iam:CreateUser", "*", DENIED, "nothing else")

    r = "cal-d4-responder"
    add(r, "iam:AttachRolePolicy", LAB, ALLOWED, "attaches AWSDenyAll to the lab role", DENY_ALL)
    add(r, "iam:DetachRolePolicy", LAB, ALLOWED, "detaches AWSDenyAll from the lab role", DENY_ALL)
    add(r, "iam:AttachRolePolicy", LAB, DENIED, "no other policy", ADMIN)
    add(r, "iam:DetachRolePolicy", LAB, DENIED, "never the baseline", BASELINE_ARN)
    add(r, "iam:AttachRolePolicy", OTHER_ROLE, DENIED, "no other role", DENY_ALL)
    add(r, "iam:AttachRolePolicy", MONITOR_ROLE, DENIED, "not a platform role", DENY_ALL)
    add(r, "iam:DeleteRolePolicy", LAB, ALLOWED, "removes the marker (IAM cannot limit the name)")
    add(r, "iam:DeleteRolePolicy", OTHER_ROLE, DENIED, "on no other role")
    add(r, "iam:PutRolePolicy", LAB, DENIED, "never writes an inline policy")
    add(r, "iam:GetRolePolicy", LAB, ALLOWED, "proves the marker's absence")
    add(r, "iam:CreatePolicyVersion", BASELINE, DENIED, "cannot rewrite the baseline")
    add(r, "iam:DeletePolicy", BASELINE, DENIED, "cannot delete the baseline")
    add(r, "iam:PutRolePermissionsBoundary", LAB, DENIED, "cannot change the lab boundary")
    add(r, "iam:DeleteRolePermissionsBoundary",
        "arn:aws:iam::{account}:role/cal-d4/cal-d4-responder", DENIED, "cannot remove its own boundary")
    add(r, "sts:AssumeRole", LAB, DENIED, "cannot become the lab role")

    ra = "cal-d4-responder+AdministratorAccess"
    add(ra, "iam:CreateUser", "*", DENIED, "the platform boundary caps a mistaken grant")
    add(ra, "s3:ListAllMyBuckets", "*", DENIED, "the platform boundary caps a mistaken grant")
    add(ra, "iam:AttachRolePolicy", LAB, DENIED, "still only AWSDenyAll", ADMIN)
    add(ra, "iam:DeletePolicy", PLATFORM_BOUNDARY, DENIED, "cannot delete its boundary")

    for state, p1, p2 in (("baseline", ALLOWED, DENIED), ("marker", ALLOWED, ALLOWED),
                          ("quarantined", DENIED, DENIED)):
        lab = f"cal-d4-lab ({state})"
        add(lab, "iam:GetRole", LAB, p1, "probe P1")
        add(lab, "iam:ListRolePolicies", LAB, p2, "probe P2 (the marker's permission)")
        add(lab, "s3:ListAllMyBuckets", "*", DENIED, "probe P3: outside the boundary in every state")
        add(lab, "iam:PutRolePolicy", LAB, DENIED, "the lab role never writes")
    return out


CASES: tuple[Case, ...] = tuple(_cases())


def case_documents(case: Case, account_id: str) -> tuple[list[dict[str, Any]], Optional[dict[str, Any]]]:
    principal = PRINCIPALS[case.principal]
    boundary = principal.boundary(account_id) if principal.boundary else None
    return principal.identity(account_id), boundary


def decision_matches(case: Case, decision: str) -> bool:
    """A simulator EvalDecision: allowed, explicitDeny or implicitDeny."""
    return (decision == "allowed") == (case.expected == ALLOWED)
