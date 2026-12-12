"""The AWS IAM lab's policy documents and names, fixed in code.

The JSON templates in lab/aws-iam/ are these documents with ${ACCOUNT_ID} (and, for
the role trust policies, ${OPERATOR_PRINCIPAL_ARN}) left as placeholders; a test
keeps the two identical. The user creates the roles and policies from the templates;
CloudAttackLab never creates, versions, attaches or deletes a managed policy, except
attaching and detaching the AWS-managed AWSDenyAll (the quarantine).

Where AWS enforces what, and where only this code does:
- The lab role's permissions boundary caps everything the role can do, whatever policy
  is added to it. Only the user can change the boundary: every platform role is
  explicitly denied the boundary and managed-policy actions.
- `cal-d4-baseline` is a customer-managed policy, attached to the role. iam:PutRolePolicy
  writes inline policies only, so the scenario role cannot change or replace it, and the
  responder role can detach only AWSDenyAll (an iam:PolicyARN condition).
- IAM has no condition key for an inline policy's name, so AWS cannot limit the scenario
  role's iam:PutRolePolicy to the name `cal-d4-marker`. This code never takes a policy
  name or document from outside; pre-flight refuses a role with any inline policy and
  cleanup deletes only `cal-d4-marker`. Even a differently named inline policy could not
  grant more than the boundary allows.
- The three platform roles have a permissions boundary of their own,
  `cal-d4-platform-boundary`: the union of everything any of them may do, on the lab role
  and its two policies only. A policy attached to a platform role by mistake (even
  AdministratorAccess) still cannot reach anything else, and every platform role is denied
  the actions that would remove or change a boundary.
- CloudTrail LookupEvents has no resource-level permission; the monitor may call it only
  in us-east-1 (aws:RequestedRegion), where IAM's events are kept.
- The platform roles trust only the operator's principal, and only for session names
  starting `cal-d4-` (the names BotoAwsClients uses).
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from . import constants as c

PARTITION = "aws"
POLICY_PATH = "/cal-d4/"


def role_arn(account_id: str, name: str = c.ROLE_NAME, path: str = c.ROLE_PATH) -> str:
    return f"arn:{PARTITION}:iam::{account_id}:role{path}{name}"


def policy_arn(account_id: str, name: str) -> str:
    return f"arn:{PARTITION}:iam::{account_id}:policy{POLICY_PATH}{name}"


def baseline_arn(account_id: str) -> str:
    return policy_arn(account_id, c.BASELINE_POLICY_NAME)


def boundary_arn(account_id: str) -> str:
    return policy_arn(account_id, c.BOUNDARY_POLICY_NAME)


PLATFORM_BOUNDARY_NAME = "cal-d4-platform-boundary"


def platform_boundary_arn(account_id: str) -> str:
    return policy_arn(account_id, PLATFORM_BOUNDARY_NAME)


QUARANTINE_ARN = f"arn:{PARTITION}:iam::aws:policy/{c.QUARANTINE_POLICY_NAME}"


def _doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def boundary_document(account_id: str) -> dict[str, Any]:
    """The most the lab role can ever do: four read-only calls on itself."""
    return _doc({
        "Sid": "LabRoleReadsItselfOnly",
        "Effect": "Allow",
        "Action": ["iam:GetRole", "iam:ListRoleTags", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies"],
        "Resource": role_arn(account_id),
    })


def baseline_document(account_id: str) -> dict[str, Any]:
    """The lab role's normal permissions: probe P1 (GetRole) is allowed, P2 is not."""
    return _doc({
        "Sid": "BaselineReadSelf",
        "Effect": "Allow",
        "Action": ["iam:GetRole", "iam:ListRoleTags"],
        "Resource": role_arn(account_id),
    })


def marker_document(account_id: str) -> dict[str, Any]:
    """What the scenario adds. P2 becomes allowed; the S3 grant (P3) stays outside the
    boundary, so it shows that the boundary holds."""
    return _doc(
        {
            "Sid": "MarkerReadOwnPolicies",
            "Effect": "Allow",
            "Action": ["iam:ListRolePolicies", "iam:ListAttachedRolePolicies"],
            "Resource": role_arn(account_id),
        },
        {
            "Sid": "MarkerOutsideBoundary",
            "Effect": "Allow",
            "Action": "s3:ListAllMyBuckets",
            "Resource": "*",
        },
    )


def canonical(document: dict[str, Any]) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


def document_hash(document: dict[str, Any]) -> str:
    """SHA-256 of a policy document, independent of key order and whitespace."""
    return hashlib.sha256(canonical(document).encode("utf-8")).hexdigest()


# --- platform roles (templates only; the user creates them) --------------------------
MANAGED_POLICY_ACTIONS = [
    "iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion",
    "iam:SetDefaultPolicyVersion", "iam:TagPolicy", "iam:UntagPolicy",
    "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:AttachUserPolicy", "iam:DetachUserPolicy",
    "iam:AttachGroupPolicy", "iam:DetachGroupPolicy",
]
ROLE_SHAPE_ACTIONS = [
    "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary", "iam:UpdateAssumeRolePolicy",
    "iam:CreateRole", "iam:DeleteRole", "iam:UpdateRole", "iam:TagRole", "iam:UntagRole", "iam:PassRole",
    "iam:PutUserPolicy", "iam:PutGroupPolicy",
]


def scenario_role_document(account_id: str) -> dict[str, Any]:
    """cal-d4-scenario: writes the marker on the lab role, and nothing else."""
    return _doc(
        {
            "Sid": "WriteMarkerOnLabRoleOnly",
            "Effect": "Allow",
            "Action": "iam:PutRolePolicy",
            "Resource": role_arn(account_id),
        },
        {
            "Sid": "DenyPutRolePolicyElsewhere",
            "Effect": "Deny",
            "Action": "iam:PutRolePolicy",
            "NotResource": role_arn(account_id),
        },
        {
            "Sid": "DenyManagedPolicyChanges",
            "Effect": "Deny",
            "Action": MANAGED_POLICY_ACTIONS,
            "Resource": "*",
        },
        {
            "Sid": "DenyRoleShapeChanges",
            "Effect": "Deny",
            "Action": ROLE_SHAPE_ACTIONS + ["iam:DeleteRolePolicy"],
            "Resource": "*",
        },
        {
            "Sid": "DenyEverythingElse",
            "Effect": "Deny",
            "NotAction": "iam:PutRolePolicy",
            "Resource": "*",
        },
    )


def _lab_reads(account_id: str) -> list[dict[str, Any]]:
    return [
        {
            "Sid": "ReadLabRole",
            "Effect": "Allow",
            "Action": ["iam:GetRole", "iam:ListRoleTags", "iam:ListRolePolicies", "iam:GetRolePolicy",
                       "iam:ListAttachedRolePolicies"],
            "Resource": role_arn(account_id),
        },
        {
            "Sid": "ReadLabManagedPolicies",
            "Effect": "Allow",
            "Action": ["iam:GetPolicy", "iam:GetPolicyVersion"],
            "Resource": [baseline_arn(account_id), boundary_arn(account_id)],
        },
    ]


def _cloudtrail_lookup() -> dict[str, Any]:
    # LookupEvents supports no resource ARN; the region condition keeps it to IAM's Event history.
    return {"Sid": "LookupCloudTrailEventsInUsEast1", "Effect": "Allow", "Action": "cloudtrail:LookupEvents",
            "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": c.IAM_CLOUDTRAIL_REGION}}}


def monitor_role_document(account_id: str) -> dict[str, Any]:
    """cal-d4-monitor: CloudTrail event history, read-only checks, and probing as the lab role."""
    return _doc(
        _cloudtrail_lookup(),
        *_lab_reads(account_id),
        {"Sid": "ProbeAsLabRole", "Effect": "Allow", "Action": "sts:AssumeRole", "Resource": role_arn(account_id)},
        {"Sid": "DenyManagedPolicyChanges", "Effect": "Deny", "Action": MANAGED_POLICY_ACTIONS, "Resource": "*"},
        {"Sid": "DenyRoleShapeChanges", "Effect": "Deny",
         "Action": ROLE_SHAPE_ACTIONS + ["iam:PutRolePolicy", "iam:DeleteRolePolicy"], "Resource": "*"},
    )


def responder_role_document(account_id: str) -> dict[str, Any]:
    """cal-d4-responder: attach/detach AWSDenyAll only, delete the marker, read the lab role."""
    return _doc(
        {
            "Sid": "QuarantineWithAwsDenyAllOnly",
            "Effect": "Allow",
            "Action": ["iam:AttachRolePolicy", "iam:DetachRolePolicy"],
            "Resource": role_arn(account_id),
            "Condition": {"ArnEquals": {"iam:PolicyARN": QUARANTINE_ARN}},
        },
        {
            "Sid": "DeleteInlinePolicyOnLabRole",
            "Effect": "Allow",
            "Action": "iam:DeleteRolePolicy",
            "Resource": role_arn(account_id),
        },
        *_lab_reads(account_id),
        {
            "Sid": "DenyOtherManagedPolicyChanges",
            "Effect": "Deny",
            "Action": [a for a in MANAGED_POLICY_ACTIONS if a not in ("iam:AttachRolePolicy", "iam:DetachRolePolicy")],
            "Resource": "*",
        },
        {
            "Sid": "DenyAttachOrDetachOfAnyOtherPolicy",
            "Effect": "Deny",
            "Action": ["iam:AttachRolePolicy", "iam:DetachRolePolicy"],
            "Resource": "*",
            "Condition": {"ArnNotEquals": {"iam:PolicyARN": QUARANTINE_ARN}},
        },
        {"Sid": "DenyRoleShapeChanges", "Effect": "Deny",
         "Action": ROLE_SHAPE_ACTIONS + ["iam:PutRolePolicy"], "Resource": "*"},
    )


PLATFORM_ROLES = ("cal-d4-monitor", "cal-d4-scenario", "cal-d4-responder")
PLATFORM_ROLE_PATH = "/cal-d4/"


def platform_boundary_document(account_id: str) -> dict[str, Any]:
    """Permissions boundary of cal-d4-monitor, cal-d4-scenario and cal-d4-responder: the most
    any of them can ever do, whatever identity policy they hold. Each role's own policy then
    narrows it further (the scenario cannot detach, the responder cannot put a policy, ...)."""
    return _doc(
        _cloudtrail_lookup(),
        *_lab_reads(account_id),
        {"Sid": "ProbeAsLabRole", "Effect": "Allow", "Action": "sts:AssumeRole", "Resource": role_arn(account_id)},
        {"Sid": "InlinePolicyOnLabRole", "Effect": "Allow", "Action": ["iam:PutRolePolicy", "iam:DeleteRolePolicy"],
         "Resource": role_arn(account_id)},
        {"Sid": "AwsDenyAllOnLabRoleOnly", "Effect": "Allow",
         "Action": ["iam:AttachRolePolicy", "iam:DetachRolePolicy"], "Resource": role_arn(account_id),
         "Condition": {"ArnEquals": {"iam:PolicyARN": QUARANTINE_ARN}}},
    )


def lab_role_trust_document(account_id: str) -> dict[str, Any]:
    """Only the monitor role may assume the lab role, and only with a probe session name."""
    return _doc({
        "Sid": "MonitorProbesOnly",
        "Effect": "Allow",
        "Principal": {"AWS": role_arn(account_id, "cal-d4-monitor", PLATFORM_ROLE_PATH)},
        "Action": "sts:AssumeRole",
        "Condition": {"StringLike": {"sts:RoleSessionName": "cal-d4-probe-*"}},
    })


def platform_role_trust_document(operator_principal_arn: str) -> dict[str, Any]:
    """The three platform roles trust only the operator's own principal (e.g. an SSO role),
    and only for the session names the platform uses (cal-d4-<role>-<random>)."""
    return _doc({
        "Sid": "OperatorPrincipalOnly",
        "Effect": "Allow",
        "Principal": {"AWS": operator_principal_arn},
        "Action": "sts:AssumeRole",
        "Condition": {"StringLike": {"sts:RoleSessionName": "cal-d4-*"}},
    })


def operator_assume_document(account_id: str) -> dict[str, Any]:
    """For the operator's own principal: assume the three platform roles, nothing else here."""
    return _doc({
        "Sid": "AssumeCloudAttackLabRoles",
        "Effect": "Allow",
        "Action": "sts:AssumeRole",
        "Resource": [role_arn(account_id, name, PLATFORM_ROLE_PATH) for name in PLATFORM_ROLES],
    })
