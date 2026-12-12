"""A small IAM policy evaluator for the tests, and a fake IAM that enforces it.

It models what the AWS IAM lab relies on: identity policies, a permissions boundary,
explicit deny over allow, Action/NotAction, Resource/NotResource, `*`/`?` wildcards and
the condition operators the templates use (ArnEquals, ArnNotEquals, ArnLike, StringLike,
StringEquals). It does not model SCPs, resource policies or session policies, so it shows
the templates' intent, not a guarantee about a particular account.
"""
from __future__ import annotations

import fnmatch
import json
from typing import Any, Iterable, Optional


def _list(value: Any) -> list:
    return value if isinstance(value, list) else [value]


def _match(pattern: str, value: str, case_insensitive: bool = False) -> bool:
    if case_insensitive:
        pattern, value = pattern.lower(), value.lower()
    return fnmatch.fnmatchcase(value, pattern.replace("[", "[[]"))


def _action_matches(statement: dict, action: str) -> bool:
    if "Action" in statement:
        return any(_match(a, action, True) for a in _list(statement["Action"]))
    return not any(_match(a, action, True) for a in _list(statement["NotAction"]))


def _resource_matches(statement: dict, resource: str) -> bool:
    if "Resource" in statement:
        return any(_match(r, resource) for r in _list(statement["Resource"]))
    return not any(_match(r, resource) for r in _list(statement["NotResource"]))


OPERATORS = {
    "ArnEquals": lambda want, got: got == want,
    "ArnNotEquals": lambda want, got: got != want,
    "ArnLike": lambda want, got: _match(want, got),
    "StringEquals": lambda want, got: got == want,
    "StringLike": lambda want, got: _match(want, got),
}
NEGATED = {"ArnNotEquals"}


def _conditions_match(statement: dict, context: dict[str, str]) -> bool:
    for operator, pairs in statement.get("Condition", {}).items():
        test = OPERATORS[operator]  # KeyError: an operator this evaluator does not model
        for key, wanted in pairs.items():
            got = context.get(key)
            if got is None:
                if operator in NEGATED:
                    continue  # a missing key satisfies a negated operator
                return False
            if operator in NEGATED:
                if not all(test(w, got) for w in _list(wanted)):
                    return False
            elif not any(test(w, got) for w in _list(wanted)):
                return False
    return True


def _decide(documents: Iterable[dict], action: str, resource: str, context: dict[str, str]) -> Optional[str]:
    """'deny', 'allow' or None (no statement applies)."""
    allowed = False
    for document in documents:
        for statement in _list(document["Statement"]):
            if not (_action_matches(statement, action) and _resource_matches(statement, resource)
                    and _conditions_match(statement, context)):
                continue
            if statement["Effect"] == "Deny":
                return "deny"
            allowed = True
    return "allow" if allowed else None


def allowed(action: str, resource: str, *, identity: list[dict], boundary: Optional[dict] = None,
            context: Optional[dict[str, str]] = None) -> bool:
    """Effective permission for one principal: an identity allow, inside the boundary, no explicit deny."""
    context = context or {}
    if _decide(identity, action, resource, context) != "allow":
        return False
    if boundary is not None and _decide([boundary], action, resource, context) != "allow":
        return False
    return True


AWS_DENY_ALL = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}


class AwsError(Exception):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}")
        self.response = {"Error": {"Code": code, "Message": message}}


class FakeIam:
    """The lab role as IAM keeps it, behind boto3 method names.

    With `caller` set (a list of identity policy documents), every call is first checked
    against it, like AWS would for that principal; a refused call raises AccessDenied.
    """

    READS = {"get_role": "iam:GetRole", "list_role_tags": "iam:ListRoleTags",
             "list_role_policies": "iam:ListRolePolicies", "get_role_policy": "iam:GetRolePolicy",
             "list_attached_role_policies": "iam:ListAttachedRolePolicies", "get_policy": "iam:GetPolicy",
             "get_policy_version": "iam:GetPolicyVersion"}

    def __init__(self, account_id: str, *, caller: Optional[list[dict]] = None) -> None:
        from app.cloud_lab import constants as c
        from app.cloud_lab import policies as p

        self.c, self.p, self.account = c, p, account_id
        self.caller = caller
        self.role_exists = True
        self.path = c.ROLE_PATH
        self.tags = [{"Key": c.LAB_TAG_KEY, "Value": c.LAB_TAG_VALUE}]
        self.boundary = p.boundary_arn(account_id)
        self.inline: dict[str, dict] = {}
        self.attached: list[tuple[str, str]] = [(c.BASELINE_POLICY_NAME, p.baseline_arn(account_id))]
        self.managed: dict[str, dict] = {
            p.baseline_arn(account_id): p.baseline_document(account_id),
            p.boundary_arn(account_id): p.boundary_document(account_id),
            p.QUARANTINE_ARN: AWS_DENY_ALL,
        }
        self.calls: list[tuple[str, dict]] = []
        self.writes: list[tuple[str, dict]] = []
        self.fail_delete = False
        self.fail_detach = False
        # Fault injection for the fail-closed cleanup path:
        self.on_detach = None              # called after a successful detach (a concurrent change)
        self.fail_list_attached = 0        # the next N ListAttachedRolePolicies calls fail
        self.attach_mode = None            # "error_before" (not applied) / "error_after" (applied, then errors)
        self.attach_lag = 0                # reads that do not yet list a policy just attached
        self.detach_lag = 0                # reads that still list a policy just detached
        self._hidden: dict[str, int] = {}
        self._lingering: dict[str, list] = {}
        # IAM is eventually consistent: after a delete, this many reads still see the policy.
        self.read_lag = 0
        self._ghosts: dict[str, list] = {}   # name -> [document, reads left]

    # -- permission check for the calling principal
    def _check(self, action: str, resource: str, context: Optional[dict] = None) -> None:
        if self.caller is not None and not allowed(action, resource, identity=self.caller, context=context):
            raise AwsError("AccessDenied", f"not authorized to perform {action}")

    def _role_arn(self) -> str:
        return self.p.role_arn(self.account)

    def _role(self, name: str) -> None:
        if name != self.c.ROLE_NAME or not self.role_exists:
            raise AwsError("NoSuchEntity", "role not found")

    # -- reads
    def get_role(self, RoleName):
        self.calls.append(("get_role", {"RoleName": RoleName}))
        self._check("iam:GetRole", self._role_arn())
        self._role(RoleName)
        role = {"RoleName": RoleName, "Path": self.path}
        if self.boundary:
            role["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": self.boundary}
        return {"Role": role}

    def list_role_tags(self, RoleName):
        self._check("iam:ListRoleTags", self._role_arn())
        self._role(RoleName)
        return {"Tags": list(self.tags), "IsTruncated": False}

    def list_role_policies(self, RoleName):
        self._check("iam:ListRolePolicies", self._role_arn())
        self._role(RoleName)
        names = set(self.inline) | {n for n, g in self._ghosts.items() if g[1] > 0}
        for ghost in self._ghosts.values():
            ghost[1] -= 1
        return {"PolicyNames": sorted(names), "IsTruncated": False}

    def get_role_policy(self, RoleName, PolicyName):
        self._check("iam:GetRolePolicy", self._role_arn())
        self._role(RoleName)
        ghost = self._ghosts.get(PolicyName)
        if PolicyName not in self.inline and ghost and ghost[1] > 0:
            ghost[1] -= 1
            return {"RoleName": RoleName, "PolicyName": PolicyName, "PolicyDocument": ghost[0]}
        if PolicyName not in self.inline:
            raise AwsError("NoSuchEntity", "policy not found")
        return {"RoleName": RoleName, "PolicyName": PolicyName, "PolicyDocument": self.inline[PolicyName]}

    def list_attached_role_policies(self, RoleName):
        self._check("iam:ListAttachedRolePolicies", self._role_arn())
        self._role(RoleName)
        if self.fail_list_attached:
            self.fail_list_attached -= 1
            raise AwsError("Throttling", "rate exceeded")
        rows = [(n, a) for n, a in self.attached if self._hidden.get(a, 0) <= 0]
        rows += [(n, a) for a, (n, left) in self._lingering.items()
                 if left > 0 and all(a != b for _, b in self.attached)]
        for arn in self._hidden:
            self._hidden[arn] -= 1
        for entry in self._lingering.values():
            entry[1] -= 1
        return {"AttachedPolicies": [{"PolicyName": n, "PolicyArn": a} for n, a in rows], "IsTruncated": False}

    def get_policy(self, PolicyArn):
        self._check("iam:GetPolicy", PolicyArn)
        if PolicyArn not in self.managed:
            raise AwsError("NoSuchEntity", "policy not found")
        return {"Policy": {"PolicyName": PolicyArn.rsplit("/", 1)[-1], "DefaultVersionId": "v1"}}

    def get_policy_version(self, PolicyArn, VersionId):
        self._check("iam:GetPolicyVersion", PolicyArn)
        return {"PolicyVersion": {"Document": self.managed[PolicyArn], "VersionId": VersionId,
                                  "IsDefaultVersion": True}}

    # -- writes (IAM semantics: PutRolePolicy/DeleteRolePolicy touch inline policies only)
    def put_role_policy(self, RoleName, PolicyName, PolicyDocument):
        self.writes.append(("put_role_policy", {"PolicyName": PolicyName}))
        self._check("iam:PutRolePolicy", self._role_arn())
        self._role(RoleName)
        self.inline[PolicyName] = json.loads(PolicyDocument)
        return {}

    def delete_role_policy(self, RoleName, PolicyName):
        self.writes.append(("delete_role_policy", {"PolicyName": PolicyName}))
        self._check("iam:DeleteRolePolicy", self._role_arn())
        self._role(RoleName)
        if self.fail_delete:
            return {}  # pretends to succeed but leaves the policy (a stuck delete)
        if PolicyName not in self.inline:
            raise AwsError("NoSuchEntity", "policy not found")
        document = self.inline.pop(PolicyName)
        if self.read_lag:
            self._ghosts[PolicyName] = [document, self.read_lag]
        return {}

    def attach_role_policy(self, RoleName, PolicyArn):
        self.writes.append(("attach_role_policy", {"PolicyArn": PolicyArn}))
        self._check("iam:AttachRolePolicy", self._role_arn(), {"iam:PolicyARN": PolicyArn})
        self._role(RoleName)
        if self.attach_mode == "error_before":
            raise AwsError("ServiceFailure", "attach failed")
        if all(a != PolicyArn for _, a in self.attached):
            self.attached.append((PolicyArn.rsplit("/", 1)[-1], PolicyArn))
            self._lingering.pop(PolicyArn, None)
            if self.attach_lag:
                self._hidden[PolicyArn] = self.attach_lag
        if self.attach_mode == "error_after":
            raise AwsError("RequestTimeout", "no response")
        return {}

    def detach_role_policy(self, RoleName, PolicyArn):
        self.writes.append(("detach_role_policy", {"PolicyArn": PolicyArn}))
        self._check("iam:DetachRolePolicy", self._role_arn(), {"iam:PolicyARN": PolicyArn})
        self._role(RoleName)
        if self.fail_detach:
            raise AwsError("ServiceFailure", "detach failed")
        if all(a != PolicyArn for _, a in self.attached):
            raise AwsError("NoSuchEntity", "not attached")
        removed = [(n, a) for n, a in self.attached if a == PolicyArn]
        self.attached = [(n, a) for n, a in self.attached if a != PolicyArn]
        if self.detach_lag:
            self._lingering[PolicyArn] = [removed[0][0], self.detach_lag]
        if self.on_detach:
            self.on_detach()
        return {}

    def as_caller(self, caller: list[dict]) -> "CallerView":
        """The same IAM, called by a principal with these identity policies."""
        return CallerView(self, caller)

    # -- what the lab role itself may do now
    def lab_role_allowed(self, action: str, resource: str) -> bool:
        identity = [self.managed[a] for _, a in self.attached] + list(self.inline.values())
        return allowed(action, resource, identity=identity, boundary=self.managed.get(self.boundary))


class CallerView:
    """Calls the shared FakeIam as one principal, so AWS-side permissions are enforced."""

    def __init__(self, iam: FakeIam, caller: list[dict]) -> None:
        self._iam, self._caller = iam, caller

    def __getattr__(self, name):
        method = getattr(self._iam, name)

        def call(**kwargs):
            previous, self._iam.caller = self._iam.caller, self._caller
            try:
                return method(**kwargs)
            finally:
                self._iam.caller = previous
        return call
