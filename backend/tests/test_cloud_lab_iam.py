"""D4: the lab role's policies, effective permissions, pre-flight, marker, quarantine,
rollback and cleanup. No AWS call: a fake IAM (iam_eval.FakeIam) enforces the template
policies for whichever principal calls it. The account id is AWS's documentation example.
"""
import json
import re

import pytest

from app.cloud_lab import constants as c
from app.cloud_lab import iam_lab
from app.cloud_lab import policies as p
from app.cloud_lab.iam_lab import LabRoleError
from iam_eval import AWS_DENY_ALL, FakeIam, _conditions_match, allowed

ACCOUNT = "123456789012"
LAB = p.role_arn(ACCOUNT)
OTHER_ROLE = f"arn:aws:iam::{ACCOUNT}:role/Admin"
BASELINE = p.baseline_arn(ACCOUNT)
BOUNDARY = p.boundary_arn(ACCOUNT)
ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
SCENARIO = [p.scenario_role_document(ACCOUNT)]
RESPONDER = [p.responder_role_document(ACCOUNT)]
MONITOR = [p.monitor_role_document(ACCOUNT)]

# Probes, as the lab role: P1 GetRole on itself, P2 ListRolePolicies on itself, P3 S3 ListBuckets.
PROBES = (("iam:GetRole", LAB), ("iam:ListRolePolicies", LAB), ("s3:ListAllMyBuckets", "*"))
BASELINE_PROBES = (True, False, False)
MARKER_PROBES = (True, True, False)
QUARANTINED_PROBES = (False, False, False)


def probes(iam):
    return tuple(iam.lab_role_allowed(action, resource) for action, resource in PROBES)


@pytest.fixture
def iam():
    return FakeIam(ACCOUNT)


@pytest.fixture
def roles(iam):
    """The three platform principals, calling the same IAM."""
    return {"monitor": iam.as_caller(MONITOR), "scenario": iam.as_caller(SCENARIO),
            "responder": iam.as_caller(RESPONDER)}


def baseline_untouched(iam):
    """The baseline is attached, unchanged, and no call ever named it."""
    assert (c.BASELINE_POLICY_NAME, BASELINE) in iam.attached
    assert iam.managed[BASELINE] == p.baseline_document(ACCOUNT)
    for _, args in iam.writes:
        assert BASELINE not in args.values() and c.BASELINE_POLICY_NAME not in args.values(), args
    return True


# --- templates ---------------------------------------------------------------------
def test_templates_match_the_code():
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("export", root / "backend/scripts/export_aws_iam_templates.py")
    export = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(export)
    expected = export.templates()
    folder = root / "lab" / "aws-iam"
    assert sorted(f.name for f in folder.glob("*.json")) == sorted(expected)
    for name, document in expected.items():
        text = (folder / name).read_text(encoding="utf-8")
        assert json.loads(text) == document, f"{name} is stale: run backend/scripts/export_aws_iam_templates.py"
        assert "${ACCOUNT_ID}" in text or "${OPERATOR_PRINCIPAL_ARN}" in text
        assert not re.search(r"\d{12}", text), name  # placeholders only, never an account id


def test_baseline_is_a_managed_policy_and_never_inline():
    assert BASELINE.endswith(":policy/cal-d4/cal-d4-baseline")
    assert p.baseline_document(ACCOUNT) != p.marker_document(ACCOUNT)
    assert p.document_hash(p.baseline_document(ACCOUNT)) == p.document_hash(
        json.loads(json.dumps(p.baseline_document(ACCOUNT), indent=4)))


# --- effective permissions of the platform roles ---------------------------------------
@pytest.mark.parametrize("action", p.MANAGED_POLICY_ACTIONS)
@pytest.mark.parametrize("resource", [BASELINE, BOUNDARY, LAB, "*"])
def test_scenario_role_cannot_touch_managed_policies(action, resource):
    for policy in (BASELINE, p.QUARANTINE_ARN, ADMIN_POLICY):
        assert not allowed(action, resource, identity=SCENARIO, context={"iam:PolicyARN": policy})


def test_scenario_role_can_only_put_an_inline_policy_on_the_lab_role():
    assert allowed("iam:PutRolePolicy", LAB, identity=SCENARIO)
    assert not allowed("iam:PutRolePolicy", OTHER_ROLE, identity=SCENARIO)
    for action in ["iam:DeleteRolePolicy", "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
                   "iam:UpdateAssumeRolePolicy", "iam:PassRole", "iam:GetRole", "iam:PutUserPolicy",
                   "sts:AssumeRole", "s3:ListAllMyBuckets", "ec2:RunInstances", "iam:CreateUser"]:
        assert not allowed(action, LAB, identity=SCENARIO), action
        assert not allowed(action, "*", identity=SCENARIO), action


def test_responder_can_attach_and_detach_only_aws_deny_all_on_the_lab_role():
    for action in ("iam:AttachRolePolicy", "iam:DetachRolePolicy"):
        assert allowed(action, LAB, identity=RESPONDER, context={"iam:PolicyARN": p.QUARANTINE_ARN})
        assert not allowed(action, OTHER_ROLE, identity=RESPONDER, context={"iam:PolicyARN": p.QUARANTINE_ARN})
        for policy in (BASELINE, BOUNDARY, ADMIN_POLICY):
            assert not allowed(action, LAB, identity=RESPONDER, context={"iam:PolicyARN": policy}), (action, policy)
    for action in [a for a in p.MANAGED_POLICY_ACTIONS if a not in ("iam:AttachRolePolicy", "iam:DetachRolePolicy")]:
        assert not allowed(action, BASELINE, identity=RESPONDER), action
    for action in ["iam:PutRolePolicy", "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
                   "iam:UpdateAssumeRolePolicy", "sts:AssumeRole", "s3:ListAllMyBuckets"]:
        assert not allowed(action, LAB, identity=RESPONDER), action
    # Honest limit: IAM cannot restrict DeleteRolePolicy by name; the code deletes only the marker.
    assert allowed("iam:DeleteRolePolicy", LAB, identity=RESPONDER)
    assert not allowed("iam:DeleteRolePolicy", OTHER_ROLE, identity=RESPONDER)


def test_monitor_role_reads_and_probes_only():
    assert allowed("cloudtrail:LookupEvents", "*", identity=MONITOR, context={"aws:RequestedRegion": "us-east-1"})
    for action in ("iam:GetRole", "iam:ListRolePolicies", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies"):
        assert allowed(action, LAB, identity=MONITOR)
        assert not allowed(action, OTHER_ROLE, identity=MONITOR)
    assert allowed("iam:GetPolicyVersion", BASELINE, identity=MONITOR)
    assert not allowed("iam:GetPolicyVersion", ADMIN_POLICY, identity=MONITOR)
    assert allowed("sts:AssumeRole", LAB, identity=MONITOR)
    assert not allowed("sts:AssumeRole", OTHER_ROLE, identity=MONITOR)
    for action in ["iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:AttachRolePolicy", "iam:CreatePolicyVersion"]:
        assert not allowed(action, LAB, identity=MONITOR, context={"iam:PolicyARN": p.QUARANTINE_ARN}), action


def test_lab_role_trusts_only_monitor_probe_sessions():
    (statement,) = p.lab_role_trust_document(ACCOUNT)["Statement"]
    assert statement["Principal"] == {"AWS": p.role_arn(ACCOUNT, "cal-d4-monitor", "/cal-d4/")}
    assert statement["Action"] == "sts:AssumeRole"
    assert _conditions_match(statement, {"sts:RoleSessionName": "cal-d4-probe-1a2b"})
    assert not _conditions_match(statement, {"sts:RoleSessionName": "admin-session"})
    assert not _conditions_match(statement, {})
    (operator,) = p.operator_assume_document(ACCOUNT)["Statement"]
    assert sorted(operator["Resource"]) == sorted(
        p.role_arn(ACCOUNT, name, "/cal-d4/") for name in ("cal-d4-monitor", "cal-d4-scenario", "cal-d4-responder"))
    assert LAB not in operator["Resource"]  # the operator cannot become the lab role directly


# --- effective permissions of the lab role ----------------------------------------------
REAL_RESOURCE_ACTIONS = [
    ("s3:GetObject", "arn:aws:s3:::any-bucket/key"), ("s3:ListAllMyBuckets", "*"), ("ec2:RunInstances", "*"),
    ("iam:CreateUser", "*"), ("iam:PutRolePolicy", LAB), ("iam:AttachRolePolicy", LAB), ("sts:AssumeRole", "*"),
    ("iam:GetRole", OTHER_ROLE), ("iam:GetPolicyVersion", BASELINE), ("cloudtrail:LookupEvents", "*"),
    ("secretsmanager:GetSecretValue", "*"), ("kms:Decrypt", "*"),
]


def test_probe_table_across_the_experiment(iam, roles):
    assert probes(iam) == BASELINE_PROBES
    assert iam_lab.write_marker(roles["scenario"], roles["monitor"], ACCOUNT).ok
    assert probes(iam) == MARKER_PROBES
    assert not iam_lab.capture_pre_state(roles["responder"], ACCOUNT)["quarantine_attached"]
    iam_lab.restore_quarantine(roles["responder"])
    assert probes(iam) == QUARANTINED_PROBES
    # The only lift is cleanup (also the response's rollback): marker first, so it ends at the baseline.
    assert iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=False).ok
    assert probes(iam) == BASELINE_PROBES
    assert baseline_untouched(iam)


def test_lab_role_never_reaches_real_resources_in_any_state(iam, roles):
    def check():
        for action, resource in REAL_RESOURCE_ACTIONS:
            assert not iam.lab_role_allowed(action, resource), (action, resource)
    check()
    iam_lab.write_marker(roles["scenario"], roles["monitor"], ACCOUNT)
    check()
    iam_lab.restore_quarantine(roles["responder"])
    check()


def test_any_inline_policy_stays_inside_the_boundary(iam):
    """Even if a differently named, admin-like inline policy were written (AWS cannot stop the
    scenario role naming it), the boundary keeps the role to four reads on itself."""
    iam.inline["anything"] = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    for action, resource in REAL_RESOURCE_ACTIONS:
        assert not iam.lab_role_allowed(action, resource), (action, resource)
    assert iam.lab_role_allowed("iam:ListAttachedRolePolicies", LAB)
    assert not iam_lab.preflight(iam, ACCOUNT)[-1].passed  # and pre-flight refuses the role


# --- pre-flight ----------------------------------------------------------------------
def test_preflight_passes_on_the_baseline(iam, roles):
    checks = iam_lab.preflight(roles["monitor"], ACCOUNT)
    assert all(check.passed for check in checks), checks
    assert [check.name for check in checks] == ["role_exists", "role_path", "lab_tag", "boundary", "baseline",
                                                "only_baseline_attached", "no_inline_policies"]


def _detach_baseline(iam):
    iam.attached = []


def _baseline_changed(iam):
    iam.managed[BASELINE] = {**p.baseline_document(ACCOUNT), "Statement": [
        {"Effect": "Allow", "Action": "iam:*", "Resource": LAB}]}


def _baseline_at_other_path(iam):
    other = f"arn:aws:iam::{ACCOUNT}:policy/cal-d4-baseline"
    iam.managed[other] = p.baseline_document(ACCOUNT)
    iam.attached = [(c.BASELINE_POLICY_NAME, other)]


def _extra_attached(iam):
    iam.managed["arn:aws:iam::aws:policy/ReadOnlyAccess"] = AWS_DENY_ALL
    iam.attached.append(("ReadOnlyAccess", "arn:aws:iam::aws:policy/ReadOnlyAccess"))


def _quarantined(iam):
    iam.attached.append((c.QUARANTINE_POLICY_NAME, p.QUARANTINE_ARN))


def _leftover_marker(iam):
    iam.inline[c.MARKER_POLICY_NAME] = p.marker_document(ACCOUNT)


def _inline_named_like_baseline(iam):
    iam.inline[c.BASELINE_POLICY_NAME] = p.baseline_document(ACCOUNT)


def _no_boundary(iam):
    iam.boundary = None


def _boundary_changed(iam):
    iam.managed[BOUNDARY] = AWS_DENY_ALL


def _untagged(iam):
    iam.tags = []


def _wrong_path(iam):
    iam.path = "/"


def _missing(iam):
    iam.role_exists = False


@pytest.mark.parametrize("break_it, failing", [
    (_detach_baseline, {"baseline", "only_baseline_attached"}),
    (_baseline_changed, {"baseline"}),
    (_baseline_at_other_path, {"baseline", "only_baseline_attached"}),
    (_extra_attached, {"only_baseline_attached"}),
    (_quarantined, {"only_baseline_attached"}),
    (_leftover_marker, {"no_inline_policies"}),
    (_inline_named_like_baseline, {"no_inline_policies"}),
    (_no_boundary, {"boundary"}),
    (_boundary_changed, {"boundary"}),
    (_untagged, {"lab_tag"}),
    (_wrong_path, {"role_path"}),
    (_missing, {"role_exists"}),
])
def test_preflight_refuses_anything_but_the_baseline(iam, roles, break_it, failing):
    break_it(iam)
    checks = iam_lab.preflight(roles["monitor"], ACCOUNT)
    assert {check.name for check in checks if not check.passed} == failing
    with pytest.raises(LabRoleError):
        iam_lab.require_preflight(roles["monitor"], ACCOUNT)
    with pytest.raises(LabRoleError):
        iam_lab.write_marker(roles["scenario"], roles["monitor"], ACCOUNT)
    assert iam.writes == []  # nothing was changed


# --- the marker ------------------------------------------------------------------------
def test_marker_is_created_without_changing_the_baseline(iam, roles):
    result = iam_lab.write_marker(roles["scenario"], roles["monitor"], ACCOUNT)
    assert result.ok, result.error
    assert iam.writes == [("put_role_policy", {"PolicyName": c.MARKER_POLICY_NAME})]
    assert iam.inline == {c.MARKER_POLICY_NAME: p.marker_document(ACCOUNT)}
    assert iam.attached == [(c.BASELINE_POLICY_NAME, BASELINE)]
    assert result.state["baseline_ok"] and result.state["marker_ok"]
    assert baseline_untouched(iam)


def test_scenario_role_cannot_replace_or_remove_the_baseline(iam, roles):
    """IAM semantics: PutRolePolicy writes an inline policy, even one named like the baseline;
    the managed baseline stays attached and unchanged, and pre-flight then refuses the role."""
    scenario = roles["scenario"]
    scenario.put_role_policy(RoleName=c.ROLE_NAME, PolicyName=c.BASELINE_POLICY_NAME,
                             PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                                 {"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    assert (c.BASELINE_POLICY_NAME, BASELINE) in iam.attached
    assert iam.managed[BASELINE] == p.baseline_document(ACCOUNT)
    assert not iam_lab.preflight(roles["monitor"], ACCOUNT)[-1].passed
    for call in (lambda: scenario.detach_role_policy(RoleName=c.ROLE_NAME, PolicyArn=BASELINE),
                 lambda: scenario.delete_role_policy(RoleName=c.ROLE_NAME, PolicyName=c.BASELINE_POLICY_NAME),
                 lambda: scenario.attach_role_policy(RoleName=c.ROLE_NAME, PolicyArn=ADMIN_POLICY)):
        with pytest.raises(Exception) as info:
            call()
        assert info.value.response["Error"]["Code"] == "AccessDenied"
    assert (c.BASELINE_POLICY_NAME, BASELINE) in iam.attached


# --- quarantine and rollback ------------------------------------------------------------
@pytest.fixture
def marked(iam, roles):
    assert iam_lab.write_marker(roles["scenario"], roles["monitor"], ACCOUNT).ok
    iam.writes.clear()
    return iam


def test_quarantine_then_marker_first_lift_keeps_the_baseline(marked, roles):
    responder = roles["responder"]
    pre = iam_lab.capture_pre_state(responder, ACCOUNT)
    assert pre == {"quarantine_attached": False, "marker_present": True,
                   "attached": [c.BASELINE_POLICY_NAME], "inline": [c.MARKER_POLICY_NAME]}
    iam_lab.restore_quarantine(responder)
    state = iam_lab.inspect_role(roles["monitor"], ACCOUNT)
    assert state.quarantined and state.baseline_ok
    back = iam_lab.cleanup(responder, ACCOUNT, quarantine_preexisting=False)
    assert back.ok and back.steps == ["deleted inline policy cal-d4-marker", VERIFIED_ABSENT, "detached AWSDenyAll"]
    assert marked.inline == {}  # the lift never gives the marker's permission back
    assert marked.writes == [("attach_role_policy", {"PolicyArn": p.QUARANTINE_ARN}),
                             ("delete_role_policy", {"PolicyName": c.MARKER_POLICY_NAME}),
                             ("detach_role_policy", {"PolicyArn": p.QUARANTINE_ARN})]
    assert baseline_untouched(marked)


def test_a_quarantine_that_was_already_there_is_never_lifted(marked, roles):
    _quarantined(marked)
    assert iam_lab.capture_pre_state(roles["responder"], ACCOUNT)["quarantine_attached"]
    back = iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=True)
    assert back.ok and probes(marked) == QUARANTINED_PROBES
    assert marked.writes == [("delete_role_policy", {"PolicyName": c.MARKER_POLICY_NAME})]
    assert baseline_untouched(marked)


def test_no_legacy_quarantine_or_rollback_path_exists():
    """Production code attaches AWSDenyAll only through restore_quarantine (ledgered) and lifts
    it only through cleanup; the old unledgered helpers are gone."""
    import inspect

    assert not hasattr(iam_lab, "quarantine") and not hasattr(iam_lab, "rollback")
    source = inspect.getsource(iam_lab)
    assert source.count("_attach_quarantine(") == 2   # its definition and restore_quarantine
    assert source.count("_detach_quarantine(") == 2   # its definition and cleanup


def test_response_refuses_a_role_without_its_baseline(marked, roles):
    _detach_baseline(marked)
    with pytest.raises(LabRoleError, match="cal-d4-baseline"):
        iam_lab.capture_pre_state(roles["responder"], ACCOUNT)
    assert marked.writes == []


# --- cleanup ----------------------------------------------------------------------------
VERIFIED_ABSENT = "verified cal-d4-marker is absent (ListRolePolicies, GetRolePolicy)"


def test_cleanup_lifts_quarantine_and_keeps_the_baseline(marked, roles):
    responder = roles["responder"]
    iam_lab.restore_quarantine(responder)
    marked.writes.clear()
    result = iam_lab.cleanup(responder, ACCOUNT, quarantine_preexisting=False)
    assert result.ok, result.error
    assert result.steps == ["deleted inline policy cal-d4-marker", VERIFIED_ABSENT, "detached AWSDenyAll"]
    assert result.stage == iam_lab.CLEANUP_RESTORED
    assert marked.writes == [("delete_role_policy", {"PolicyName": c.MARKER_POLICY_NAME}),
                             ("detach_role_policy", {"PolicyArn": p.QUARANTINE_ARN})]
    assert marked.attached == [(c.BASELINE_POLICY_NAME, BASELINE)] and marked.inline == {}
    assert all(check.passed for check in iam_lab.preflight(roles["monitor"], ACCOUNT))
    assert baseline_untouched(marked)


def test_cleanup_without_quarantine_only_deletes_the_marker(marked, roles):
    result = iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=False)
    assert result.ok and result.steps == ["deleted inline policy cal-d4-marker", VERIFIED_ABSENT]
    assert baseline_untouched(marked)


def test_cleanup_is_idempotent(iam, roles):
    result = iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=False)
    assert result.ok and result.steps == [VERIFIED_ABSENT] and iam.writes == []


def test_cleanup_preserves_a_preexisting_quarantine(marked, roles):
    _quarantined(marked)
    result = iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=True)
    assert result.ok, result.error
    assert (c.QUARANTINE_POLICY_NAME, p.QUARANTINE_ARN) in marked.attached
    assert ("detach_role_policy", {"PolicyArn": p.QUARANTINE_ARN}) not in marked.writes
    assert baseline_untouched(marked)


def test_cleanup_keeps_quarantine_while_the_marker_remains(marked, roles):
    _quarantined(marked)
    marked.fail_delete = True
    result = iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=False)
    assert not result.ok and "still present" in result.error and "quarantine stays" in result.error
    assert result.stage == iam_lab.CLEANUP_MARKER_NOT_REMOVED and result.state["quarantined"]
    assert (c.QUARANTINE_POLICY_NAME, p.QUARANTINE_ARN) in marked.attached
    assert all(name != "detach_role_policy" for name, _ in marked.writes)
    assert baseline_untouched(marked)


def test_probes_are_not_proof_of_marker_removal(marked, roles):
    """While AWSDenyAll is attached every probe is denied, marker or not: only the exact
    ListRolePolicies / GetRolePolicy reads may lift the quarantine."""
    _quarantined(marked)
    assert probes(marked) == QUARANTINED_PROBES  # the marker is still there, yet P2 is "deny"
    marked.fail_delete = True
    result = iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=False)
    assert result.stage == iam_lab.CLEANUP_MARKER_NOT_REMOVED
    assert (c.QUARANTINE_POLICY_NAME, p.QUARANTINE_ARN) in marked.attached


def test_marker_absence_needs_both_reads(marked, roles):
    responder = roles["responder"]
    assert not iam_lab.marker_absent(responder)
    del marked.inline[c.MARKER_POLICY_NAME]
    assert iam_lab.marker_absent(responder)
    # Listed as gone but still readable by exact name: not absent.
    marked._ghosts[c.MARKER_POLICY_NAME] = [p.marker_document(ACCOUNT), 1]
    original = marked.list_role_policies
    marked.list_role_policies = lambda RoleName: {"PolicyNames": [], "IsTruncated": False}
    assert not iam_lab.marker_absent(responder)
    marked.list_role_policies = original


def test_quarantine_waits_out_iam_read_lag(marked, roles):
    _quarantined(marked)
    marked.read_lag = 4  # reads after the delete still show the marker for a while
    sleeps = []
    result = iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=False, sleep=sleeps.append)
    assert result.ok and result.stage == iam_lab.CLEANUP_RESTORED
    assert sleeps and marked.writes[-1] == ("detach_role_policy", {"PolicyArn": p.QUARANTINE_ARN})


def test_read_lag_longer_than_the_wait_keeps_the_quarantine(marked, roles):
    _quarantined(marked)
    marked.read_lag = 100
    result = iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=False, absence_attempts=3)
    assert result.stage == iam_lab.CLEANUP_MARKER_NOT_REMOVED
    assert (c.QUARANTINE_POLICY_NAME, p.QUARANTINE_ARN) in marked.attached
    assert all(name != "detach_role_policy" for name, _ in marked.writes)


@pytest.mark.parametrize("break_it", [_detach_baseline, _baseline_changed, _extra_attached])
def test_a_wrong_baseline_keeps_the_quarantine(marked, roles, break_it):
    break_it(marked)
    _quarantined(marked)
    result = iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=False)
    assert result.stage == iam_lab.CLEANUP_BASELINE_MISMATCH and "quarantine stays" in result.error
    assert (c.QUARANTINE_POLICY_NAME, p.QUARANTINE_ARN) in marked.attached
    assert c.MARKER_POLICY_NAME not in marked.inline  # the marker is still removed


def test_a_failed_detach_is_reported_and_retry_finishes(marked, roles):
    _quarantined(marked)
    marked.fail_detach = True
    result = iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=False)
    assert result.stage == iam_lab.CLEANUP_QUARANTINE_DETACH_FAILED and "ServiceFailure" in result.error
    assert result.quarantine_lifted is None and "unknown" in result.error   # an error is not proof
    assert (c.QUARANTINE_POLICY_NAME, p.QUARANTINE_ARN) in marked.attached
    assert c.MARKER_POLICY_NAME not in marked.inline
    marked.fail_detach = False
    again = iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=False)
    assert again.ok and marked.attached == [(c.BASELINE_POLICY_NAME, BASELINE)]
    assert baseline_untouched(marked)


@pytest.mark.parametrize("break_it", [_detach_baseline, _baseline_changed, _extra_attached, _inline_named_like_baseline])
def test_cleanup_never_repairs_or_removes_the_baseline_itself(marked, roles, break_it):
    """A wrong baseline makes cleanup fail and say so; the user repairs it. Cleanup never
    attaches, detaches, rewrites or deletes it, nor any policy other than the marker and AWSDenyAll."""
    break_it(marked)
    before = dict(marked.managed)
    result = iam_lab.cleanup(roles["responder"], ACCOUNT, quarantine_preexisting=False)
    assert not result.ok and result.error
    assert marked.managed == before
    for name, args in marked.writes:
        assert args in ({"PolicyName": c.MARKER_POLICY_NAME}, {"PolicyArn": p.QUARANTINE_ARN}), (name, args)


def test_results_never_hold_arns_or_the_account(marked, roles):
    responder = roles["responder"]
    pre = iam_lab.capture_pre_state(responder, ACCOUNT)
    iam_lab.restore_quarantine(responder)
    results = [iam_lab.inspect_role(roles["monitor"], ACCOUNT).summary(),
               iam_lab.cleanup(responder, ACCOUNT, quarantine_preexisting=False)]
    text = repr(pre) + repr(results) + repr(iam_lab.preflight(roles["monitor"], ACCOUNT))
    assert ACCOUNT not in text and "arn:" not in text
