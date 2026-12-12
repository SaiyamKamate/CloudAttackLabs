"""The AWS IAM lab's fixed identity and limits.

These are code, not settings, on purpose: no configuration value, request body or
scenario parameter can point the lab at another IAM role or policy, or widen a
limit. Only the account and region come from the environment, and only from an
allow-list (config.AwsLabSettings).
"""
from __future__ import annotations

# The lab row in `labs`.
LAB_NAME = "aws-iam-lab"
LAB_TARGET = "aws_iam"
LAB_ENVIRONMENT = "aws"

# Two different regions; never one standing in for the other:
# - the *lab region*: the region an authorization names, the platform's AWS session is
#   configured for, and every allow-list check uses;
# - the *CloudTrail lookup region*: IAM is a global service, and CloudTrail records its
#   API calls in US East (N. Virginia) (awsRegion "us-east-1") and keeps them in that
#   region's Event history, whatever the lab region. Commercial partition (aws) only.
IAM_CLOUDTRAIL_REGION = "us-east-1"

# The one IAM role the lab may act on. Created by the user, never by CloudAttackLab.
ROLE_PATH = "/cal-d4/"
ROLE_NAME = "cal-d4-lab"
LAB_TAG_KEY = "cloudattacklab:lab"
LAB_TAG_VALUE = "true"

# Policies on that role.
# - The boundary caps what the role can ever do: a few read-only IAM calls on itself.
# - The baseline grants the role's normal, harmless permissions. It is a customer-managed
#   policy attached to the role (not inline), so iam:PutRolePolicy cannot overwrite it.
# - The marker is the scenario's one inline policy; its name and document are fixed in
#   code. (IAM has no condition key for an inline policy's name, so AWS itself cannot
#   restrict iam:PutRolePolicy to this name: see policies.py.)
# - The quarantine is the AWS-managed deny-all policy.
BOUNDARY_POLICY_NAME = "cal-d4-lab-boundary"
BASELINE_POLICY_NAME = "cal-d4-baseline"
MARKER_POLICY_NAME = "cal-d4-marker"
QUARANTINE_POLICY_NAME = "AWSDenyAll"

# The scenarios an authorization can name.
SCENARIOS = ("iam_policy_modification",)

# Authorization limits (decisions of 10 December 2026).
MAX_AUTHORIZATION_MINUTES = 60
MAX_RUNS = 3
DEFAULT_ATTEMPTS = 1
MAX_ATTEMPTS = 3
MIN_MINUTES_TO_START = 20  # a run waits up to 15 min for CloudTrail; keep a margin

# Probe retry budget while IAM changes propagate.
PROBE_ATTEMPTS = 10
PROBE_INTERVAL_SECONDS = 3


def mask_account(account_id: str) -> str:
    """An account id as shown anywhere outside its own column: only the last four digits."""
    return "********" + account_id[-4:] if len(account_id) >= 4 else "****"
