# AWS IAM lab: controlled live-test preparation checklist

**Status:** preparation only. Nothing in this list has been done. Each step that touches AWS is
performed by the account owner, by hand, after review; CloudAttackLab makes no AWS call until
`AWS_LIVE_OPERATIONS=true` is set (step C5). Design: [aws-iam-lab.md](aws-iam-lab.md).

Stop at the first step that does not give the expected result. Do not work around it.

## A. Before touching AWS (local)

- [ ] A1. The full backend suite and the PostgreSQL migration tests pass on the commit to be used.
- [ ] A2. `git status` shows no `.env`, credentials or filled-in templates staged or tracked.
- [ ] A3. Back up the database (`pg_dump` of the running PostgreSQL) and note where the backup is.
- [ ] A4. A **dedicated sandbox account** is chosen: no production workloads, no shared users.
      Record it only in your private notes and in `.env` (`AWS_ALLOWED_ACCOUNTS`), never in the
      repository, evidence or chat.
- [ ] A5. Budget alarm set in the sandbox account (the lab itself costs nothing: IAM and
      CloudTrail Event history are free; no EC2, S3 bucket or trail is created).
- [ ] A6. The operator principal is dedicated to this test (for example an IAM Identity Center
      permission set) and can be disabled in one step. With Identity Center, the operator-assume
      policy goes into the permission set as its inline policy (`aws-iam-lab.md` section 6, step 4).
- [ ] A7. Read `docs/aws-iam-lab.md` sections 3, 5b, 5c and 6 to 9.

## B. IAM resources (account owner, by hand)

- [ ] B1. `aws_iam_simulation_plan.py render` into a private folder outside the repository.
- [ ] B2. Review `simulate-before-create.sh` (only `simulate-custom-policy` lines), run it, then
      `check`: every case passes, none missing.
- [ ] B3. Review every file under `policies/` against `lab/aws-iam/` (only the account id and the
      operator ARN differ).
- [ ] B4. Create the resources in the order of `aws-iam-lab.md` section 6 (policies, platform roles
      with the platform boundary, lab role with its boundary and tag, baseline attached, operator
      policy). Nothing else.
- [ ] B5. Run `simulate-after-create.sh`, then `check`: every case passes.
- [ ] B6. Read back with `aws iam get-role` the trust policy of `cal-d4-lab` (only
      `cal-d4-monitor`, session `cal-d4-probe-*`) and of the platform roles (only the operator
      principal, session `cal-d4-*`); confirm the boundaries and that `cal-d4-lab` has no inline
      policy and only `cal-d4-baseline` attached.
- [ ] B7. Confirm no SCP or other policy in the account grants these roles more, and CloudTrail
      Event history is visible in `us-east-1`.

## C. Platform configuration (local, no AWS call)

- [ ] C1. Create the profile folder outside the repository (`chmod 700`), with `config`
      (`[profile cal-d4]`, region) and `credentials` with **short-lived** credentials
      (`chmod 600`): access key, secret and session token exported from the operator's session.
      No long-lived access key, no SSO, `credential_process` or `credential_source` setting.
- [ ] C2. In `.env` (never committed): `AWS_LAB_ENABLED=true`, `AWS_LIVE_OPERATIONS=false`, the one
      account, the region, the three role ARNs, `AWS_LAB_PROFILE=cal-d4`, `AWS_LAB_CONFIG_DIR`.
      No access key, secret or token.
- [ ] C3. In the shell you will use, list exported AWS variables by name only
      (`env | grep -o '^AWS_[A-Z_]*'`) and `unset` any you did not mean to set: shell variables
      take precedence over `.env`. Then
      `docker compose -f docker-compose.yml -f docker-compose.aws.yml up -d --build backend`;
      the backend starts and the dashboard shows the AWS IAM lab enabled, live operations off.
- [ ] C4. `... exec backend python -m app.cloud_lab.readiness`: every required check passes except
      `AWS_LIVE_OPERATIONS`; read every warning.
- [ ] C5. Only then set `AWS_LIVE_OPERATIONS=true`, recreate the backend, run the readiness check
      again: "ready for live AWS operations".

## D. The controlled run (one run, people present)

- [ ] D1. Three people or roles are available: an admin (grants the authorization), an operator
      (starts the run, requests the response), an approver (approves it). Separation of duties is
      enforced; do not share accounts.
- [ ] D2. Grant one authorization: 60 minutes, 1 run, 1 attempt, the one scenario.
- [ ] D3. Start `iam_policy_modification`; pre-flight passes (baseline, probes P1 allow, P2 deny,
      P3 deny).
- [ ] D4. The marker is written; CloudTrail shows `PutRolePolicy` with `awsRegion` `us-east-1`
      (record this: it is not yet confirmed live); the alert and incident are raised.
- [ ] D5. Request `quarantine_iam_role` (operator), approve with a reason (approver). Verification
      `verified`: AWSDenyAll attached, P1, P2 and P3 denied. `reverify` gives the same.
- [ ] D6. Wait at least `AWS_OWNERSHIP_SETTLE_SECONDS` (15 minutes), then either roll back or run the
      cleanup. Rollback needs the authorization to be **still active**; if it has expired (or too
      little time is left), use the cleanup, which needs no authorization. Expected: marker removed
      and proven absent first, baseline verified, AWSDenyAll detached (ownership `owned`), probes
      back at the baseline, run `cleaned_up`, and `summary.ownership_recheck` `due`.
- [ ] D6a. One settle period later, `POST /api/v1/runs/{id}/cleanup` again: the ownership re-check
      must report `confirmed` (no other AttachRolePolicy/DetachRolePolicy of AWSDenyAll in
      CloudTrail). Until then new runs are refused. `failed` means AWSDenyAll was put back and a
      person decides (`aws-iam-lab.md` section 5c).
- [ ] D7. Check the role by hand (`aws iam list-role-policies` empty, `list-attached-role-policies`
      only `cal-d4-baseline`).
- [ ] D8. Export the evidence and check it holds no account id, ARN, key or token.

## E. Afterwards

- [ ] E1. Set `AWS_LIVE_OPERATIONS=false` (and `AWS_LAB_ENABLED=false` if done), recreate the
      backend, or run without `docker-compose.aws.yml` (that runs the default image,
      `cloudattacklab-backend`, which has no AWS SDK). Unset any `AWS_*` variable exported in your
      shell.
- [ ] E2. Revoke the authorization if still active.
- [ ] E3. Delete or expire the short-lived credentials in the profile folder.
- [ ] E4. Remove the IAM resources (`aws-iam-lab.md` section 6, *To remove everything*), or
      record why they stay.
- [ ] E5. Record anything that differed from this checklist before any further live run.

## If something goes wrong

- Any refusal or `recovery_required`: follow the run's `summary.cleanup.recovery` steps
  (`aws-iam-lab.md` section 5b). Never detach AWSDenyAll by hand unless those steps say so.
- An AWS error or a result you do not understand: set `AWS_LIVE_OPERATIONS=false` first, then
  investigate. AWSDenyAll left attached is the safe state.
- Cleanup or rollback keeps answering `ownership_pending` with "CloudTrail could not be read":
  the monitor cannot read CloudTrail (for example `AccessDenied`). Retrying will not change it;
  fix the monitor's `cloudtrail:LookupEvents` permission in `us-east-1` first.
- Suspected credential exposure: disable the operator principal, delete the profile folder's
  credentials, and review CloudTrail in the sandbox account.
