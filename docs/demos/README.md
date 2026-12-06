# Mini-project demonstrations

| # | Demonstration | Runbook | Status | Evidence |
|---|---|---|---|---|
| 1 | Local ShopCloud: authentication abuse (brute-force login) | [local-authentication-abuse.md](local-authentication-abuse.md) | Executed end to end on 2 December 2026 | [demo1-authentication-abuse-20261202T163148Z.json](evidence/demo1-authentication-abuse-20261202T163148Z.json) |
| 2 | Local ShopCloud: unauthorized resource access, with the `suspend_test_account` response | [local-unauthorized-resource-access.md](local-unauthorized-resource-access.md) | Executed end to end on 2 December 2026 (second attempt; the first exposed a plan defect, now fixed) | [demo2-unauthorized-resource-access-20261202T163548Z.json](evidence/demo2-unauthorized-resource-access-20261202T163548Z.json), [demo2-first-attempt-plan-defect-20261202.json](evidence/demo2-first-attempt-plan-defect-20261202.json) |
| 3 | AWS EC2 ShopCloud (registered target over an SSH-over-SSM tunnel): demonstrations 1 and 2 | [ec2-shopcloud.md](ec2-shopcloud.md), deployment in [../aws-ec2-shopcloud.md](../aws-ec2-shopcloud.md) | Prepared (M3): tooling and runbook ready and tested locally; not executed against AWS yet | — |
| 4 | AWS IAM policy change via CloudTrail | — | Not started (M4–M7) | — |

All demonstrations are driven by [`tools/run_local_demo.py`](../../tools/run_local_demo.py) through the platform's own API, as two different local test users (operator and approver). For demonstration 3 the same tool runs in its registered-target mode (`CAL_DEMO_LAB="shopcloud-ec2 (external)"`, `SHOPCLOUD_URL=http://127.0.0.2:8090`), with pre-flight checks, a second verification, and a check that nothing is left applied.

Evidence files are JSON exports of what the API returned. They contain no cookies, tokens or passwords. Check every evidence file and runbook with [`tools/check_evidence.py`](../../tools/check_evidence.py) before committing it (for demonstration 3 also with `--secrets-stdin`, see [ec2-shopcloud.md section 7](ec2-shopcloud.md#7-evidence-to-capture-and-the-redaction-check)), and read it as well.
