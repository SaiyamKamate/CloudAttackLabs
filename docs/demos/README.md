# Mini-project demonstrations

| # | Demonstration | Runbook | Status | Evidence |
|---|---|---|---|---|
| 1 | Local ShopCloud: authentication abuse (brute-force login) | [local-authentication-abuse.md](local-authentication-abuse.md) | Executed end to end on 2 December 2026 | [demo1-authentication-abuse-20261202T163148Z.json](evidence/demo1-authentication-abuse-20261202T163148Z.json) |
| 2 | Local ShopCloud: unauthorized resource access, with the `suspend_test_account` response | [local-unauthorized-resource-access.md](local-unauthorized-resource-access.md) | Executed end to end on 2 December 2026 (second attempt; the first exposed a plan defect, now fixed) | [demo2-unauthorized-resource-access-20261202T163548Z.json](evidence/demo2-unauthorized-resource-access-20261202T163548Z.json), [demo2-first-attempt-plan-defect-20261202.json](evidence/demo2-first-attempt-plan-defect-20261202.json) |
| 3 | AWS EC2 ShopCloud | — | Not started (M3) | — |
| 4 | AWS IAM policy change via CloudTrail | — | Not started (M4–M7) | — |

Both local demonstrations are driven by [`tools/run_local_demo.py`](../../tools/run_local_demo.py) through the platform's own API, as two different local test users (operator and approver). Evidence files are JSON exports of what the API returned. They contain no cookies, tokens or passwords.
