# Security model

How CloudAttackLab decides who may do what, and what it may do to a target. This page covers the controls added in version 0.4 (Phase 1 of the [roadmap](architecture/PHASE0_AUDIT_AND_ROADMAP.md)). The older safety rules (lab scope, fixed commands, bounded parameters, approval, cleanup) are in [safety.md](safety.md) and still apply unchanged.

## Everything runs locally

The platform (dashboard, API, PostgreSQL) runs in Docker on one machine, and every port is bound to `127.0.0.1`. Nothing in this page depends on a cloud service or an internet connection.

## Login and sessions

Code: `backend/app/auth/`.

- Every API endpoint except `GET /health` and `POST /auth/login` needs a session. A test (`test_every_endpoint_but_health_and_login_needs_a_session`) walks the whole OpenAPI description and fails if any other endpoint answers without one.
- Passwords are hashed with scrypt (standard library, salted, `n=2^14, r=8, p=1`). At least 10 characters.
- A login creates a session: 32 random bytes in an HttpOnly, SameSite=Strict cookie (`cal_session`). The database keeps only its SHA-256, so a database dump cannot be used to log in. Sessions last `SESSION_TTL_HOURS` (default 12) and end at logout, or when the user's role, password or active flag changes.
- Every request that changes something needs the session's CSRF token in `X-CSRF-Token` (double-submit: the dashboard reads it from the `cal_csrf` cookie). Only its hash is stored.
- After `LOGIN_MAX_FAILURES` (5) wrong passwords in a row the account is locked for `LOGIN_LOCK_MINUTES` (5). A wrong password and an unknown user give the same answer and take the same time.
- Logins, failed logins (with the reason), logouts and user changes are audited. No password or token is ever written to the audit log.

The first admin comes from `CAL_ADMIN_USERNAME` / `CAL_ADMIN_PASSWORD` in `.env`, created at the backend's first start when there are no users (`python -m app.auth.cli bootstrap`, run by the container). After that, users are managed by an admin on the **Settings** page, or with `python -m app.auth.cli create-user|reset-password`.

## Roles

Each role includes the ones before it. The backend enforces them; the dashboard only disables what would be refused.

| Role | May |
|---|---|
| `viewer` | Read everything: labs, runs, events, alerts, incidents, responses, reports, targets, the audit log |
| `operator` | Create, start, stop and reset labs; start runs and cleanup; request a response; close an incident; check a target's health; revoke an experiment authorization (it only reduces what may happen) |
| `approver` | Approve or reject a response action |
| `admin` | Register, verify and verify the telemetry of targets; authorize experiments against them; manage users |

The last active admin cannot be demoted or disabled. Every audit row records the logged-in user as its actor; authorizations record it as `authorized_by` (a name typed in the request is ignored).

## Secrets

Code: `backend/app/secret_store.py`, table `target_secrets`.

- Target secrets (a ShopCloud's integration key and control token) are encrypted with Fernet (AES-128-CBC with HMAC-SHA256) before they reach the database, one row per secret.
- The key is `CAL_SECRET_KEY` if set, otherwise a key file created once with mode 0600 (`/var/lib/cloudattacklab/secret.key` in the `secrets` Docker volume). The key never goes into the database.
- Secrets are write-only through the API: no response, audit row or log line contains them. The registration audit row records how many secrets were stored, not their names or values.
- Migration 0004 moved the secrets of existing targets out of the old plain-text columns, encrypted, and dropped those columns. Its downgrade puts them back.

## Target connectors and capabilities

Code: `backend/app/connectors/`.

Every registered target has a connector, chosen by its kind:

| Connection method | Connector | Can do |
|---|---|---|
| Application integration (agent/SDK) | `shopcloud` | Signed handshake, signed telemetry feed, scenarios with authorization, the temporary rate limit response |
| HTTP/HTTPS application or REST API | `http` | One unauthenticated GET of a health path. Nothing else |
| Docker-based application, log-based integration, AWS account, Kubernetes cluster | none yet | Listed as not available, with the phase that adds them |

All connectors share the same protections: the URL policy (IP literal or `localhost`, allowed CIDRs and ports, never metadata or link-local addresses, never the platform's own ports), the address pinned at registration and re-checked before every request, no redirects, short timeouts and a 2 MB answer limit.

What CloudAttackLab may do with a target is computed from verified facts only (`connectors/capabilities.py`):

- `connection`: the connector's connection check passed.
- `telemetry`: a fresh test record came back through the target's telemetry path. A plain HTTP connection never has it.
- `scenario:<id>`: connection and telemetry are verified, the connector may send scenario traffic, and the target reported every feature the scenario `requires`.
- `response:<action>`: the connector can carry out the action and the target reported the feature it needs.

Each is `supported`, `unverified` (possible, not proven yet) or `unsupported`, always with a reason, and is shown on the target. An experiment can only be authorized for supported scenarios; a run re-verifies the connection and checks the capability again before sending anything; approving a response against a registered target checks its `response:` capability. Telemetry collection permissions (the integration key) and response permissions (the control token) are separate secrets.

## What this does not protect against

See [known limitations](known-limitations.md#login-is-local-and-single-factor): no second factor, the encryption key lives on the same machine as the database, and anyone who controls Docker on this machine controls the platform.
