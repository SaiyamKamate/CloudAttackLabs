# ShopCloud interface for CloudAttackLab (v1.0)

This is what CloudAttackLab needs from ShopCloud. Anything not listed here (pages, products, cart, database, framework) is up to whoever builds ShopCloud.

A fake ShopCloud that follows this page is in `mock_shopcloud/`. To test the real one against this page:

```
python tools/check_shopcloud.py http://127.0.0.1:8081 --lab-token lab-dev-token
```

## 1. Docker

| Item | Value |
|---|---|
| Build | A `Dockerfile` in the ShopCloud folder; no manual steps after `docker compose up` |
| Compose service name | `shopcloud` |
| Port inside the container | `8000` |
| Environment variable | `LAB_CONTROL_TOKEN` (the platform sets it) |
| Logs | Written to **stdout**, one JSON object per line (section 5) |
| Data | Synthetic test data only; state returns to baseline after `/lab/reset` |

## 2. Test accounts

These must exist at baseline.

| Username | Password | Role | Used by |
|---|---|---|---|
| `lab_user` | `lab-user-pass` | `user` | Scenario 1 (login target), normal access |
| `lab_restricted` | `lab-restricted-pass` | `restricted` | Scenario 3 (denied access) |

## 3. Application endpoints

All bodies are JSON.

| Endpoint | Request | Responses |
|---|---|---|
| `GET /health` | none | `200 {"status": "ok"}` |
| `POST /api/login` | `{"username": "...", "password": "..."}` | `200 {"token": "...", "username": "...", "role": "..."}` · `401 {"error": "invalid_credentials"}` · `403 {"error": "account_disabled"}` for a suspended account, whatever the password · `429 {"error": "too_many_attempts"}` when the rate limit blocks it |
| `GET /api/orders` | Header `Authorization: Bearer <token>` | `200 {"orders": [...]}` for role `user` · `403 {"error": "forbidden"}` for role `restricted` · `401 {"error": "not_authenticated"}` with no or a bad token |

## 4. Lab control endpoints

The platform uses these for response actions and cleanup. Every request must carry the header `X-Lab-Token: <LAB_CONTROL_TOKEN>`; otherwise return `403`.

| Endpoint | Request | Behaviour |
|---|---|---|
| `GET /lab/rate-limit` | none | `200` with the current settings |
| `POST /lab/rate-limit` | `{"enabled": true, "max_attempts": 5, "window_seconds": 60}` | Saves the settings and returns them. `422` if they are invalid |
| `POST /lab/reset` | none | Restores the baseline: rate limit off, all tokens cleared, every account enabled, test data restored. `200 {"status": "reset"}` |
| `GET /lab/accounts/<username>` | none | `200 {"username", "role", "disabled", "active_sessions"}` for a test account of section 2; `404 {"error": "not_a_test_account"}` for any other name |
| `POST /lab/accounts/<username>/disable` | none | Suspends the test account and revokes every session it holds. `200` with the state above plus `sessions_revoked` |
| `POST /lab/accounts/<username>/enable` | none | Enables the test account again (sessions are not restored). `200` with the state above |

Rate limit rule: it is **off at baseline**. When on, each source IP may make `max_attempts` login attempts per `window_seconds`. Further attempts get `429` until the window passes.

Account rule: every account is **enabled at baseline**. Only the test accounts of section 2 can be suspended. The three `/lab/accounts` endpoints are needed only for the `suspend_test_account` response (handshake capability `account_control`); a target without them still runs every scenario.

## 5. Log format

One JSON object per line on stdout, for every request to `/api/*` and `/lab/*`.

```json
{"timestamp": "2026-11-13T14:00:00.123Z", "service": "shopcloud", "level": "warning", "event": "login_failed", "request_id": "6f1c...", "source_ip": "172.20.0.5", "method": "POST", "path": "/api/login", "status": 401, "username": "lab_user", "message": "Invalid username or password"}
```

| Field | Rule |
|---|---|
| `timestamp` | UTC, ISO 8601, ending in `Z` |
| `service` | Always `shopcloud` |
| `level` | `info` or `warning` |
| `event` | One of the names below |
| `request_id` | Unique per request (a UUID). The platform uses it as the evidence reference |
| `source_ip` | Client IP of the request |
| `method`, `path`, `status` | The HTTP request and the response code |
| `username` | The account involved, or `null` |
| `message` | Short human-readable text |

**Never log passwords or tokens.**

| `event` | When | CloudAttackLab normalizes it to |
|---|---|---|
| `login_success` | Login returned 200 | `authentication_success` |
| `login_failed` | Login returned 401 | `authentication_failure` |
| `login_rate_limited` | Login returned 429 | `rate_limit_triggered` |
| `access_granted` | Protected resource returned 200 | `resource_access` |
| `access_denied` | Protected resource or lab endpoint returned 401/403 | `authorization_denied` |
| `rate_limit_changed` | Rate limit settings changed | `config_changed` |
| `lab_reset` | Baseline restored | `config_changed` |
| `account_disabled`, `account_enabled` | A test account suspended or enabled again | `config_changed` |
| `login_account_disabled` | Login refused with 403 because the account is suspended | `other` |
| `method_not_allowed` | A known path was asked for with a method it does not accept: 405. `username` is `null`, because no handler ran | `method_not_allowed` |

`rate_limit_changed`, `lab_reset`, `account_disabled` and `account_enabled` record the platform's own control calls; CloudAttackLab never stores them as a run's evidence.

## 6. Integration API (v1)

Only for a ShopCloud that runs on its own and is registered in CloudAttackLab's **Target Management** (`shopcloud/docker-compose.yml`, port 8090). It is off unless `INTEGRATION_KEY` (at least 32 characters) is set. When it is off, every `/integration` path answers 404, so the bundled lab is unchanged. Requests to `/integration/*` are never written to the security log.

### Signing

Every request carries three headers:

| Header | Value |
|---|---|
| `X-CAL-Timestamp` | Unix time in seconds. Refused if more than 60 s from ShopCloud's clock |
| `X-CAL-Nonce` | 16–64 letters or digits, new for every request. A nonce seen in the last 120 s is refused |
| `X-CAL-Signature` | `hex(HMAC-SHA256(key, METHOD \n PATH[?QUERY] \n timestamp \n nonce \n hex(SHA-256(body))))` |

`PATH[?QUERY]` is the path and the query string exactly as sent. A missing, stale, replayed or wrong signature gets `401 {"error": "unauthorized"}`, with no detail.

Every answer to a correctly signed request, including a 422, carries `X-CAL-Response-Signature: hex(HMAC-SHA256(key, "response" \n nonce \n hex(SHA-256(body))))`, using the request's nonce. CloudAttackLab rejects an answer without a valid response signature. So an application that does not hold the key cannot pass the handshake or feed telemetry.

### Endpoints

| Endpoint | Body | Answer |
|---|---|---|
| `POST /integration/v1/handshake` | `{"challenge": "<16–128 chars>", "target_id": "<1–64 chars>"}` | `{"app": "shopcloud", "kind": "shopcloud", "instance_id", "app_version", "interface_version": "1.0", "telemetry_schema": "shopcloud.security_event/1", "capabilities": [...], "proof"}`, where `proof = hex(HMAC-SHA256(key, "handshake|" + challenge + "|" + target_id + "|" + instance_id))` |
| `POST /integration/v1/telemetry/test` | `{"nonce": "<16–64 chars>"}` | Writes one `integration_test` event whose `test_nonce` is that nonce. Answers `{"status": "emitted", "seq", "request_id"}` |
| `GET /integration/v1/events` | Query: `since` (ISO 8601, optional), `after_seq` (default 0), `limit` (1–1000, default 500) | `{"events": [...], "next_seq", "truncated", "latest_seq"}`, oldest first |

CloudAttackLab requires the capabilities `login_endpoint`, `rate_limit_control` and `telemetry_feed_v1`. `protected_resource` is needed by `unauthorized_resource_access`, and `account_control` by its `suspend_test_account` response; ShopCloud lists all five.

`http_method_abuse` asks for no capability. It needs two things of the reference ShopCloud: `GET /api/products`, a public read-only list answered as `{"products": [...]}`, and the `method_not_allowed` record of section 5. A target without the list fails the run before any other request is sent; the fake ShopCloud has neither.

### Event records (`shopcloud.security_event/1`)

Each event is the log record of section 5 plus three fields:

| Field | Meaning |
|---|---|
| `schema` | Always `shopcloud.security_event/1`. CloudAttackLab skips other schemas |
| `seq` | Increases by one per event. Used as the paging cursor |
| `instance_id` | `INTEGRATION_INSTANCE_ID`. It must match the instance that passed the handshake, or CloudAttackLab fails the run |

The feed keeps the last 10,000 events. `truncated: true` means events after `after_seq` were dropped because the buffer wrapped. CloudAttackLab then fails the run, because its evidence would be incomplete.

## 7. Changes

If either side needs to change something here, change this file first and tell the other person. Both the fake ShopCloud and `tools/check_shopcloud.py` are then updated to match.
