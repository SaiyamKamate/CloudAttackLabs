#!/usr/bin/env bash
# Run CloudAttackLab's tests.
#
#   scripts/test.sh               backend, script and ShopCloud unit tests, frontend lint, tests and build
#   scripts/test.sh --postgres    also apply the migrations to a throwaway PostgreSQL container
#                                 (removed afterwards with its anonymous volume)
#   scripts/test.sh --integration also run the tests that start the real Docker lab (recreates it)
#
# Python: $PYTHON if set, else .venv/bin/python, else python3. Never touches the platform database.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

POSTGRES=0; INTEGRATION=0
for arg in "$@"; do
  case "$arg" in
    --postgres) POSTGRES=1 ;;
    --integration) INTEGRATION=1 ;;
    -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "Unknown option: $arg" ;;
  esac
done

PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  if [ -x .venv/bin/python ]; then PY=.venv/bin/python; else PY=python3; fi
fi
FAILED=()

PG_CONTAINER="cloudattacklab-migration-test"
PG_PORT="${TEST_POSTGRES_PORT:-55432}"
# Removes the container AND its anonymous data volume (the postgres image declares
# one); a plain `docker rm -f` left a new anonymous volume behind on every run.
cleanup_pg() { remove_container_with_volumes "$PG_CONTAINER" || true; }

step "Backend unit and API tests"
MARKS="not integration"
[ "$INTEGRATION" = 1 ] && MARKS=""
if [ "$POSTGRES" = 1 ]; then
  command -v docker >/dev/null || die "--postgres needs docker"
  trap cleanup_pg EXIT
  cleanup_pg
  docker run -d --rm --name "$PG_CONTAINER" -e POSTGRES_USER=cal -e POSTGRES_PASSWORD=cal \
    -e POSTGRES_DB=cal_test -p "127.0.0.1:$PG_PORT:5432" postgres:16-alpine >/dev/null
  for _ in $(seq 1 30); do
    docker exec "$PG_CONTAINER" pg_isready -U cal -d cal_test >/dev/null 2>&1 && break
    sleep 1
  done
  sleep 1
  export TEST_DATABASE_URL="postgresql+psycopg://cal:cal@127.0.0.1:$PG_PORT/cal_test"
  info "throwaway PostgreSQL on 127.0.0.1:$PG_PORT (removed afterwards)"
fi
if "$PY" -m pytest -q -p no:cacheprovider -m "$MARKS" backend/tests; then ok "backend"; else FAILED+=(backend); fi

step "Script tests (scripts/lib.sh, no Docker needed)"
if "$PY" -m pytest -q -p no:cacheprovider scripts/tests; then ok "scripts"; else FAILED+=(scripts); fi

step "ShopCloud tests"
if (cd shopcloud && "$PY" -m pytest -q -p no:cacheprovider); then ok "shopcloud"; else FAILED+=(shopcloud); fi

step "Frontend lint, tests and build"
if command -v npm >/dev/null && [ -d frontend/node_modules ]; then
  if (cd frontend && npm run -s lint && npm run -s test && npm run -s build >/dev/null); then ok "frontend"; else FAILED+=(frontend); fi
else
  warn "skipped: npm or frontend/node_modules not found (run npm ci in frontend/)"
fi

if [ "${#FAILED[@]}" -gt 0 ]; then
  die "failed: ${FAILED[*]}"
fi
step "All requested tests passed"
