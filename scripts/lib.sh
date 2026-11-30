# Shared helpers for the scripts in this folder. Sourced, not run.
# Every script works from the repository root, whatever folder it is started in.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

LAB_COMPOSE_FILE="lab/docker-compose.lab.yml"
# Set by check_prerequisites from the compose files (their `name:`, or
# COMPOSE_PROJECT_NAME if you set one), so the scripts never guess them.
PROJECT=""; LAB_PROJECT=""; DB_VOLUME=""
CORE_SERVICES=(postgres backend frontend)
MONITORING_SERVICES=(loki alloy grafana)

# --- output ------------------------------------------------------------------
if [ -t 1 ]; then
  C_RED=$'\e[31m'; C_GREEN=$'\e[32m'; C_YELLOW=$'\e[33m'; C_BLUE=$'\e[34m'; C_BOLD=$'\e[1m'; C_OFF=$'\e[0m'
else
  C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""; C_BOLD=""; C_OFF=""
fi
step() { printf '\n%s==> %s%s\n' "$C_BOLD$C_BLUE" "$*" "$C_OFF"; }
info() { printf '    %s\n' "$*"; }
ok()   { printf '    %s[ok]%s %s\n' "$C_GREEN" "$C_OFF" "$*"; }
warn() { printf '    %s[warn]%s %s\n' "$C_YELLOW" "$C_OFF" "$*" >&2; }
fail() { printf '    %s[fail]%s %s\n' "$C_RED" "$C_OFF" "$*" >&2; }
die()  { fail "$*"; exit 1; }

# Printed when a start-up step fails.
recovery_hints() {
  cat >&2 <<EOF

    What to try next:
      scripts/status.sh                    which service is down, and why
      docker compose logs --tail=80 backend   the backend's own error (same for postgres, frontend)
      scripts/start.sh                     safe to run again; it only starts what is missing
      docs/troubleshooting.md              known problems and fixes
    Nothing was deleted: your .env and the database volume are untouched.
EOF
}

# --- settings ----------------------------------------------------------------
# A setting the way Docker Compose sees it: the shell first, then .env, then $2.
env_get() {
  local key="$1" default="${2:-}" value=""
  if [ -n "${!key:-}" ]; then printf '%s' "${!key}"; return; fi
  if [ -f .env ]; then
    value="$(grep -E "^[[:space:]]*${key}=" .env | tail -n 1 | cut -d= -f2- | sed -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/")" || true
  fi
  printf '%s' "${value:-$default}"
}

BACKEND_PORT="$(env_get BACKEND_PORT 8000)"
API="http://127.0.0.1:${BACKEND_PORT}/api/v1"
DASHBOARD_URL="http://127.0.0.1:5173"
GRAFANA_URL="http://127.0.0.1:3000"
LOKI_URL_HOST="http://127.0.0.1:3100"

# --- prerequisites -----------------------------------------------------------
require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "'$1' is not installed. $2"
}

check_prerequisites() {
  case "$(uname -s)" in
    Linux) ;;
    MINGW*|MSYS*|CYGWIN*) die "This is a Windows shell. Open Ubuntu (WSL 2) and run the script there: see docs/install.md." ;;
    *) warn "Untested system '$(uname -s)'. CloudAttackLab is tested on Ubuntu in WSL 2 only." ;;
  esac
  require_cmd docker "Install Docker Engine inside Ubuntu: https://docs.docker.com/engine/install/ubuntu/"
  docker compose version >/dev/null 2>&1 || die "'docker compose' (the Compose v2 plugin) is missing. Install docker-compose-plugin."
  if ! docker info >/dev/null 2>&1; then
    if docker info 2>&1 | grep -qi "permission denied"; then
      die "Docker refused access. Run: sudo usermod -aG docker \$USER, then close and reopen the terminal."
    fi
    die "The Docker daemon is not running. Start it with: sudo service docker start"
  fi
  require_cmd curl "Install it with: sudo apt-get install -y curl"
  require_cmd python3 "Install it with: sudo apt-get install -y python3"
  PROJECT="$(compose_project_name)" || die "docker compose cannot read docker-compose.yml (run 'docker compose config' to see why)."
  LAB_PROJECT="$(compose_project_name -f "$LAB_COMPOSE_FILE")" || die "docker compose cannot read $LAB_COMPOSE_FILE."
  DB_VOLUME="${PROJECT}_pgdata"
}

# The Compose project name of the platform (or, with -f FILE, of that file).
compose_project_name() {
  docker compose "$@" config --format json 2>/dev/null \
    | python3 -c 'import json, sys; print(json.load(sys.stdin)["name"])'
}

require_env_file() {
  [ -f .env ] || die "No .env file. Run scripts/setup.sh first (it creates one), or: cp .env.example .env"
}

# --- Docker state ------------------------------------------------------------
# "running", "healthy", "unhealthy", "exited", ... or "missing", for a platform service.
service_state() {
  local id
  id="$(docker compose ps -a -q "$1" 2>/dev/null | head -n 1)"
  [ -n "$id" ] || { echo missing; return; }
  # A stopped container keeps its last health status, so only trust it while running.
  docker inspect -f '{{if and .State.Running .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$id" 2>/dev/null || echo missing
}

# Containers of the old, separate monitoring project (before the monitoring profile).
legacy_monitoring_hint() {
  local old
  old="$(docker ps -a -q --filter label=com.docker.compose.project=cloudattacklab-monitoring)"
  [ -n "$old" ] || return 0
  warn "Found containers of the old 'cloudattacklab-monitoring' project. Monitoring is now the"
  warn "'monitoring' profile of the main project. Remove the old ones (they hold no volumes) with:"
  warn "  docker compose -p cloudattacklab-monitoring down"
}

monitoring_requested() {
  # True when the monitoring profile is on through COMPOSE_PROFILES (shell or .env).
  case ",$(env_get COMPOSE_PROFILES)," in *,monitoring,*) return 0 ;; esac
  return 1
}

monitoring_running() {
  [ "$(service_state loki)" = running ] || [ "$(service_state grafana)" = running ]
}

db_volume_exists() {
  docker volume inspect "$DB_VOLUME" >/dev/null 2>&1
}

# A TCP port on 127.0.0.1 that something already listens on.
port_in_use() {
  if command -v ss >/dev/null 2>&1; then
    ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1\$"
  else
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
  fi
}

# --- HTTP --------------------------------------------------------------------
# wait_for_url URL SECONDS LABEL [EXPECTED_TEXT]
wait_for_url() {
  local url="$1" timeout="$2" label="$3" expect="${4:-}" waited=0 body
  while :; do
    if body="$(curl -fsS --max-time 3 "$url" 2>/dev/null)"; then
      if [ -z "$expect" ] || printf '%s' "$body" | grep -q "$expect"; then
        ok "$label answers at $url"
        return 0
      fi
    fi
    if [ "$waited" -ge "$timeout" ]; then
      fail "$label did not answer at $url within ${timeout}s"
      return 1
    fi
    sleep 2; waited=$((waited + 2))
  done
}

# --- API login ------------------------------------------------------------------
# Every endpoint but /health needs a dashboard login. The scripts log in once as
# the admin from .env (CAL_ADMIN_USERNAME / CAL_ADMIN_PASSWORD, or the same names
# exported in the shell) and keep the session in a private cookie jar that is
# deleted when the script exits. The password is sent in the request body on
# stdin, never on the command line.
API_JAR=""; API_CSRF=""
env_value() {  # env_value KEY: from the shell, else from .env
  local key="$1" value="${!1:-}"
  if [ -z "$value" ] && [ -f .env ]; then
    value="$(grep -E "^${key}=" .env | tail -n 1 | cut -d= -f2- | tr -d '')"
  fi
  printf '%s' "$value"
}
api_login() {
  [ -n "$API_JAR" ] && return 0
  local user pass body code
  user="$(env_value CAL_ADMIN_USERNAME)"; pass="$(env_value CAL_ADMIN_PASSWORD)"
  if [ -z "$user" ] || [ -z "$pass" ]; then
    fail "CAL_ADMIN_USERNAME / CAL_ADMIN_PASSWORD are not set (in .env or the shell); the API needs a login."
    return 1
  fi
  API_JAR="$(mktemp)"; chmod 600 "$API_JAR"
  trap 'rm -f "$API_JAR"' EXIT
  body="$(USER_NAME="$user" USER_PASS="$pass" python3 -c 'import json, os; print(json.dumps({"username": os.environ["USER_NAME"], "password": os.environ["USER_PASS"]}))')"
  code="$(printf '%s' "$body" | curl -sS --max-time 10 -o /dev/null -w '%{http_code}' -c "$API_JAR"     -H 'Content-Type: application/json' --data @- "$API/auth/login")" || code=000
  if [ "$code" != 200 ]; then
    fail "Could not log in to the API as '$user' (HTTP $code). Check CAL_ADMIN_USERNAME / CAL_ADMIN_PASSWORD."
    rm -f "$API_JAR"; API_JAR=""
    return 1
  fi
  API_CSRF="$(awk '$6 == "cal_csrf" {print $7}' "$API_JAR")"
}

api_get()  { api_login || return 1; curl -fsS --max-time 10 -b "$API_JAR" "$API$1"; }
# POST and print the body; a non-2xx answer prints the body and fails.
api_post() {
  local path="$1" body="${2:-}" timeout="${3:-30}" out code
  api_login || return 1
  out="$(mktemp)"
  local args=(-sS --max-time "$timeout" -o "$out" -w '%{http_code}' -X POST -H 'Content-Type: application/json'
              -b "$API_JAR" -H "X-CSRF-Token: $API_CSRF")
  if [ -n "$body" ]; then args+=(--data "$body"); fi
  code="$(curl "${args[@]}" "$API$path")" || { rm -f "$out"; return 1; }
  cat "$out"; rm -f "$out"
  [ "${code:0:1}" = 2 ]
}

# Two kinds of lab come back from GET /labs:
#   - bundled labs (environment "docker"): ShopCloud and the test container from
#     lab/docker-compose.lab.yml, which the backend starts, stops and resets;
#   - a registered target's lab (environment "external", named "<target> (external)"):
#     it only holds that target's runs. Its application runs on its own, so it has
#     no Start or Stop, and the scripts never treat it as "the lab".
#
# Reads JSON on stdin and prints labs as "id<TAB>name<TAB>status" lines, in the
# API's order (oldest first). Filters can be combined:
#   lab_lines                one line per lab in a list
#   lab_lines one            the single lab object on stdin
#   lab_lines active         only labs that are running, degraded or starting
#   lab_lines bundled        only bundled labs
#   lab_lines external       only registered targets' labs
#   lab_lines active bundled both
lab_lines() {
  python3 -c '
import json, sys
data = json.load(sys.stdin)
filters = set(sys.argv[1:])
for lab in ([data] if "one" in filters else data):
    external = lab.get("environment", "docker") == "external"
    if "active" in filters and lab["status"] not in ("running", "degraded", "starting"):
        continue
    if ("bundled" in filters and external) or ("external" in filters and not external):
        continue
    print("\t".join([str(lab["id"]), lab["name"], lab["status"]]))
' "$@"
}

# Reads JSON on stdin; prints THE bundled lab as "id<TAB>name<TAB>status", or nothing.
# That is the active bundled lab (the backend allows one at a time), otherwise the
# newest bundled lab. Registered targets' labs are never chosen, however new.
pick_bundled_lab() {
  python3 -c '
import json, sys
labs = [l for l in json.load(sys.stdin) if l.get("environment", "docker") != "external"]
active = [l for l in labs if l["status"] in ("running", "degraded", "starting")]
chosen = (active or labs or [None])[-1]
if chosen:
    print("\t".join([str(chosen["id"]), chosen["name"], chosen["status"]]))
'
}

# The bundled lab from the backend (see pick_bundled_lab), or nothing when there is none.
bundled_lab() {
  local labs
  labs="$(api_get /labs)" || return 1
  printf '%s' "$labs" | pick_bundled_lab
}

# Kept for anything that still calls it: it is the bundled lab now, never a target's lab.
latest_lab() { bundled_lab; }

# Stops every active bundled lab through the backend and prints what it did.
# Registered targets' labs are listed but never stopped: their applications run on
# their own. Returns 0 when all went through, 1 when the backend refused to stop a
# bundled lab, 2 when the labs could not be read.
stop_bundled_labs() {
  local labs id name rc=0 targets
  labs="$(api_get /labs)" || return 2
  while IFS=$'\t' read -r id name _; do
    [ -n "$id" ] || continue
    if api_post "/labs/$id/stop" "" 120 >/dev/null; then
      ok "Lab '$name' stopped through the backend"
    else
      warn "The backend could not stop lab '$name'; its containers are stopped directly."
      rc=1
    fi
  done < <(printf '%s' "$labs" | lab_lines active bundled)
  targets="$(printf '%s' "$labs" | lab_lines external | cut -f2 | paste -sd ',' - | sed 's/,/, /g')"
  [ -z "$targets" ] || info "Not stopped (registered targets run outside CloudAttackLab): $targets"
  return "$rc"
}

# Names of running containers of the platform's and the lab's Compose projects,
# by their project label (not by name, so another project whose name merely starts
# the same way is never counted).
running_project_containers() {
  local project
  for project in "$PROJECT" "$LAB_PROJECT"; do
    [ -n "$project" ] || continue
    docker ps --filter "label=com.docker.compose.project=$project" --format '{{.Names}}'
  done
}

# Removes one container together with its anonymous volumes (`docker rm -f -v`), for
# throwaway containers such as scripts/test.sh's PostgreSQL. Named volumes are never
# removed by `rm -v`, and nothing else is touched. Returns 1, with a warning, if one
# of the container's anonymous volumes is still there afterwards.
remove_container_with_volumes() {
  local name="$1" vols v left="" _
  docker container inspect "$name" >/dev/null 2>&1 || return 0
  vols="$(docker container inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}' "$name" 2>/dev/null)" || vols=""
  docker rm -f -v "$name" >/dev/null 2>&1 || true
  for v in $vols; do
    [[ "$v" =~ ^[0-9a-f]{64}$ ]] || continue  # anonymous volumes only
    for _ in 1 2 3 4 5 6 7 8 9 10; do  # a --rm container may still be removing itself
      docker volume inspect "$v" >/dev/null 2>&1 || continue 2
      sleep 1
    done
    left="$left $v"
  done
  [ -z "$left" ] || { warn "Anonymous volume(s) of $name were not removed:$left"; return 1; }
}

# Prints the registered targets' labs as "    Registered target lab 'name': status" lines.
print_target_labs() {
  printf '%s' "$1" | lab_lines external | while IFS=$'\t' read -r _ name status; do
    info "Registered target lab '$name': $status (runs outside CloudAttackLab; see Target Management)"
  done
}

# Starts a lab through the backend (it builds ShopCloud on first use; can take minutes).
start_lab() {
  local id="$1" name="$2"
  info "Starting lab '$name' (ShopCloud and the test container). The first start builds ShopCloud's image."
  if api_post "/labs/$id/start" "" 600 >/dev/null; then
    ok "Lab '$name' is running"
  else
    fail "The backend could not start lab '$name'. Open the Lab page in the dashboard for the reason, or run scripts/status.sh."
    return 1
  fi
}
