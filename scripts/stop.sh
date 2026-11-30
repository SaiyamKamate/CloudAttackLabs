#!/usr/bin/env bash
# Stop every CloudAttackLab container: the lab, the monitoring stack and the platform.
#
#   scripts/stop.sh
#
# Keeps everything: containers are stopped, not removed, and the database volume,
# your .env and the built images stay. Start again with scripts/start.sh.
#
# The lab is stopped through the backend when it answers, so the dashboard's lab
# status stays right; otherwise directly with Docker Compose (the backend then
# corrects the status the next time the lab is read). Registered targets are never
# stopped: they run on their own, outside CloudAttackLab.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

case "${1:-}" in
  "") ;;
  -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) die "Unknown option: $1 (scripts/stop.sh takes none)" ;;
esac

step "Checking prerequisites"
check_prerequisites
ok "Docker is running"

step "Stopping the lab"
# Only bundled labs are stopped. A registered target's lab is never stopped: its
# application runs on its own, outside CloudAttackLab (stop_bundled_labs lists it).
backend_used=false
if curl -fsS --max-time 3 "$API/health" >/dev/null 2>&1 && api_login; then
  backend_used=true
  rc=0; stop_bundled_labs || rc=$?
  if [ "$rc" -eq 2 ]; then
    warn "Could not list labs from the backend."
    backend_used=false
  fi
fi
# Also catches containers left by a lab the backend no longer knows about, a lab the
# backend refused to stop, and Falco.
docker compose -f "$LAB_COMPOSE_FILE" --profile falco stop >/dev/null 2>&1 || true
$backend_used || info "Stopped the lab's containers directly (the backend was not reachable)."
ok "No lab container is running"

step "Stopping the platform and the monitoring stack"
if docker compose --profile monitoring stop; then
  ok "Stopped. Data kept: database volume, .env, images."
else
  die "docker compose stop failed (the reason is just above)."
fi

left="$(running_project_containers || true)"
if [ -n "$left" ]; then
  warn "Still running: $(echo "$left" | tr '\n' ' ')"
  exit 1
fi
ok "Nothing from CloudAttackLab is running. Start again with scripts/start.sh"
