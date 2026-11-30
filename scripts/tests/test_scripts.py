"""Regression tests for the shell helpers in scripts/lib.sh.

Each test runs the real lib.sh in bash, with the API (api_get / api_post) and
`docker` replaced by small shell functions, so no backend or Docker is needed.
Run with: python -m pytest scripts/tests   (scripts/test.sh runs them too).
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
LIB = SCRIPTS / "lib.sh"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def lab(id_, name, status, environment="docker"):
    row = {"id": id_, "name": name, "target": "shopcloud", "status": status,
           "created_at": "2026-11-30T00:00:00Z", "updated_at": "2026-11-30T00:00:00Z"}
    if environment is not None:
        row["environment"] = environment
    return row


# The API lists labs oldest first; a registered target's lab is usually the newest.
BUNDLED_STOPPED = lab("b1", "default", "stopped")
TARGET_RUNNING = lab("t1", "itest-shop (external)", "running", "external")


def bash(script: str, tmp_path: Path, labs=None, env=None) -> subprocess.CompletedProcess:
    """Source lib.sh, stub the API, then run `script`."""
    (tmp_path / "labs.json").write_text(json.dumps(labs if labs is not None else []), encoding="utf-8")
    prelude = f"""
source '{LIB}'
set +e
CALLS='{tmp_path / "calls.log"}'; : > "$CALLS"
api_login() {{ return 0; }}
api_get() {{ echo "GET $1" >> "$CALLS"; [ -n "${{FAIL_GET:-}}" ] && return 1; cat '{tmp_path / "labs.json"}'; }}
api_post() {{ echo "POST $1" >> "$CALLS"; [ -n "${{FAIL_POST:-}}" ] && return 1; echo '{{}}'; }}
"""
    return subprocess.run(["bash", "-c", prelude + script], capture_output=True, text=True,
                          env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), **(env or {})}, timeout=60)


def calls(tmp_path: Path) -> list[str]:
    return (tmp_path / "calls.log").read_text(encoding="utf-8").splitlines()


# --- 1. the bundled lab, not the newest lab --------------------------------------------
def test_the_newest_lab_being_a_registered_target_does_not_make_it_the_lab(tmp_path):
    # Was: latest_lab picked the newest lab, i.e. the target's, so start.sh --lab and
    # setup.sh never started the bundled lab once a target was registered.
    result = bash("bundled_lab; echo; latest_lab", tmp_path, [BUNDLED_STOPPED, TARGET_RUNNING])
    assert result.stdout.split("\n")[:3] == ["b1\tdefault\tstopped", "", "b1\tdefault\tstopped"]


def test_the_active_bundled_lab_wins_over_a_newer_stopped_one(tmp_path):
    labs = [lab("b1", "default", "running"), lab("b2", "second", "stopped"), TARGET_RUNNING]
    assert bash("bundled_lab", tmp_path, labs).stdout == "b1\tdefault\trunning\n"


def test_otherwise_the_newest_bundled_lab(tmp_path):
    labs = [lab("b1", "default", "stopped"), lab("b2", "second", "created"), TARGET_RUNNING]
    assert bash("bundled_lab", tmp_path, labs).stdout == "b2\tsecond\tcreated\n"


def test_only_registered_targets_means_no_bundled_lab(tmp_path):
    # setup.sh then creates the bundled lab "default" instead of reusing the target's lab.
    result = bash('lab="$(bundled_lab)"; echo "rc=$? lab=[$lab]"', tmp_path, [TARGET_RUNNING])
    assert result.stdout.strip() == "rc=0 lab=[]"


def test_a_lab_without_an_environment_field_counts_as_bundled(tmp_path):
    assert bash("bundled_lab", tmp_path, [lab("b1", "default", "running", None)]).stdout == "b1\tdefault\trunning\n"


def test_bundled_lab_fails_when_the_labs_cannot_be_read(tmp_path):
    result = bash('bundled_lab; echo "rc=$?"', tmp_path, [BUNDLED_STOPPED], env={"FAIL_GET": "1"})
    assert result.stdout.strip() == "rc=1"


def test_lab_lines_filters(tmp_path):
    labs = [lab("b1", "default", "running"), lab("b2", "old", "stopped"), TARGET_RUNNING]
    script = ("api_get /labs | lab_lines active bundled; echo --; api_get /labs | lab_lines external; echo --; "
              "api_get /labs | lab_lines active; echo --; api_get /labs | lab_lines | wc -l")
    out = bash(script, tmp_path, labs).stdout.split("--\n")
    assert out[0] == "b1\tdefault\trunning\n"
    assert out[1] == "t1\titest-shop (external)\trunning\n"
    assert out[2] == "b1\tdefault\trunning\nt1\titest-shop (external)\trunning\n"
    assert out[3].strip() == "3"


def test_the_scripts_use_the_bundled_lab():
    for name in ("setup.sh", "start.sh", "status.sh"):
        text = (SCRIPTS / name).read_text(encoding="utf-8")
        assert "latest_lab" not in text, name
        assert "bundled_lab" in text, name


# --- 2. stop.sh never stops a registered target's lab -----------------------------------
def test_stop_stops_only_bundled_labs_and_names_the_targets(tmp_path):
    labs = [lab("b1", "default", "running"), TARGET_RUNNING, lab("t2", "other (external)", "stopped", "external")]
    result = bash('stop_bundled_labs; echo "rc=$?"', tmp_path, labs)
    assert [c for c in calls(tmp_path) if c.startswith("POST")] == ["POST /labs/b1/stop"]
    assert "Lab 'default' stopped through the backend" in result.stdout
    assert "Not stopped (registered targets run outside CloudAttackLab): itest-shop (external), other (external)" in result.stdout
    assert "could not stop" not in result.stdout + result.stderr
    assert result.stdout.strip().endswith("rc=0")


def test_stop_with_only_a_target_running_sends_no_stop(tmp_path):
    result = bash('stop_bundled_labs; echo "rc=$?"', tmp_path, [BUNDLED_STOPPED, TARGET_RUNNING])
    assert [c for c in calls(tmp_path) if c.startswith("POST")] == []
    assert result.stdout.strip().endswith("rc=0")
    assert "could not stop" not in result.stdout + result.stderr


def test_stop_reports_a_refused_bundled_lab(tmp_path):
    result = bash('stop_bundled_labs; echo "rc=$?"', tmp_path, [lab("b1", "default", "running")], env={"FAIL_POST": "1"})
    assert "The backend could not stop lab 'default'" in result.stderr
    assert result.stdout.strip().endswith("rc=1")


def test_stop_reports_unreadable_labs(tmp_path):
    result = bash('stop_bundled_labs; echo "rc=$?"', tmp_path, [lab("b1", "default", "running")], env={"FAIL_GET": "1"})
    assert result.stdout.strip().endswith("rc=2")


def test_still_running_containers_are_found_by_project_label_not_name_prefix(tmp_path):
    # Was: grep "^(project|lab-project)-" on names, so another Compose project whose
    # name starts the same way (calitest-shop vs calitest) counted as "still running".
    script = """
PROJECT=calitest; LAB_PROJECT=calitest-lab
docker() { echo "docker $*" >> "$CALLS"; case "$*" in
  *project=calitest-lab*) echo calitest-lab-shopcloud-1 ;;
  *project=calitest\\ *|*project=calitest) echo calitest-backend-1 ;;
esac; }
running_project_containers
"""
    result = bash(script, tmp_path)
    assert result.stdout.split() == ["calitest-backend-1", "calitest-lab-shopcloud-1"]
    assert calls(tmp_path) == [
        "docker ps --filter label=com.docker.compose.project=calitest --format {{.Names}}",
        "docker ps --filter label=com.docker.compose.project=calitest-lab --format {{.Names}}",
    ]


# --- 3. test.sh --postgres removes its anonymous volume --------------------------------
ANON = "a" * 64


def docker_stub(volume_survives: bool) -> str:
    return f"""
sleep() {{ :; }}
docker() {{ echo "docker $*" >> "$CALLS"; case "$1 $2" in
  "container inspect") [ "$3" = -f ] && echo "{ANON} named_volume " ; return 0 ;;
  "rm -f") return 0 ;;
  "volume inspect") [ "$3" = {ANON} ] && {'return 0' if volume_survives else 'return 1'}; return 0 ;;
esac; }}
"""


def test_the_throwaway_postgres_is_removed_with_its_anonymous_volume(tmp_path):
    result = bash(docker_stub(False) + 'remove_container_with_volumes cloudattacklab-migration-test; echo "rc=$?"',
                  tmp_path)
    assert "docker rm -f -v cloudattacklab-migration-test" in calls(tmp_path)
    # Only the container's own anonymous volume is checked; nothing is removed by name.
    assert not any(c.startswith("docker volume rm") for c in calls(tmp_path))
    assert f"docker volume inspect {ANON}" in calls(tmp_path)
    assert "docker volume inspect named_volume" not in calls(tmp_path)
    assert result.stdout.strip() == "rc=0"


def test_a_left_over_anonymous_volume_is_reported(tmp_path):
    result = bash(docker_stub(True) + 'remove_container_with_volumes cloudattacklab-migration-test; echo "rc=$?"',
                  tmp_path)
    assert f"were not removed: {ANON}" in result.stderr
    assert result.stdout.strip() == "rc=1"


def test_a_missing_container_is_not_an_error(tmp_path):
    script = 'docker() { echo "docker $*" >> "$CALLS"; return 1; }; remove_container_with_volumes nothing-here; echo "rc=$?"'
    result = bash(script, tmp_path)
    assert result.stdout.strip() == "rc=0"
    assert calls(tmp_path) == ["docker container inspect nothing-here"]


def test_test_sh_cleans_up_with_volumes():
    text = (SCRIPTS / "test.sh").read_text(encoding="utf-8")
    assert 'remove_container_with_volumes "$PG_CONTAINER"' in text
    assert 'docker rm -f "$PG_CONTAINER"' not in text
