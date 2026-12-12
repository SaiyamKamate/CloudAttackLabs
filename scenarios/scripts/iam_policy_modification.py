"""Scenario script: suspicious IAM policy modification (AWS IAM lab only).

Runs inside the backend. It gets an IamScenarioHandle with fixed operations only
(backend/app/cloud_lab/handle.py): it cannot name a role, a policy or a document,
and cannot reach an AWS client. It returns its summary as a dict; `exit_code` 0
means the marker was written and its effect observed.
"""


def run(handle):
    before = handle.probe()
    write = handle.write_marker()
    if not write["ok"]:
        return {"exit_code": 1, "probes_before": before, "write": write, "probes_after": None,
                "error": write.get("error") or "the marker was not written"}
    after = handle.wait_for_marker_effect()
    return {
        "exit_code": 0 if after["matched"] else 1,
        "probes_before": before,
        "write": write,
        "probes_after": after,
        "error": None if after["matched"] else "the marker's effect was not observed within the probe budget",
    }
