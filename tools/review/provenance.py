"""Independent, opt-in GitHub API reads. Imported metadata never establishes trust."""

import json
import re
import subprocess

REPO = "wed3/pqc-remediate"
WORKFLOW = ".github/workflows/compatibility-testing.yml"
TRUSTED_REF = "main"


def api(endpoint):
    result = subprocess.run(["gh", "api", "--hostname", "github.com", f"repos/{REPO}/{endpoint}"],
                            check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=30)
    if len(result.stdout) > 2 * 1024**2:
        raise ValueError("oversized GitHub metadata")
    return json.loads(result.stdout)


def check(record, archive, get=api):
    missing = []
    run_id = record.get("workflow", "")
    if not re.fullmatch(r"[1-9][0-9]{0,19}", run_id):
        return ["missing GitHub run identity"]
    if not archive or not re.fullmatch(r"[1-9][0-9]{0,19}\.zip", archive["name"]):
        return ["archive must be named with independently checked artifact ID"]
    try:
        run = get(f"actions/runs/{run_id}")
        artifact = get(f"actions/artifacts/{archive['name'][:-4]}")
        attempt = run["run_attempt"]
        jobs = get(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
        valid = (
            run["repository"]["full_name"] == REPO
            and run["head_repository"]["full_name"] == REPO
            and run["path"] == WORKFLOW
            and run["head_branch"] == TRUSTED_REF
            and run["event"] in ("schedule", "workflow_dispatch", "push")
            and run["head_sha"] == record["commit"]
            and run["status"] == "completed" and run["conclusion"] == "success"
            and record.get("run_attempt") == attempt
            and artifact["workflow_run"]["id"] == int(run_id)
            and artifact["workflow_run"]["head_sha"] == record["commit"]
            and artifact["expired"] is False
            and artifact["digest"] == "sha256:" + archive["sha256"]
            and 0 < jobs["total_count"] == len(jobs["jobs"]) <= 100
            and all(j["conclusion"] == "success" and j["status"] == "completed"
                    and j["run_id"] == int(run_id) and j["head_sha"] == record["commit"]
                    for j in jobs["jobs"])
            and any(j["name"] == "report" for j in jobs["jobs"])
            and any(j["name"].startswith("laboratory (") for j in jobs["jobs"])
        )
        if not valid:
            missing.append("GitHub repository/workflow/ref/commit/attempt/jobs/archive binding failed")
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError):
        missing.append("GitHub provenance unavailable or incomplete")
    return missing
