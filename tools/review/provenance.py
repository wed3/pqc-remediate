"""Independent, opt-in GitHub API reads. Imported metadata never establishes trust."""

import datetime as dt
import re
import subprocess
from github import REPO, api

WORKFLOW = ".github/workflows/compatibility-testing.yml"
REPRODUCTION = ".github/workflows/evidence-reproduction.yml"
TRUSTED_REF = "main"


def timestamp(value):
    return int(dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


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
            and run["path"] in (WORKFLOW, REPRODUCTION)
            and run["head_branch"] == TRUSTED_REF
            and run["event"] in ("schedule", "workflow_dispatch", "push")
            and run["head_sha"] == record["commit"]
            and run["status"] == "completed" and run["conclusion"] == "success"
            and record.get("run_attempt") == attempt
            and timestamp(run["run_started_at"]) <= record["timestamp"]
            <= timestamp(artifact["created_at"]) <= timestamp(run["updated_at"])
            and timestamp(run["run_started_at"]) <= timestamp(artifact["created_at"])
            and artifact["workflow_run"]["id"] == int(run_id)
            and artifact["workflow_run"]["head_sha"] == record["commit"]
            and artifact["expired"] is False
            and artifact["digest"] == "sha256:" + archive["sha256"]
            and 0 < jobs["total_count"] == len(jobs["jobs"]) <= 100
            and all(j["conclusion"] == "success" and j["status"] == "completed"
                    and j["run_id"] == int(run_id) and j["head_sha"] == record["commit"]
                    for j in jobs["jobs"])
            and ((run["path"] == WORKFLOW
                  and any(j["name"] == "report" for j in jobs["jobs"])
                  and any(j["name"].startswith("laboratory (") for j in jobs["jobs"]))
                 or (run["path"] == REPRODUCTION
                     and re.fullmatch(r"[1-9][0-9]{0,19}", record.get("reproduction_of", ""))
                     and record["reproduction_of"] != run_id
                     and any(j["name"] == "reproduce" for j in jobs["jobs"])))
        )
        if not valid:
            missing.append("GitHub repository/workflow/ref/commit/attempt/jobs/archive binding failed")
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError):
        missing.append("GitHub provenance unavailable or incomplete")
    return missing
