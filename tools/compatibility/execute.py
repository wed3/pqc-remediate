"""Run selected observations sequentially without host mounts or published ports."""

import json
import os
import platform
import subprocess as sp
import sys
import time
from pathlib import Path
from generate_scenarios import ROOT, POLICY, options, select, require

HERE = Path(__file__).resolve().parent
ARCH = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), platform.machine())


def call(*args, timeout=120, **kw):
    return sp.run(args, text=True, check=True, timeout=timeout, **kw)


def resolve_image(s):
    name = s["distro"]
    vendor = "debian" if name.startswith("debian") else "ubuntu"
    image = vendor + ":" + POLICY["vendors"][vendor]["releases"][s["release"]]["version"]
    require(ARCH == s["arch"], "native target required")
    call("docker", "pull", "--quiet", image, stdout=sp.PIPE, timeout=300)
    return call("docker", "image", "inspect", "--format", "{{.Id}}", image, stdout=sp.PIPE).stdout.strip()


def container(s, keep, image):
    cid = call(
        "docker",
        "run",
        "-d",
        "--platform",
        "linux/" + ARCH,
        "--pids-limit",
        "512",
        "--security-opt=no-new-privileges",
        "-w",
        "/lab",
        image,
        "sleep",
        "1800",
        stdout=sp.PIPE,
        timeout=300,
    ).stdout.strip()
    ok = False
    try:
        for file in [
            HERE / "guest.py",
            HERE / "measure.py",
            HERE / "provision.sh",
            ROOT / "tools/discovery/lifecycle.py",
            ROOT / "compatibility/distributions.json",
        ]:
            call("docker", "cp", str(file), cid + ":/lab/")
        call(
            "docker",
            "exec",
            cid,
            "bash",
            "provision.sh",
            ARCH,
            s["release"],
            s["baseline"],
            "container",
            s["family"],
            timeout=800,
            capture_output=True,
        )
        result = json.loads(
            call(
                "docker",
                "exec",
                "-i",
                cid,
                "python3",
                "-B",
                "guest.py",
                input=json.dumps(s),
                stdout=sp.PIPE,
                timeout=700,
            ).stdout
        )
        result["image"] = call(
            "docker", "inspect", "--format", "{{.Image}}", cid, stdout=sp.PIPE
        ).stdout.strip()
        ok = result["status"] in ("measured", "control")
        return result
    finally:
        if ok or not keep or os.getenv("CI"):
            call("docker", "rm", "-f", cid, stdout=sp.DEVNULL)
        else:
            call("docker", "stop", cid)
            print("Preserved stopped container", cid, file=sys.stderr)


def main():
    from observations import finalize, summary
    from evidence import recent, validate, code_hash

    parser = options()
    parser.add_argument("--keep-failed", action="store_true")
    parser.add_argument("--output", type=Path, default=Path("observations"))
    parser.add_argument("--incremental", type=Path)
    parser.add_argument("--vm", action="store_true")
    parser.add_argument("--expected-before", type=Path, help="require exact fresh VM inventory before changes")
    parser.add_argument(
        "--allow-empty", action="store_true", help="Matrix shard may not contain the selected ID"
    )
    args = parser.parse_args()
    if args.expected_before:
        require(args.vm, "exact starting inventory requires VM mode")
        from generate_scenarios import load
        args.expected_before = load(args.expected_before)
        require(isinstance(args.expected_before, dict) and args.expected_before
                and all(isinstance(k, str) and isinstance(v, str) for k, v in args.expected_before.items()),
                "invalid expected inventory")
    scenarios = select(args)
    require(scenarios or args.allow_empty, "unknown scenario")
    commit = call("git", "rev-parse", "HEAD", stdout=sp.PIPE).stdout.strip()
    args.output.mkdir(parents=True, exist_ok=True)
    now = int(time.time())
    rows = []
    for s in scenarios:
        if not s["eligible"] and s["family"] != "configuration":
            result = dict(
                status="blocked_security_lifecycle",
                reason=",".join(
                    sorted(
                        {
                            x["status"]
                            for p in s["changes"].values()
                            for x in p["sources"]
                            if not x["eligible"]
                        }
                    )
                ),
            )
        elif (
            s["arch"] != ARCH or (args.baseline == "cloud" and not args.vm) or (args.vm and ARCH != "amd64")
        ):
            result = dict(status="unavailable_packages", reason="requires native runner or cloud VM")
        else:
            try:
                if args.vm:
                    from virtual import virtual

                    result = virtual(s, args)
                else:
                    image = resolve_image(s)
                    if args.incremental and recent(args.incremental, s, now, image):
                        result = dict(status="deferred", reason="recent container measurement, no retest")
                    else:
                        result = container(s, args.keep_failed, image)
            except sp.CalledProcessError as exc:
                result = dict(
                    status="infrastructure_failure",
                    reason="guest process failed",
                    detail=((exc.stdout or "")[-400:] + (exc.stderr or "")[-500:]),
                )
            except Exception as exc:
                result = dict(status="infrastructure_failure", reason=str(exc)[:250])
        row = finalize(s, result, commit, ARCH, now)
        row["code_hash"] = code_hash()
        validate(row, now)
        if args.incremental and not args.vm and row["status"] == "measured":
            args.incremental.mkdir(parents=True, exist_ok=True)
            require(not args.incremental.is_symlink(), "unsafe cache")
            import tempfile

            with tempfile.NamedTemporaryFile(mode="w", dir=args.incremental, delete=False) as temp:
                json.dump(row, temp, sort_keys=True)
            os.replace(temp.name, args.incremental / (s["id"] + ".json"))
        rows.append(row)
        (args.output / (s["id"] + ".json")).write_text(json.dumps(row, sort_keys=True, indent=2))
    summary(rows, args.output)
    return int(
        any(
            r["status"] not in ("measured", "control", "blocked_security_lifecycle", "deferred")
            for r in rows
        )
    )


if __name__ == "__main__":
    sys.exit(main())
