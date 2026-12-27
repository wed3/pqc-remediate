"""Run one independent QEMU overlay using the acceptance harness."""

import json
import os
import select
import subprocess as sp
import sys
from generate_scenarios import ROOT, require

sys.path.append(str(ROOT / "linux/tests/vm"))
import host



def persistent(result, reboot):
    return (
        result.get("C", result["D"])["ssh"] == reboot["ssh"]
        and result.get("C", result["D"])["tls"] == reboot["tls"]
        and reboot["state"] == result.get("after", result["before"])
        and reboot["boot"] != result["boot"]
        and reboot["profile"] == result["profile"]
        and "deleted" not in str(reboot["services"])
    )


def virtual(s, args):
    require(os.getuid() != 0 and __debug__ and not host.STATE.is_symlink(), "unprivileged VM host required")
    host.STATE.mkdir(parents=True, mode=0o700, exist_ok=True)
    acceleration = host.backend()
    result = dict(
        status="infrastructure_failure", environment=acceleration, reason="VM provisioning failed"
    )

    def exercise(g, args, distro, report, out):
        try:
            g.boot("boot.img", True)
        except RuntimeError:
            if g.accel != "kvm" or g.proc.poll() is None:
                raise
            # Only retry a failed initial launch. Never replay a transaction.
            g.accel = "tcg"
            result.update(environment="tcg", fallback="KVM exited before readiness")
            report["acceleration"] = "tcg"
            g.boot("boot.img", True)
        report["stage"] = "provision"
        result.update(image=report["digest"], guest="amd64", experiment=g.work.name)

        def remote(command, **kw):
            return g.remote("cd /lab && sudo " + command, timeout=1500, **kw)

        tree = host.run(
            "git",
            "archive",
            "HEAD",
            "tools/compatibility",
            "tools/discovery/lifecycle.py",
            "compatibility/distributions.json",
            cwd=ROOT,
            stdout=sp.PIPE,
        ).stdout
        g.remote(
            "sudo mkdir /lab && sudo tar xf - -C /lab && cd /lab && sudo cp tools/compatibility/*.py tools/compatibility/provision.sh tools/discovery/lifecycle.py compatibility/distributions.json .",
            input=tree,
        )

        def read(command):
            return json.loads(
                remote('python3 -B -c "from guest import *; ' + command + '"', stdout=sp.PIPE).stdout
            )

        result["cloud_state"] = read("print(json.dumps(state()))")
        remote(
            f'env NEEDRESTART_MODE=a bash provision.sh amd64 {s["release"]} {s["baseline"]} {g.work.name} {s["family"]}'
        )
        remote("systemctl enable --now nginx ssh")
        baseline = read("print(json.dumps(state()))")
        if getattr(args, "expected_before", None):
            require(baseline == args.expected_before, "fresh VM starting inventory differs; no transaction run")
        g.halt()

        def overlay(name):
            host.run(
                "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", "boot.img", name, cwd=g.work
            )
            g.boot(name)

        overlay("trial.img")
        report["stage"] = "transaction"
        session = sp.Popen(g.ssh + ["cat"], stdin=sp.PIPE, stdout=sp.PIPE)
        try:
            for marker in (b"before\n", b"after\n"):
                session.stdin.write(marker)
                session.stdin.flush()
                require(
                    select.select([session.stdout], [], [], 30)[0] and session.stdout.readline() == marker,
                    "administrative session lost",
                )
                if marker == b"before\n":
                    observation = json.loads(
                        remote(
                            "env NEEDRESTART_MODE=l python3 -B guest.py " + g.work.name,
                            input=json.dumps(s).encode(),
                            stdout=sp.PIPE,
                        ).stdout
                    )
                    result.update(observation)
            g.remote("true")
            result["continuity"] = True
        finally:
            session.terminate()
            session.wait(timeout=15)
        if result["status"] in ("measured", "control"):
            result.pop("reason", None)
            report["stage"] = "reboot"
            g.halt(reboot=True)
            g.boot("trial.img")
            reboot = read(
                "print(json.dumps(dict(probe(True,replay=True),state=state(),services=services(),profile=fingerprint(),boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip())))"
            )
            result["reboot"] = reboot
            result["persistent"] = persistent(result, reboot)
            require(result["persistent"], "persistence failed")
        report["stage"] = "restore"
        g.halt()
        overlay("restore.img")
        require(read("print(json.dumps(state()))") == baseline, "snapshot state mismatch")
        remote("test ! -e /lab/applied && systemctl is-active nginx && systemctl is-active ssh")
        result["snapshot_restored"] = True
        report["status"] = "PASSED"

    if not host.one(args, s["distro"], acceleration, exercise):
        result.update(
            status="service_regression" if result.get("installed") else "infrastructure_failure",
            reason="VM acceptance failed; see VM stage log",
        )
    return result
