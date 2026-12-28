"""Headless acceptance driver. No libvirt, tap, host SSH configuration or root."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess as sp
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[3]
STATE = Path(os.environ.get("PQC_VM_STATE", str(Path.home() / ".local/state/pqc-acceptance")))
IMAGES = {
    "debian12": ("cloud.debian.org/images/cloud/bookworm/latest", "debian-12-genericcloud-amd64.qcow2"),
    "debian13": ("cloud.debian.org/images/cloud/trixie/latest", "debian-13-genericcloud-amd64.qcow2"),
    "ubuntu2204": ("cloud-images.ubuntu.com/jammy/current", "jammy-server-cloudimg-amd64.img"),
    "ubuntu2404": ("cloud-images.ubuntu.com/noble/current", "noble-server-cloudimg-amd64.img"),
    "ubuntu2604": ("cloud-images.ubuntu.com/resolute/current", "resolute-server-cloudimg-amd64.img"),
}
TOOLS = "qemu-system-x86_64 qemu-img curl ssh ssh-keygen xorriso tar".split()


def run(*args, timeout=120, **kw):
    return sp.run(args, timeout=timeout, check=True, **kw)


def backend():
    try:
        with open("/dev/kvm", "rb+", buffering=0) as kvm:
            if fcntl.ioctl(kvm, 0xae00, 0) == 12:
                vm = fcntl.ioctl(kvm, 0xae01, 0)
                os.close(vm)
                return "kvm"
    except OSError:
        pass
    return "tcg"


def remove(path):
    if (path.parent != STATE or path.is_symlink() or not re.fullmatch("guest-[0-9a-f]{32}", path.name)
            or path.stat().st_uid != os.getuid()):
        return
    marker = path / "owner"
    if not marker.is_file() or marker.is_symlink():
        return
    with marker.open() as lock:
        if lock.read() != "pqc-vm-1:" + path.name:
            return
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        shutil.rmtree(path)


def image(distro, work, report):
    host, name = IMAGES[distro]
    bits = "512" if distro.startswith("debian") else "256"

    def fetch(file):
        report["fetch"] = file
        run("curl", "--proto", "=https", "--fail", "--silent", "--show-error",
            "--location", "--proto-redir", "=https", "--max-redirs", "4",
            "--retry", "2", "--max-time", "360", "--max-filesize", "2147483648",
            "-o", work / file, f"https://{host}/{file}", timeout=750)

    sums = "SHA" + bits + "SUMS"
    fetch(sums)
    digests = [line.split()[0] for line in (work / sums).read_text().splitlines()
               if line.split() and line.split()[-1].lstrip("*") in (name, "./" + name)]
    if len(digests) != 1 or not re.fullmatch("[a-f0-9]{%d}" % (int(bits)//4), digests[0]):
        raise ValueError("official image missing from HTTPS manifest")
    fetch(name)
    run("sha" + bits + "sum", "-c", "-", input=f"{digests[0]}  {name}\n", text=True, cwd=work)
    info = json.loads(run("qemu-img", "info", "--output=json", "-f", "qcow2", work/name, stdout=sp.PIPE).stdout)
    if "backing-filename" in info or info["virtual-size"] > 12 * 1024**3:
        raise ValueError("unexpected backing chain or image size")
    with (work/name).open("rb") as image_file:
        image_sha256 = hashlib.file_digest(image_file, "sha256").hexdigest()
    report.update(image=name, digest=digests[0], image_sha256=image_sha256,
                  image_source=f"https://{host}/{name}")
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", name, "boot.img", "12G", cwd=work)


class Guest:
    def __init__(self, work, accel):
        self.work, self.accel = work, accel
        self.proc = None
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work/"key")
        pub = (work/"key.pub").read_text().split()[:2]
        (work/"user-data").write_text("#cloud-config\n" + json.dumps({
            "users": [{"name": "tester", "shell": "/bin/bash", "lock_passwd": True,
                       "sudo": "ALL=(ALL) NOPASSWD:ALL", "ssh_authorized_keys": [" ".join(pub)]}],
            "ssh_pwauth": False, "disable_root": True, "package_update": False,
            "runcmd": [["touch", "/run/pqc-ready"]]}))
        (work/"meta-data").write_text(f"instance-id: {work.name}\nlocal-hostname: pqclab\n")
        run("xorriso", "-as", "mkisofs", "-quiet", "-V", "cidata", "-J", "-r",
            "-o", "seed.iso", "user-data", "meta-data", cwd=work)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = str(sock.getsockname()[1])
        self.ssh = ["ssh", "-F", "/dev/null", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
                    "-oStrictHostKeyChecking=accept-new", "-oGlobalKnownHostsFile=/dev/null",
                    "-oUserKnownHostsFile=" + str(work/"known"), "-oConnectTimeout=5",
                    "-oServerAliveInterval=10", "-oServerAliveCountMax=4", "-p", self.port,
                    "-i", str(work/"key"), "tester@127.0.0.1"]

    def remote(self, cmd, **kw):
        return run(*self.ssh, cmd, **kw)

    def boot(self, disk, first=False):
        self.proc = sp.Popen(["qemu-system-x86_64", "-name", self.work.name, "-no-reboot",
            "-smbios", "type=1,serial=" + self.work.name, "-accel", self.accel,
            "-cpu", "host" if self.accel == "kvm" else "max", "-smp", "2", "-m", "3072",
            "-display", "none", "-monitor", "none", "-serial", "file:" + str(time.time_ns()) + ".console",
            "-drive", f"file={disk},if=virtio,format=qcow2", "-drive", "file=seed.iso,if=virtio,format=raw,readonly=on",
            "-nic", "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:" + self.port + "-:22"],
            cwd=self.work, stdin=sp.DEVNULL)
        goal = "sudo test -f /run/pqc-ready" if first else "sudo systemctl is-active ssh"
        for _ in range(120 if self.accel == "tcg" else 45):
            if self.proc.poll() is not None:
                raise RuntimeError("QEMU exited before SSH")
            time.sleep(4)
            try:
                self.remote(goal, timeout=10, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
                return
            except (sp.CalledProcessError, sp.TimeoutExpired):
                continue
        raise TimeoutError("guest readiness")

    def halt(self, reboot=False):
        self.remote("sudo systemctl " + ("reboot" if reboot else "poweroff") + " --no-block")
        self.proc.wait(timeout=180)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=12)
            except sp.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()


def exercise(g, args, distro, report, out):
    g.boot("boot.img", True)
    report["stage"] = "provision"
    commit = run("git", "rev-parse", "HEAD", cwd=ROOT, stdout=sp.PIPE, text=True).stdout.strip()
    runid = os.environ.get("GITHUB_RUN_ID", "0")
    assert re.fullmatch("[a-f0-9]{40}", commit) and runid.isdecimal()
    paths = ["linux"]
    if getattr(args, "collect_v2", False) or getattr(args, "candidate_request", None):
        paths += ["tools/review/v2", "tools/review/inputs.py", "tools/compatibility/observations.py",
                  "tools/discovery", "compatibility/evidence-v2.schema.json", "compatibility/distributions.json"]
    tree = run("git", "archive", commit, *paths, cwd=ROOT, stdout=sp.PIPE).stdout
    g.remote("sudo mkdir /opt/pqc && sudo tar xf - -C /opt/pqc", input=tree)
    # Record the official image before installing instruments or services.
    g.remote("cd /opt/pqc && sudo ./linux/pqc-check.sh --json /opt/pqc/pre-provision.json --exit-zero",
             stdout=sp.DEVNULL, timeout=180)
    untouched = json.loads(g.remote("sudo cat /opt/pqc/pre-provision.json", stdout=sp.PIPE).stdout)
    report["official_image_audit"] = dict(summary=untouched["summary"], mode=untouched["mode"],
                                         production_authorized=False)
    report.update(commit=commit, workflow=runid, scenario=args.scenario,
                  package_recovery="SKIPPED", failure_recovery="SKIPPED", rollback="SKIPPED")

    def phase(name):
        report["stage"] = name
        command = (f"cd /opt/pqc && sudo python3 -B linux/tests/vm/acceptance.py "
                   f"{g.work.name} {distro} {name} {commit} {runid}")
        try:
            g.remote(command, timeout=2400)
        finally:
            response = g.remote("sudo cat /opt/pqc/result.json", stdout=sp.PIPE)
            payload = json.loads(response.stdout)
            if name == "package_recovery":
                report["commands"].update(payload.get("commands", {}))
                report["step"] = payload["step"]
                report["fault"] = payload.get("fault")
                report["package_recovery"] = payload.get("package_recovery", "FAILED")
            else:
                report.update(payload)

    phase("setup")
    if getattr(args, "candidate_request", None):
        from shlex import quote
        sys.path.insert(0, str(ROOT / "tools/review"))
        from inputs import read_file
        request = read_file(args.candidate_request, 2*1024**2)
        g.remote("sudo tee /opt/pqc/candidate-request.json >/dev/null", input=request)
        command = ("cd /opt/pqc && sudo env PYTHONPATH=tools/review python3 -B -m v2.execute "
                   f"--experiment {g.work.name} --request /opt/pqc/candidate-request.json "
                   + " ".join("--signer " + quote(signer) for signer in args.signer))
        g.remote(command, timeout=2400)
        payload = g.remote("sudo cat /opt/pqc/candidate-execution.zip", stdout=sp.PIPE).stdout
        if len(payload) > 256*1024**2:
            raise ValueError("candidate receipt exceeds output budget")
        (out/"candidate-execution.zip").write_bytes(payload)
        report["status"] = "CANDIDATE_EXECUTION_RECORDED_UNTRUSTED"
        return
    if getattr(args, "collect_v2", False):
        # No API credentials or imported code are forwarded to the guest.
        sys.path.insert(0, str(ROOT / "tools/review"))
        from v2.provenance import code_identity
        from v2.bundle import Bundle
        from v2.protocol import canonical
        code = code_identity(commit)
        job = os.environ["PQC_JOB_ID"]
        attempt = os.environ["GITHUB_RUN_ATTEMPT"]
        command = ("cd /opt/pqc && sudo env PYTHONPATH=tools/review python3 -B -m v2.collect "
                   f"--experiment {g.work.name} --commit {commit} --run {runid} --job {job} "
                   f"--attempt {attempt} --code {code} --execution {report['acceleration']} "
                   f"--image-source {report['image_source']} --image-sha256 {report['image_sha256']}")
        g.remote(command, timeout=900)
        payload = g.remote("sudo cat /opt/pqc/v2-control.zip", stdout=sp.PIPE).stdout
        if len(payload) > 64*1024**2:
            raise ValueError("v2 control exceeds output budget")
        archive_path = out / "v2-control.zip"
        archive_path.write_bytes(payload)
        bundle = Bundle(archive_path)
        try:
            bundle.verify_all()
            target = out / "v2"
            target.mkdir()
            (target / "objects").mkdir()
            (target / "manifest.json").write_bytes(canonical(bundle.manifest))
            for key in sorted(bundle.manifest["artifacts"]):
                (target / "objects" / key).write_bytes(bundle.read(key))
        finally:
            bundle.close()
        archive_path.unlink()
        report["v2_control"] = "fresh raw original-configuration controls; no transaction or acceptance qualification"
    if args.scenario == "smoke":
        report["status"] = "PASSED"
        return
    g.halt()
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", "boot.img", "case.img", cwd=g.work)
    g.boot("case.img")
    session = sp.Popen(g.ssh + ["cat"], stdin=sp.PIPE, stdout=sp.PIPE)
    try:
        import select
        for label in (b"before\n", b"after\n"):
            session.stdin.write(label)
            session.stdin.flush()
            assert select.select([session.stdout], [], [], 20)[0] and session.stdout.readline() == label
            if label.startswith(b"before"):
                phase(args.scenario)
        report["ssh_continuity"] = True
    finally:
        session.terminate()
        session.wait(timeout=10)
    g.remote("true")
    g.halt(reboot=True)
    g.boot("case.img")
    phase("persistence")
    if report.get("proposals"):
        (out/"proposed.json").write_text(json.dumps(report["proposals"], indent=2))
        run(sys.executable, ROOT/"linux/validate_evidence.py", out/"proposed.json")
    g.halt()
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", "boot.img", "restore.img", cwd=g.work)
    g.boot("restore.img")
    g.remote("cd /opt/pqc && sudo python3 -B linux/tests/vm/acceptance.py " +
             f"{g.work.name} {distro} snapshot {commit} {runid}")
    report["snapshot_restored"] = True
    if distro == "debian12" and args.scenario in ("full", "recovery") and report.get("actual"):
        phase("package_recovery")
    report["status"] = report["outcome"]


def one(args, distro, accel, exercise_guest=exercise):
    work = STATE / ("guest-" + uuid.uuid4().hex)
    work.mkdir(mode=0o700)
    lock = (work/"owner").open("x")
    fcntl.flock(lock, fcntl.LOCK_EX)
    lock.write("pqc-vm-1:" + work.name)
    lock.flush()
    out = STATE / "reports" / work.name
    out.mkdir(parents=True)
    report = dict(distro=distro, acceleration=accel, stage="image", status="INFRASTRUCTURE_BLOCKED")
    guest = None
    ok = False
    try:
        image(distro, work, report)
        if getattr(args,"expected_image_sha256",None) and report['image_sha256'] != args.expected_image_sha256:
            raise ValueError('fresh guest image differs from exact reproduction source')
        report["stage"] = "boot"
        guest = Guest(work, accel)
        exercise_guest(guest, args, distro, report, out)
        ok = True
    except Exception as error:
        if report["stage"] not in ("image", "boot", "provision", "setup"):
            report["status"] = "FAILED"
        report["error"] = type(error).__name__
        if isinstance(error, sp.CalledProcessError):
            report["error"] += " " + Path(error.cmd[0]).name + " " + str(error.returncode)
        import traceback
        traceback.print_exc()
    finally:
        if guest:
            guest.stop()
        lock.close()
        if ok or not args.keep_failed or os.getenv("CI"):
            remove(work)
        else:
            print("Preserved", work)
        for name in ("original_versions", "final_versions"):
            if name in report:
                report[name] = {n: v for n,v in report[name].items()
                                if n.startswith(("libssl", "openssl", "openssh", "nginx", "python3-apt"))}
        (out/"result.json").write_text(json.dumps(report, indent=2))
        print("Reports:", out)
        summary = {k: report.get(k) for k in ("distro","acceleration","status","stage","step","outcome","image","fetch",
                                              "ssh_continuity","snapshot_restored","error","fault")}
        for stage in ("initial", "final", "reboot"):
            summary[stage] = {k: report[stage][k] for k in ("ssh", "tls")} if stage in report else None
        for field in ("actual", "rollback", "idempotent", "strict_ssh", "failure_recovery", "package_recovery"):
            summary[field] = report.get(field)
        summary["last"] = list(report.get("commands", {}).items())[-1:]
        print(("::warning::" if ok and report["status"] != "PASSED" else "::notice::" if ok else "::error::") + json.dumps(summary))
        if os.getenv("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a") as f:
                print("reports=" + str(out), file=f)
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
                print("    " + json.dumps(summary), file=f)
    return ok


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check-host", action="store_true")
    mode.add_argument("--destroy", action="store_true")
    mode.add_argument("--all", action="store_true")
    mode.add_argument("--distro", choices=IMAGES)
    parser.add_argument("--keep-failed", action="store_true")
    parser.add_argument("--collect-v2", action="store_true", help="fresh raw controls in the disposable Actions guest")
    parser.add_argument("--candidate-request", type=Path, help="explicit operator request for disposable CLI execution")
    parser.add_argument("--signer", action="append", default=[])
    parser.add_argument("--expected-image-sha256")
    parser.add_argument("--scenario", choices=["smoke", "full", "migration", "recovery"], default="full")
    args = parser.parse_args()
    if args.expected_image_sha256 and not re.fullmatch('[0-9a-f]{64}',args.expected_image_sha256):
        parser.error('invalid independently expected image digest')
    if args.candidate_request and (os.getenv("GITHUB_ACTIONS") != "true" or not args.signer
                                  or not all(re.fullmatch(r'(?:[A-F0-9]{40}|[A-F0-9]{64})', s) for s in args.signer)):
        parser.error("candidate execution requires a disposable Actions runner and independent signing policy")
    if STATE.is_symlink():
        raise RuntimeError("unsafe state directory")
    if args.destroy:
        for path in STATE.glob("guest-*"):
            remove(path)
        return
    if args.collect_v2 and not all(re.fullmatch('[1-9][0-9]{0,19}', os.getenv(k, ''))
                                  for k in ('GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'PQC_JOB_ID')):
        parser.error("v2 collection requires independently identified Actions run, attempt and job")
    accel = backend()
    missing = [cmd for cmd in TOOLS + ["sha256sum", "sha512sum", "git"] if not shutil.which(cmd)]
    if sp.run([sys.executable, "-c", "import jsonschema"], stderr=sp.DEVNULL).returncode:
        missing.append("python-jsonschema")
    print("Acceleration", accel, "missing", missing, flush=True)
    if missing or os.getuid() == 0 or not __debug__:
        sys.exit("INFRASTRUCTURE_BLOCKED: require unprivileged user, assertions and all tools")
    if args.check_host:
        return
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: sys.exit(130))
    if not all([one(args, distro, accel) for distro in (IMAGES if args.all else [args.distro])]):
        sys.exit(1)


if __name__ == "__main__":
    main()
