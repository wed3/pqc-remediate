"""Guest phases. Refuse to run on a host or unrelated machine."""
import atexit
import json
from pathlib import Path
import subprocess as sp
import sys
import time

identity, distro, phase, commit, workflow = sys.argv[1:]
if (not __debug__ or not identity.startswith("guest-") or
        Path("/sys/class/dmi/id/product_serial").read_text().strip() != identity or
        Path.cwd() != Path("/opt/pqc")):
    sys.exit("refusing to modify anything outside the designated guest")
result = Path("result.json")
data = json.loads(result.read_text()) if result.exists() else {}


atexit.register(lambda: result.write_text(json.dumps(data)))

def failure(kind, value, traceback):
    import traceback as trace
    frame = [f for f in trace.extract_tb(traceback) if f.filename.endswith("acceptance.py")][-1]
    data["fault"] = f"{frame.name}:{frame.lineno} {kind.__name__}"
    sys.__excepthook__(kind, value, traceback)


sys.excepthook = failure


def step(name):
    data["step"] = name
    result.write_text(json.dumps(data))
    if name.endswith("-result-2") or name.endswith("-result-3"):
        label = name.rsplit("-result-", 1)[0]
        record = data["commands"][label]
        print(json.dumps(record)[:450], flush=True)
    print("guest " + name, flush=True)


def cmd(*args, timeout=90, **kw):
    return sp.check_output(args, text=True, timeout=timeout, **kw).strip()


def setup():
    step("verify-release")
    import platform
    osinfo = platform.freedesktop_os_release()
    assert osinfo["ID"] + osinfo["VERSION_ID"].replace(".", "") == distro
    data.update(release=osinfo["VERSION_CODENAME"], architecture=cmd("dpkg", "--print-architecture"))
    step("apt-provision")
    import os
    os.environ.update(DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="a")
    if distro == "debian12":
        # Cloud images can include mirror+file aliases and a second
        # backports entry. Use one canonical signed source per suite.
        sources = Path("/etc/apt/sources.list.d")
        for path in [Path("/etc/apt/sources.list"), *sources.glob("*.sources"), *sources.glob("*.list")]:
            if path.exists():
                path.rename(path.with_suffix(path.suffix + ".disabled"))
        (sources/"lab.sources").write_text(
            "Types: deb\nURIs: https://deb.debian.org/debian\n"
            "Suites: bookworm bookworm-updates bookworm-backports\n"
            "Components: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n\n"
            "Types: deb\nURIs: https://deb.debian.org/debian-security\n"
            "Suites: bookworm-security\nComponents: main\n"
            "Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg\n")
    cmd("apt-get", "-o", "APT::Update::Error-Mode=any", "update", timeout=400)
    cmd("apt-get", "install", "--no-install-recommends", "-y", "python3-apt", "nginx", "gpgv",
        "openssl", "iproute2", "util-linux", "openssh-server", "openssh-client", timeout=500)
    step("https")
    cmd("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-x509",
        "-days", "2", "-subj", "/CN=localhost", "-keyout", "/root/lab.key", "-out", "/root/lab.pem")
    Path("/etc/nginx/sites-enabled/default").unlink(missing_ok=True)
    Path("/etc/nginx/conf.d/lab.conf").write_text("""server {
 listen 127.0.0.1:8443 ssl;
 ssl_certificate /root/lab.pem;
 ssl_certificate_key /root/lab.key;
 ssl_protocols TLSv1.3;
 ssl_prefer_server_ciphers on;
 ssl_ecdh_curve X25519:prime256v1;
 location / {return 200 'ready';}
}
""")
    cmd("systemctl", "enable", "--now", "ssh", "nginx")
    cmd("systemctl", "restart", "nginx")
    cmd("sshd", "-t")
    cmd("nginx", "-t")
    step("ready")


import fcntl
import hashlib
import re
import os

os.umask(0o022)
os.environ.update(LC_ALL="C", DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="a")
cli = "./linux/pqc-check.sh"
evidence = Path("/etc/pqc-check-candidates.json")
fixture = Path("linux/tests/vm/bookworm-lab.json")
backups = Path("/var/backups/pqc-check")
kex = "mlkem768x25519-sha256"
group = "X25519MLKEM768"


def versions():
    return dict(s.split() for s in cmd("dpkg-query", "-W", "-f=${binary:Package} ${Version}\\n").splitlines())


def hashes(*dirs):
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for directory in dirs
            for p in sorted(Path(directory).rglob("*")) if p.is_file() and not p.is_symlink()
            and not p.name.startswith("ssh_host_")}


def config():
    return hashes("/etc/nginx", "/etc/ssh")


def health():
    cmd("sshd", "-t")
    cmd("nginx", "-t")
    result = {}
    for unit in ("ssh", "nginx"):
        assert cmd("systemctl", "is-active", unit) == "active"
        result[unit] = cmd("systemctl", "show", unit, "--property=MainPID,ExecMainStartTimestampMonotonic")
    return result


def ssh(legacy=False):
    args = ["ssh", "-vv", "-oBatchMode=yes", "-oConnectTimeout=6", "-oUserKnownHostsFile=/dev/null",
            "-oStrictHostKeyChecking=no", "-i", "/root/lab-user"]
    if legacy:
        args.append("-oKexAlgorithms=curve25519-sha256")
    r = sp.run(args + ["tester@127.0.0.1", "true"], text=True, capture_output=True, timeout=20)
    if legacy and "no matching key exchange method" in r.stderr:
        return "rejected"
    assert not r.returncode, r.stderr[-300:]
    return [re.search("kex: " + field + ": (\\S+)", r.stderr)[1]
            for field in ("algorithm", "host key algorithm")]


def tls(groups=None):
    args = ["openssl", "s_client", "-brief", "-connect", "127.0.0.1:8443", "-tls1_3"]
    if groups:
        args.extend(["-groups", groups])
    r = sp.run(args, text=True, input="", capture_output=True, timeout=15)
    assert r.returncode == 0 and "TLSv1.3" in r.stderr, r.stderr[-240:]
    match = re.search(r"(?:Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key): ([^,\s]+)", r.stderr)
    assert match, r.stderr[-300:]
    return match[1]


def measure():
    alg, host = ssh()
    return dict(ssh=alg, ssh_host_signature=host, ssh_user_key="Ed25519",
                ssh_classical=ssh(True), tls=tls(), tls_classical=tls("X25519"),
                certificate_signature=cmd("openssl", "x509", "-in", "/root/lab.pem", "-noout",
                                          "-text").split("Signature Algorithm: ")[1].splitlines()[0],
                services=health(), boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip())


def invoke(label, apply=False, answer="UPGRADE", policy="hybrid", user=False):
    step(label)
    target = Path("/tmp/phase1c-" + label + ".json")
    target.unlink(missing_ok=True)
    args = [cli, "--upgrade", "--json", str(target), "--policy", policy]
    if apply:
        args += ["--apply"]
        args = ["script", "-qec", "sudo " + " ".join(args), "/dev/null"]
    if user:
        args = ["runuser", "-u", "tester", "--", cli, "--upgrade", "--apply", "--json", str(target)]
    r = sp.run(args, text=True, input=answer+"\n", capture_output=True, timeout=600)
    assert target.exists(), r.stdout[-250:]
    doc = json.loads(target.read_text())
    assert r.returncode == doc["exit_code"]
    record = dict(exit=r.returncode, prompt="Type UPGRADE" in r.stdout,
                  package_status=doc["package_status"], migration_status=doc["migration_status"])
    if "plan" in doc:
        record["blocked"] = doc["plan"]["blocked"]
    data.setdefault("commands", {})[label] = record
    if label in ("plan", "apply", "repeat"):
        doc.pop("host", None)
        # Restrict the report to relevant findings. Never export arbitrary command output.
        data[label] = {k: doc[k] for k in ("plan", "exit_code", "package_status", "migration_status",
                                           "capabilities_after", "migration", "readiness", "summary", "after") if k in doc}
    step(label + "-result-" + str(r.returncode))
    return doc


def require_block(label, reason):
    d = invoke(label)
    assert d["exit_code"] == 2 and reason in str(d["plan"]["blocked"]), d["plan"]["blocked"]


def lab_setup():
    step("guest-key")
    cmd("ssh-keygen", "-q", "-t", "ed25519", "-f", "/root/lab-user", "-N", "")
    with open("/home/tester/.ssh/authorized_keys", "a") as output:
        output.write(Path("/root/lab-user.pub").read_text())
    if distro == "debian12":
        step("approved-backports")
        Path("/etc/apt/preferences.d/lab").write_text(
            "Package: openssh-client openssh-server openssh-sftp-server\n"
            "Pin: release n=bookworm-backports\nPin-Priority: 750\n")

    if distro in ("debian13", "ubuntu2604"):
        Path("/etc/ssh/ssh_config.d/90-lab.conf").write_text(
            "Host *\n    KexAlgorithms ^sntrup761x25519-sha512@openssh.com\n")
    data["original_hashes"] = config()
    data["original_versions"] = versions()
    Path("baseline").write_text(json.dumps(data["original_versions"]))
    step("baseline")


def package_recovery():
    assert not evidence.exists()
    original = versions(), config(), hashes(backups)
    archives = Path("/var/cache/apt/archives")
    cmd("mount", "-t", "tmpfs", "-o", "size=64k", "tmpfs", str(archives))
    try:
        (archives/"partial").mkdir()
        disk = invoke("disk", True)
        assert disk["exit_code"] == 3 and disk["package_status"] == "failed"
    finally:
        cmd("umount", str(archives))
    assert original == (versions(), config(), hashes(backups))
    hook = Path("/etc/apt/apt.conf.d/99lab")
    assert not hook.exists()
    try:
        hook.write_text('DPkg::Pre-Invoke { "touch /run/pre-unpack && exit 1"; };\n')
        interrupted = invoke("interrupted", True)
        assert Path("/run/pre-unpack").exists()
        assert interrupted["exit_code"] == 3 and interrupted["package_status"] == "failed"
        assert original == (versions(), config(), hashes(backups))
        assert not cmd("dpkg", "--audit")
        # Make the newly installed client unusable until the audit completes.
        hook.write_text('DPkg::Post-Invoke { "mount --bind /bin/false /usr/bin/ssh"; };\n')
        failed = invoke("post_install", True)
        assert cmd("mountpoint", "-q", "/usr/bin/ssh") == ""
        assert failed["exit_code"] == 2 and failed["package_status"] == "installed"
        assert failed["migration_status"] == "failed"
    finally:
        hook.unlink(missing_ok=True)
        if sp.run(["mountpoint", "-q", "/usr/bin/ssh"]).returncode == 0:
            cmd("umount", "/usr/bin/ssh")
    assert ssh()[0] == kex and not cmd("dpkg", "--audit")
    assert not invoke("recovered")["plan"]["transaction"]
    assert hashes(backups) == original[2]
    data["package_recovery"] = "PASSED"


def stale_library():
    import shutil
    step("start-library-probe")
    # /run can be mounted noexec, which prohibits mapping shared objects.
    directory = Path("/opt/pqc/library")
    directory.mkdir()
    lib = directory/"libssl.so.3"
    shutil.copy("/usr/lib/x86_64-linux-gnu/libssl.so.3", lib)
    conf = directory/"nginx.conf"
    conf.write_text("pid /opt/pqc/library/nginx.pid; events {} http { server { listen 127.0.0.1:8444; } }")
    with sp.Popen(["nginx", "-c", str(conf), "-g", "daemon off; master_process off;"],
                  env=dict(os.environ, LD_LIBRARY_PATH=str(directory))) as server:
        try:
            for _ in range(100):
                if (directory/"nginx.pid").exists():
                    break
                time.sleep(.1)
            assert server.poll() is None
            step("replace-library")
            shutil.copy(lib, directory/"replacement")
            os.replace(directory/"replacement", lib)
            assert str(lib)+" (deleted)" in Path(f"/proc/{server.pid}/maps").read_text()
            require_block("deleted", "restart or inspect")
        finally:
            server.terminate()
            server.wait(timeout=15)
    health()


def faults():
    before = versions(), config(), hashes(backups)
    assert invoke("unprivileged", user=True)["exit_code"] == 3
    if distro == "debian12":
        assert not evidence.exists()
        records = json.loads(fixture.read_text())
        evidence.write_text(json.dumps([dict(r, expires=1) for r in records]))
        require_block("expired", "stale")
        evidence.write_text(json.dumps(records+[dict(records[0], supported=False)]))
        require_block("conflict", "conflicting")
        evidence.unlink()
        eligible = invoke("eligible")
        assert not eligible["plan"]["blocked"] and eligible["plan"]["scope"] == "ssh_only"
        cmd("apt-mark", "hold", "openssh-client")
        try:
            require_block("held", "held")
        finally:
            cmd("apt-mark", "unhold", "openssh-client")
        # Advance only this disposable systemd guest, restoring the clock
        # from monotonic elapsed time even when the probe fails.
        synced = cmd("timedatectl", "show", "-p", "NTP", "--value") == "yes"
        if synced:
            cmd("timedatectl", "set-ntp", "false")
        start, elapsed = time.time(), time.monotonic()
        try:
            cmd("date", "-s", "@" + str(int(start + 9*86400)))
            require_block("stale", "stale")
        finally:
            step("restore-clock")
            cmd("date", "-s", "@" + str(int(start + time.monotonic() - elapsed)))
            if synced:
                cmd("timedatectl", "set-ntp", "true")
        stale_library()
    if distro != "ubuntu2404":
        declined = invoke("declined", True, "NO")
        assert declined["exit_code"] == 3 and data["commands"]["declined"]["prompt"]
        with open("/var/lib/apt/lists/lock", "a") as lock:
            fcntl.lockf(lock, fcntl.LOCK_EX)
            assert invoke("locked", True)["exit_code"] == 3
    broken = Path("/etc/nginx/conf.d/invalid.conf")
    broken.write_text("invalid_lab_directive;\n")
    try:
        assert sp.run(["nginx", "-t"]).returncode != 0
        reload_result = sp.run(["systemctl", "reload", "nginx"])
        data["invalid_reload_exit"] = reload_result.returncode
        assert tls()
        assert ssh()
    finally:
        broken.unlink()
    health()
    assert before == (versions(), config(), hashes(backups))
    data["failure_recovery"] = "PASSED"


def renew():
    """Independent lab observation. Never install a proposal as authorization."""
    import apt
    import apt_pkg

    assert distro == "debian12" and not evidence.exists()
    step("renewal-baseline")
    data["initial"] = measure()
    before = versions()
    assert before == data["original_versions"] and data["initial"]["ssh"] != kex
    # Reuse the shipped archive authenticator, never the candidate database.
    code = Path(cli).read_text().split("<<'PYAPT'\n")[1].split("\nPYAPT")[0]
    api = dict(__name__="archive_validation", apt=apt, apt_pkg=apt_pkg)
    sys.argv = ["-", cli, "audit", "hybrid", "", "0", "0", "lab"]
    exec(compile(code, cli, "exec"), api)
    assert all(value is False for value in api["capabilities"]().values())
    assert api["linked_library"]() == "libssl3:amd64"
    cache = apt.Cache(memonly=True)
    runtime = {cache[n].fullname: cache[n].installed.version for n in ("openssl", "libssl3")}
    assert not any(cache[n].is_upgradable for n in ("openssl", "libssl3"))
    names = ("openssh-client", "openssh-server", "openssh-sftp-server")
    transaction = {}
    for name in names:
        pkg = cache[name]
        assert pkg.is_upgradable and pkg._pkg.selected_state != apt_pkg.SELSTATE_HOLD
        api["validate"](pkg.candidate)
        transaction[pkg.fullname] = dict(version=pkg.candidate.version, sha256=pkg.candidate.record["SHA256"])
    packages = [n + "=" + t["version"] for n, t in transaction.items()]
    args = ["apt-get", "--no-remove", "--only-upgrade", "--no-install-recommends", "install", *packages]
    simulation = cmd(*args, "-s")
    assert set(re.findall(r"^Inst ([^ :]+)", simulation, re.M)) == set(names)
    step("renewal-lab-install")
    cmd(*args, "-y", timeout=600)
    after = versions()
    data["actual"] = {n: [before.get(n), after.get(n)] for n in before.keys() | after.keys()
                      if before.get(n) != after.get(n)}
    assert data["actual"] == {n: [before[n], transaction[cache[n].fullname]["version"]] for n in names}
    assert not cmd("dpkg", "--audit")
    assert api["capabilities"]() == {"openssh-client": True, "openssh-server": True, "openssl": False}
    data["final"] = measure()
    assert data["final"]["ssh"] == kex and data["final"]["tls"] == "X25519"
    now = int(time.time())
    observed = dict(environment="qemu-amd64", tested=now, commit=commit, run=workflow,
                    ssh=kex, tls=data["final"]["tls"], before={cache[n].fullname: before[n] for n in names})
    data["proposals"] = [
        dict(distro="debian", codename="bookworm", package=name, **transaction[name],
             algorithm=kex, scope="ssh_only", supported=True, transaction=transaction,
             runtime=runtime, observation=observed, expires=now+30*86400)
        for name in (cache[n].fullname for n in names[:2])]
    data.update(final_hashes=config(), final_versions=after, outcome="PARTIALLY_VERIFIED")
    Path("case-marker").touch()
    step("renewal-complete")


def acceptance():
    step("initial")
    data["initial"] = measure()
    before = versions()
    assert before == data["original_versions"]
    dry = sp.run([cli, "--upgrade", "--dry-run"], timeout=450)
    data["dry_run"] = dry.returncode
    if distro == "ubuntu2404":
        assert dry.returncode == 2
    if distro == "debian12":
        assert dry.returncode == 1 and not evidence.exists()
    if phase in ("full", "recovery"):
        evidence.unlink(missing_ok=True)
        faults()
    assert not evidence.exists()
    plan = invoke("plan")
    if distro == "debian12":
        assert not plan["plan"]["blocked"] and plan["plan"]["transaction"]
    transaction = plan["plan"]["transaction"]
    if plan["plan"]["blocked"]:
        assert plan["exit_code"] == 2
        assert invoke("blocked", True)["exit_code"] == 2
        assert versions() == before and config() == data["original_hashes"]
        if distro == "ubuntu2404":
            assert plan["plan"]["packages"]["openssl"]["capability"] is False
            assert any("unavailable upgrade" in reason or "missing, stale or conflicting evidence" in reason
                       for reason in plan["plan"]["blocked"])
        data["outcome"] = "EXPECTED_UNSUPPORTED" if distro == "ubuntu2404" else "PARTIALLY_VERIFIED"
        if distro in ("debian13", "ubuntu2604"):
            raise AssertionError("unexpected blocker " + str(plan["plan"]["blocked"]))
    else:
        applied = invoke("apply", True)
        assert data["commands"]["apply"]["prompt"]
        assert transaction == applied["plan"]["transaction"]
        after = versions()
        actual = {n: [before.get(n), after.get(n)] for n in before.keys() | after.keys()
                  if before.get(n) != after.get(n)}
        data["actual"] = actual
        assert actual == {c["package"].split(":")[0]: [c["before"], c["after"]] for c in transaction}
        if transaction:
            assert applied["package_status"] == "installed" and applied["migration_status"] == "partial"
            assert applied["migration"] == {"ssh": "mlkem_negotiated", "tls": "unsupported"}
            assert data["initial"]["ssh"] != kex and ssh()[0] == kex
            assert applied["capabilities_after"]["openssh-client"] and applied["capabilities_after"]["openssh-server"]
            assert applied["exit_code"] == 2 and not applied["capabilities_after"]["openssl"]
            data["outcome"] = "PARTIALLY_VERIFIED"
            now = int(time.time())
            observed = dict(environment="qemu-amd64", tested=now, commit=commit, run=workflow,
                            ssh=ssh()[0], tls=tls(), before={c["package"]:c["before"] for c in transaction})
            data["proposals"] = [dict(r, observation=observed, expires=min(now+30*86400, r["expires"]))
                                 for r in json.loads(fixture.read_text())]
        else:
            assert distro in ("debian13", "ubuntu2604")
            assert applied["migration_status"] == "verified"
            assert applied["exit_code"] in (0, 1) and applied["summary"]["fixes"] > 0
            assert ssh()[0] == kex and tls() == group
            data["server_preference"] = tls("*X25519:*X25519MLKEM768")
            assert data["server_preference"] == group
            assert config() != data["original_hashes"]
            data["outcome"] = "PASSED"
        assert ssh(True)[0] == "curve25519-sha256"
        stable = versions(), config(), hashes(backups), health()
        again = invoke("repeat", True)
        assert not again["plan"]["transaction"] and not again["summary"]["fixes"]
        assert again["migration_status"] == applied["migration_status"] or transaction
        assert again["package_status"] == ("blocked" if transaction else "not_needed")
        assert stable == (versions(), config(), hashes(backups), health())
        assert again["exit_code"] == applied["exit_code"]
        data["idempotent"] = True
    data["final"] = measure()
    data["final_hashes"] = config()
    data["final_versions"] = versions()
    Path("case-marker").touch()
    step("case-complete")


def persistence():
    step("reboot")
    state = data["reboot"] = measure()
    assert state["boot"] != data["final"]["boot"]
    assert all(state[k] == data["final"][k] for k in ("ssh", "tls"))
    assert config() == data["final_hashes"] and versions() == data["final_versions"]
    if data["outcome"] == "PASSED":
        cmd(cli, "--rollback")
        assert config() == data["original_hashes"]
        data["rollback"] = "PASSED"
        cmd(cli, "--apply", "--policy", "strict", "--exit-zero", timeout=300)
        assert ssh(True) == "rejected" and ssh()[0] == kex
        data["strict_ssh"] = "PASSED"
    data["service_events"] = {}
    for service in ("nginx", "ssh"):
        cmd("systemctl", "restart", service)
        lines = cmd("journalctl", "-u", service, "-n", "200", "-o", "cat").splitlines()
        data["service_events"][service] = [line[:100] for line in lines
            if re.fullmatch(r"(Started|Stopped|Reloaded|Starting|Stopping|Reloading) [a-zA-Z0-9 .:()-]+", line)]
    health()
    assert ssh() and tls()
    step("persistence-complete")


if phase == "setup":
    setup()
    lab_setup()
elif phase == "package_recovery":
    package_recovery()
elif phase == "renewal":
    renew()
elif phase == "snapshot":
    assert not Path("case-marker").exists()
    assert config() == data["original_hashes"] and versions() == data["original_versions"]
    health()
elif phase == "persistence":
    persistence()
else:
    acceptance()
