"""Disposable container only. Lab installs never supply trust to the planner."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time

import apt
import apt_pkg

assert Path("/.dockerenv").exists() and not Path("/var/run/docker.sock").exists()
os.environ["DEBIAN_FRONTEND"] = "noninteractive"
os.umask(0o022)
mode = sys.argv[1]
assert mode in ("inventory", "transaction")
script = Path("linux/pqc-check.sh")
source = script.read_text().split("<<'PYAPT'\n")[1].split("\nPYAPT")[0]
sys.argv = ["-", str(script), "audit", "hybrid", "", "0", "0", "test"]
api = {"__name__": "integration", "apt": apt, "apt_pkg": apt_pkg}
exec(compile(source, str(script), "exec"), api)
report = dict(mode=mode, passed=[], skipped=[], failed=[], actual={}, planned={})
out = Path("/tmp/report.json")
evidence = Path("/tmp/evidence.json")
evidence.write_text("[]")


def cmd(*args):
    return sp.check_output(args, text=True).strip()


def versions():
    return dict(line.split() for line in cmd("dpkg-query", "-W", "-f=${binary:Package} ${Version}\\n").splitlines())


def probe(caps):
    cmd("sshd", "-t")
    ssh = api["SSH"]
    tls = api["TLS"]
    cmd("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-x509", "-nodes", "-subj", "/CN=localhost", "-keyout", "/tmp/key", "-out", "/tmp/cert")
    processes = []
    try:
        for args in [["/usr/sbin/sshd", "-D", "-o", "ListenAddress=127.0.0.1", "-p", "2222"],
                     ["openssl", "s_server", "-accept", "127.0.0.1:8443", "-www",
                      "-key", "/tmp/key", "-cert", "/tmp/cert"]]:
            processes.append(sp.Popen(args, stdout=sp.DEVNULL))
        time.sleep(1)
        assert all(p.poll() is None for p in processes)
        result = sp.run(["ssh", "-vv", "-F", "/dev/null", "-oBatchMode=yes", "-oStrictHostKeyChecking=no",
                         "-oUserKnownHostsFile=/dev/null", "-p2222", "127.0.0.1", "true"],
                        capture_output=True, text=True, timeout=10)
        assert "SSH2_MSG_NEWKEYS received" in result.stderr
        pq = "kex: algorithm: " + ssh in result.stderr
        assert pq == bool(caps["openssh-client"] and caps["openssh-server"])
        args = ["openssl", "s_client", "-connect", "127.0.0.1:8443", "-tls1_3"]
        if caps["openssl"]:
            args.extend(["-groups", tls])
        r = sp.run(args, input="", text=True, capture_output=True, timeout=10, check=True)
        assert "TLSv1.3" in r.stdout
        if caps["openssl"]:
            assert tls in r.stdout + r.stderr
        report["negotiated"] = dict(ssh_mlkem=pq, tls_hybrid=bool(caps["openssl"]))
        report["passed"].append("loopback handshakes and service health")
    finally:
        for p in processes:
            p.terminate()
            p.wait(timeout=10)


def main():
    distro, code = api["release"]()
    before = versions()
    report.update(distribution=cmd("cat", "/etc/debian_version") if distro == "debian" else code,
                  architecture=cmd("dpkg", "--print-architecture"), python3_apt=before["python3-apt"],
                  openssl=cmd("openssl", "version"), openssh=before["openssh-client"])
    cache = apt.Cache(memonly=True)
    first = api["plan"](cache)
    report["candidates"] = first["packages"]
    runtime = first["runtime_versions"]
    owner = api["linked_library"]()
    assert owner in runtime, owner
    report["library"] = owner
    for name in api["BASE"]:
        row = first["packages"][name]
        assert row["installed"] == before[name] and row["candidate"] and cache[name].candidate.downloadable
    assert not first["transaction"]
    report["passed"].append("inventory and runtime discovery")
    result = sp.run([str(script), "--upgrade", "--dry-run", "--json", "/tmp/plan.json"])
    data = json.loads(Path("/tmp/plan.json").read_text())
    assert result.returncode == data["exit_code"] == (2 if first["blocked"] else 0)
    assert data["plan"]["packages"] == first["packages"] and before == versions()
    if any(first["packages"][n]["capability"] is not True for n in api["BASE"]):
        assert first["blocked"]
    else:
        assert not first["blocked"], first["blocked"]
    report["passed"].append("dry-run JSON and eligibility")
    # Installed versions also have a local dpkg status entry. Verify every
    # repository index independently, without treating status as an archive.
    for file, _ in cache["openssh-client"].candidate._cand.file_list:
        if file.site:
            api["authenticate"](file, distro, code)
    report["passed"].append("signed repository metadata")
    if mode == "transaction":
        transaction(cache, before, runtime, distro, code)
    caps = report["capabilities"] = api["capabilities"]()
    assert all(caps[n] is not None for n in api["BASE"][:2])
    probe(caps)
    if report["actual"]:
        records = []
        for name in api["BASE"][:2]:
            key = cache[name].fullname
            if key in report["planned"]:
                records.append(dict(distro=distro, codename=code, package=key,
                                    **report["planned"][key], algorithm=api["SSH"],
                                    supported=caps[name], runtime=runtime,
                                    transaction=report["planned"], expires=int(time.time()) + 30*86400))
        assert records
        evidence.write_text(json.dumps(records, indent=2))
        cmd("python3", "linux/validate_evidence.py", str(evidence))
        report["passed"].append("untrusted lab evidence generated and validated")
    if all(caps.values()):
        config_only()
    else:
        report["skipped"].append("configuration-only: missing or unknown ML-KEM support")


def transaction(cache, before, runtime, distro, code):
    names = ("openssh-client", "openssh-server", "openssh-sftp-server")
    if not all(cache[n].is_upgradable for n in names):
        report["skipped"].append("upgrade: no complete older OpenSSH set in signed indexes")
        return
    for n in names:
        cache[n].mark_upgrade()
    assert not cache.broken_count and {p.name for p in cache.get_changes()} == set(names)
    for p in cache.get_changes():
        assert p.marked_upgrade and not p.marked_delete
        api["validate"](p.candidate)
        report["planned"][p.fullname] = dict(version=p.candidate.version, sha256=p.candidate.record["SHA256"])
    report["passed"].append("authenticated exact simulation")
    assert cache.commit(allow_unauthenticated=False)
    after = versions()
    report["actual"] = {n: [before.get(n), after.get(n)] for n in before.keys() | after.keys()
                        if before.get(n) != after.get(n)}
    assert set(report["actual"]) == set(names)
    fresh = apt.Cache(memonly=True)
    for n in names:
        assert after[n] == report["planned"][cache[n].fullname]["version"]
        assert not fresh[n].is_upgradable
    assert cmd("dpkg", "--audit") == ""
    report["passed"].append("real upgrade and repeat simulation")


def config_only():
    snapshot = versions()
    # Exercise a real preference repair without editing the server policy.
    conf = Path("/etc/ssh/ssh_config.d")
    conf.mkdir(exist_ok=True)
    (conf / "90-lab.conf").write_text("Host *\n    KexAlgorithms ^sntrup761x25519-sha512@openssh.com\n")
    (conf / "90-lab.conf").chmod(0o644)
    for attempt in range(2):
        r = sp.run(["script", "-qec", "linux/pqc-check.sh --upgrade --apply --json /tmp/config.json",
                    "/dev/null"], input="UPGRADE\n", text=True, capture_output=True, timeout=120)
        assert r.returncode in (0, 1, 2), r.stdout[-600:]
        data = json.loads(Path("/tmp/config.json").read_text())
        assert data["package_status"] == "not_needed" and "capabilities_after" in data, data["checks"][-3:]
        assert data["migration_status"] in ("verified", "unverified"), data["checks"][-4:]
        assert snapshot == versions()
        cmd("sshd", "-t")
        assert data["summary"]["fixes"] == (0 if attempt else 1), data["checks"][-8:]
        assert "kexalgorithms " + api["SSH"] in cmd("ssh", "-G", "127.0.0.1")
    report["passed"].append("confirmed configuration-only and repeat")


try:
    main()
except Exception as error:
    report["failed"].append(type(error).__name__)
    raise
finally:
    out.write_text(json.dumps(report, indent=2))
