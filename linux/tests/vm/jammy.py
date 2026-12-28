"""Authenticated distribution-config controls; imported only inside the guarded guest."""

import hashlib
from pathlib import Path
import re
import subprocess as sp

CLASSIC = "curve25519-sha256"
SNTRUP = "sntrup761x25519-sha512@openssh.com"
MLKEM = "mlkem768x25519-sha256"


def experiments(cli, versions, config, identity):
    if (not __debug__ or Path.cwd() != Path("/opt/pqc")
            or not re.fullmatch("guest-[0-9a-f]{32}", identity)
            or Path("/sys/class/dmi/id/product_serial").read_text().strip() != identity):
        raise RuntimeError("designated disposable guest required")
    before = versions(), config()
    supported = sp.check_output(["ssh", "-Q", "kex"], text=True).splitlines()
    server = sp.check_output(["sshd", "-T"], text=True)
    assert SNTRUP in supported and MLKEM not in supported
    assert re.search(r"(?m)^kexalgorithms .*" + re.escape(SNTRUP), server)
    work = Path("/root/jammy-scoped-controls")
    work.mkdir(mode=0o700)
    known = work / "known"
    known.write_text("".join("127.0.0.1 " + p.read_text() for p in Path("/etc/ssh").glob("ssh_host_*_key.pub")))
    base = ["ssh", "-vv", "-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oConnectTimeout=6",
            "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile="+str(known), "-i", "/root/lab-user"]

    def effective(path, host="127.0.0.1"):
        text = sp.check_output(["ssh", "-F", str(path), "-G", host], text=True)
        return re.search(r"(?m)^kexalgorithms (.*)", text)[1].split(",")

    def connect(path):
        result = sp.run(base + ["-F", str(path), "tester@127.0.0.1", "true"],
                        text=True, capture_output=True, timeout=20)
        assert result.returncode == 0
        return dict(kex=re.search(r"kex: algorithm: (\S+)", result.stderr)[1],
                    host_signature=re.search(r"kex: host key algorithm: (\S+)", result.stderr)[1],
                    authenticated=True)

    # Exercise the actual opt-in utility through a controlling terminal. Only
    # this guarded disposable guest creates the separate preference file.
    managed = work / "production-client"
    utility = "python3 linux/pqc-ssh-client.py"
    write_command = utility + " 127.0.0.1 --write " + str(managed)
    declined = sp.run(["script", "-qec", write_command, "/dev/null"], input="NO\n",
                      text=True, capture_output=True, timeout=40)
    assert declined.returncode == 2 and not managed.exists()
    applied = sp.run(["script", "-qec", write_command, "/dev/null"], input="CONFIGURE\n",
                     text=True, capture_output=True, timeout=40)
    assert applied.returncode == 0 and managed.exists(), applied.stdout[-500:]
    measured_preference = connect(managed)
    assert measured_preference["kex"] == SNTRUP
    stamp = managed.stat().st_mtime_ns
    repeated = sp.run(["python3", "linux/pqc-ssh-client.py", "127.0.0.1", "--write", str(managed)],
                      text=True, capture_output=True, timeout=40)
    assert repeated.returncode == 0 and managed.stat().st_mtime_ns == stamp
    assert before == (versions(), config())
    removed = sp.run(["script", "-qec", utility + " --rollback " + str(managed), "/dev/null"],
                     input="REMOVE\n", text=True, capture_output=True, timeout=40)
    assert removed.returncode == 0 and not managed.exists()
    explicit = Path("/etc/ssh/ssh_config.d/01-pqc-lab-policy.conf")
    assert not explicit.exists()
    try:
        explicit.write_text("KexAlgorithms "+CLASSIC+"\n")
        refused = sp.run(["python3", "linux/pqc-ssh-client.py", "127.0.0.1", "--write", str(managed)],
                         text=True, capture_output=True, timeout=40)
        assert refused.returncode == 2 and not managed.exists()
    finally:
        explicit.unlink()
    assert before == (versions(), config())
    production_preference = dict(authenticated=measured_preference,
                                 confirmation=True, declined=True, idempotent=True,
                                 rollback=True, administrator_policy_refused=True,
                                 packages_changed=False, server_changed=False,
                                 scope="explicit per-destination ssh -F", tls="not_assessed")

    rows = []
    original = work / "original"
    original.write_text("Include /etc/ssh/ssh_config\n")
    allowed = effective(original)
    assert SNTRUP in allowed and allowed[0] == CLASSIC
    for i in range(12):
        scoped = work / f"scoped-{i}"
        # A named host scope and an explicit -F file are opt-in per connection;
        # the system/user configuration files and default invocations stay intact.
        text = ("Host 127.0.0.1\n    KexAlgorithms ^"+SNTRUP+
                "\nHost *\n    Include /etc/ssh/ssh_config\n")
        a, b = connect(original), connect(original)
        scoped.write_text(text)
        sp.check_output(["ssh", "-F", str(scoped), "-G", "127.0.0.1"], text=True)
        stamp = scoped.stat().st_mtime_ns
        c, d = connect(scoped), connect(scoped)
        # The same desired file is already present: no second write.
        assert scoped.read_text() == text and scoped.stat().st_mtime_ns == stamp
        assert effective(scoped)[0] == SNTRUP
        assert effective(scoped, "unrelated.invalid") == effective(original, "unrelated.invalid")
        assert [s["kex"] for s in (a, b, c, d)] == [CLASSIC, CLASSIC, SNTRUP, SNTRUP]
        scoped.unlink()
        rollback = connect(original)
        assert rollback["kex"] == CLASSIC and before == (versions(), config())
        rows.append(dict(experiment=i+1, A=a, B=b, C=c, D=d,
                         rollback=rollback, idempotent=True, default_unchanged=True))
    # Stricter administrator settings and Host/Match/Include scopes are kept
    # by the report-only decision. Never prepend a hybrid outside their allowlist.
    restricted = work / "restricted"
    restricted.write_text("Host 127.0.0.1\n    KexAlgorithms "+CLASSIC+"\n"
                          "Match host unrelated.invalid\n    KexAlgorithms "+SNTRUP+"\n"
                          "Host *\n    Include /etc/ssh/ssh_config\n")
    old = hashlib.sha256(restricted.read_bytes()).hexdigest()
    assert connect(restricted)["kex"] == CLASSIC
    assert effective(restricted) == [CLASSIC]
    assert effective(restricted, "unrelated.invalid") == [SNTRUP]
    assert hashlib.sha256(restricted.read_bytes()).hexdigest() == old
    target = work / "production-audit.json"
    sp.run([cli, "--no-local", "--probe-ssh", "127.0.0.1", "--json", str(target), "--exit-zero"],
           check=True, stdout=sp.DEVNULL, timeout=60)
    assert before == (versions(), config())
    return dict(production_preference=production_preference, experiments=rows, classification="configuration_only", packages_changed=False,
                server_capability=SNTRUP, client_capability=SNTRUP, mlkem_available=False,
                restricted_policy_preserved=True, production_cli="read_only_audit_and_upgrade_refusal",
                remediation="explicit_client_file", limitations=[
                    "twelve repeated guest-local controls, not independent corroboration",
                    "scoped -F file requires explicit per-connection use",
                    "global apply remains separate; complex configuration stays report-only",
                    "SNTRUP is not ML-KEM; TLS remains independent"])
