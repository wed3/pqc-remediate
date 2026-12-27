"""Container-only endpoint probes. No host paths or imported programs are executed."""

import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import time

if not Path("/.dockerenv").is_file() or Path.cwd() != Path("/lab"):
    sys.exit("disposable container required")

CLASSIC = "curve25519-sha256"
SN = "sntrup761x25519-sha512@openssh.com"
ML = "mlkem768x25519-sha256"


def command(*args, **kwargs):
    return sp.run(args, text=True, capture_output=True, timeout=30, **kwargs)


def output(*args):
    r = command(*args, check=True)
    return r.stdout.strip()


def configure():
    Path("/run/sshd").mkdir(exist_ok=True)
    command("ssh-keygen", "-A", check=True)
    if not Path("user").exists():
        command("ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", "user", check=True)
    command("openssl", "req", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-x509", "-days", "1", "-subj", "/CN=server", "-addext", "subjectAltName=DNS:server",
            "-keyout", "server.key", "-out", "server.pem", check=True)
    Path("nginx.conf").write_text("pid /lab/nginx.pid; events {} http { server { listen 8443 ssl; "
        "ssl_protocols TLSv1.3; ssl_certificate /lab/server.pem; ssl_certificate_key /lab/server.key; "
        "ssl_ecdh_curve auto; return 200 'ready'; } }")
    command("nginx", "-t", "-c", "/lab/nginx.conf", check=True)
    command("nginx", "-c", "/lab/nginx.conf", check=True)
    base = ["/usr/sbin/sshd", "-oListenAddress=0.0.0.0", "-oAuthorizedKeysFile=/lab/user.pub",
            "-oPermitRootLogin=prohibit-password", "-oPasswordAuthentication=no",
            "-oKbdInteractiveAuthentication=no", "-oStrictModes=no"]
    command(*base, "-p", "2222", "-oPidFile=/lab/sshd.pid", check=True)
    supported = output("ssh", "-Q", "kex").splitlines()
    hybrid = [k for k in (ML, SN) if k in supported]
    if hybrid:
        command(*base, "-p", "2223", "-oPidFile=/lab/strict.pid",
                "-oKexAlgorithms="+",".join(hybrid), check=True)
    command(*base, "-p", "2224", "-oPidFile=/lab/classical.pid",
            "-oKexAlgorithms="+CLASSIC, check=True)
    command(*base, "-p", "2225", "-oPidFile=/lab/restricted.pid",
            "-oKexAlgorithms="+CLASSIC, check=True)
    time.sleep(.2)
    maps = {}
    for file in ("nginx.pid", "sshd.pid"):
        pid = Path(file).read_text().strip()
        paths = sorted(set(re.findall(r"/[^\n ]*lib(?:ssl|crypto)\.so[^\n ]*",
                                     Path(f"/proc/{pid}/maps").read_text())))
        maps[file] = {p: command("dpkg-query", "-S", p).stdout.strip() for p in paths}
    return dict(ssh=command("ssh", "-V").stderr.strip(), openssl=output("openssl", "version"),
                packages=output("dpkg-query", "-W", "-f=${binary:Package} ${Version}\\n",
                                "openssh-client", "openssh-server", "openssl", "nginx"),
                runtime_maps=maps, strict_available=bool(hybrid))


def ssh(port, algorithm=None):
    available = output("ssh", "-Q", "kex").splitlines()
    if algorithm and algorithm not in available:
        return dict(status="client_unsupported", kex=None)
    args = ["ssh", "-vv", "-F", "/dev/null", "-i", "/lab/user", "-p", str(port),
            "-oIdentitiesOnly=yes", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
            "-oUserKnownHostsFile=/lab/known", "-oConnectTimeout=5"]
    if algorithm:
        args.append("-oKexAlgorithms="+algorithm)
    r = command(*args, "root@server", "true")
    if r.returncode:
        return dict(status="rejected" if "no matching key exchange method" in r.stderr else "failed", kex=None)
    found = re.search(r"kex: algorithm: (\S+)", r.stderr)
    signature = re.search(r"kex: host key algorithm: (\S+)", r.stderr)
    assert found and signature
    return dict(status="authenticated", kex=found[1], host_signature=signature[1], user_key="Ed25519")


def tls():
    r = command("openssl", "s_client", "-brief", "-tls1_3", "-connect", "server:8443",
                "-servername", "server", "-CAfile", "/lab/server.pem", "-verify_return_error", input="")
    group = re.search(r"(?:Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key): ([^,\s]+)", r.stderr)
    openssl = dict(status="connected" if not r.returncode and "TLSv1.3" in r.stderr else "failed",
                   group=group[1] if group else None)
    g = command("gnutls-cli", "--x509cafile", "/lab/server.pem", "--port", "8443",
                "--priority", "NORMAL:-VERS-ALL:+VERS-TLS1.3", "server", input="")
    description = re.search(r"(?m)^- Description: (.*)", g.stdout)
    gnutls = dict(status="connected" if not g.returncode and description else "failed",
                  description=description[1] if description else None)
    curl = command("curl", "--silent", "--show-error", "--fail", "--noproxy", "*", "--tlsv1.3",
                   "--tls-max", "1.3", "--cacert", "/lab/server.pem", "https://server:8443")
    return dict(openssl=openssl, gnutls=gnutls,
                curl=dict(status="connected" if curl.returncode == 0 and curl.stdout == "ready" else "failed",
                          implementation=output("curl", "--version").splitlines()[0], group="unmeasured"))


def client():
    matrix = {name: {label: ssh(port, algorithm) for label, algorithm in
                    (("default", None), ("classical", CLASSIC), ("sntrup", SN), ("mlkem", ML))}
              for name, port in (("distribution", 2222), ("strict", 2223),
                                 ("classical_only", 2224), ("restricted", 2225))}
    assert matrix["classical_only"]["default"]["kex"] == CLASSIC
    assert matrix["restricted"]["default"]["kex"] == CLASSIC
    assert matrix["strict"]["classical"]["status"] in ("rejected", "failed")
    assert all(p["status"] != "failed" for k, probes in matrix.items() if k != "strict" for p in probes.values())
    result = dict(ssh=matrix, tls=tls(), client=command("ssh", "-V").stderr.strip(),
                  production_authorized=False)
    assert all(probe["status"] == "connected" for probe in result["tls"].values())
    return result


if __name__ == "__main__":
    print(json.dumps(configure() if sys.argv[1] == "server" else client(), sort_keys=True))
