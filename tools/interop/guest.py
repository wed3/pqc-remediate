"""Container-only endpoint probes. No host paths or imported programs are executed."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import time
from runtime import inventory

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


def launch(*args):
    # Daemons can keep inherited pipes open after the launcher exits.
    return sp.run(args, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=30)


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
    assert launch("nginx", "-c", "/lab/nginx.conf").returncode == 0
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
    extra = extra_servers()
    Path("server-capabilities.json").write_text(json.dumps(extra))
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
                runtime_maps=maps, service_runtime=inventory(), extra_services=extra, strict_available=bool(hybrid))


def ssh(port, algorithm=None):
    available = output("ssh", "-Q", "kex").splitlines()
    if algorithm and algorithm not in available:
        return dict(status="client_unsupported", kex=None)
    args = ["ssh", "-vv", "-F", "/dev/null", "-i", "/lab/user", "-p", str(port),
            "-oIdentitiesOnly=yes", "-oHostKeyAlgorithms=ssh-ed25519", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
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


def tls(port=8443):
    r = command("openssl", "s_client", "-brief", "-tls1_3", "-connect", "server:"+str(port),
                "-servername", "server", "-CAfile", "/lab/server.pem", "-verify_return_error", input="")
    group = re.search(r"(?:Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key): ([^,\s]+)", r.stderr)
    openssl = dict(status="connected" if not r.returncode and "TLSv1.3" in r.stderr else "failed",
                   group=group[1] if group else None)
    g = command("gnutls-cli", "--x509cafile", "/lab/server.pem", "--port", str(port),
                "--priority", "NORMAL:-VERS-ALL:+VERS-TLS1.3", "server", input="")
    description = re.search(r"(?m)^- Description: (.*)", g.stdout)
    gnutls = dict(status="connected" if not g.returncode and description else "failed",
                  description=description[1] if description else None)
    curl = command("curl", "--silent", "--show-error", "--fail", "--noproxy", "*", "--tlsv1.3",
                   "--tls-max", "1.3", "--cacert", "/lab/server.pem", "https://server:"+str(port))
    return dict(openssl=openssl, gnutls=gnutls,
                curl=dict(status="connected" if curl.returncode == 0 and bool(curl.stdout) else "failed",
                          implementation=output("curl", "--version").splitlines()[0], group="unmeasured"))


def extra_servers():
    """Only generated isolated profiles; product support for these remains read-only."""
    statuses = {}
    # Each optional endpoint is separately reported; absence never implies support.
    if shutil.which("a2enmod"):
        command("a2enmod", "ssl", check=True)
    Path("apache.conf").write_text("ServerRoot /etc/apache2\nPidFile /lab/apache.pid\n"
        "IncludeOptional mods-enabled/*.load\nIncludeOptional mods-enabled/*.conf\n"
        "Listen 8444\nUser www-data\nGroup www-data\nServerName server\nErrorLog /lab/apache.log\n"
        "<VirtualHost *:8444>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n"
        "SSLCertificateFile /lab/server.pem\nSSLCertificateKeyFile /lab/server.key\n"
        "DocumentRoot /var/www/html\n<Directory /var/www/html>\nRequire all granted\n</Directory>\n</VirtualHost>\n")
    Path("haproxy.pem").write_text(Path("server.pem").read_text()+Path("server.key").read_text())
    Path("haproxy.pem").chmod(0o600)
    Path("haproxy.cfg").write_text("global\n  maxconn 64\ndefaults\n  mode http\n"
        "  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\nfrontend tls\n"
        "  bind :8445 ssl crt /lab/haproxy.pem ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.3\n"
        "  http-request return status 200 content-type text/plain string ready\n")
    Path("Caddyfile").write_text("{\n admin off\n auto_https off\n}\nhttps://server:8446 {\n"
        " tls /lab/server.pem /lab/server.key {\n protocols tls1.3\n }\n respond ready\n}\n")
    commands = {
        "apache": (8444, ["apache2ctl", "-f", "/lab/apache.conf", "-k", "start"]),
        "haproxy": (8445, ["haproxy", "-D", "-f", "/lab/haproxy.cfg", "-p", "/lab/haproxy.pid"]),
        "caddy": (8446, ["caddy", "start", "--config", "/lab/Caddyfile", "--adapter", "caddyfile"])}
    for name, (port, args) in commands.items():
        try:
            r = launch(*args)
            statuses[name] = dict(port=port, status="running" if not r.returncode else "failed")
        except (OSError, sp.TimeoutExpired):
            statuses[name] = dict(port=port, status="unavailable")
    return statuses


def client():
    matrix = {name: {label: ssh(port, algorithm) for label, algorithm in
                    (("default", None), ("classical", CLASSIC), ("sntrup", SN), ("mlkem", ML))}
              for name, port in (("distribution", 2222), ("strict", 2223),
                                 ("classical_only", 2224), ("restricted", 2225))}
    assert matrix["classical_only"]["default"]["kex"] == CLASSIC
    assert matrix["restricted"]["default"]["kex"] == CLASSIC
    assert matrix["strict"]["classical"]["status"] == "rejected"
    assert all(probes["default"]["status"] == "authenticated" for probes in matrix.values())
    assert all(p["status"] != "failed" for k, probes in matrix.items() if k != "strict" for p in probes.values())
    extra = json.loads(Path("server-capabilities.json").read_text())
    result = dict(ssh=matrix, tls=tls(), extra_tls={name: tls(info["port"]) if info["status"] == "running"
                  else dict(status="untested_server_unavailable") for name, info in extra.items()}, client=command("ssh", "-V").stderr.strip(),
                  production_authorized=False)
    assert all(probe["status"] == "connected" for probe in result["tls"].values())
    return result


if __name__ == "__main__":
    print(json.dumps(configure() if sys.argv[1] == "server" else client(), sort_keys=True))
