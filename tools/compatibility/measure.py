"""Isolated loopback probes using OpenSSH and nginx with the system provider."""

import re
import subprocess as sp
import time
from pathlib import Path

ML = "mlkem768x25519-sha256"
CLASSIC = "curve25519-sha256"
GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519"]


def run(*args, check=True, timeout=60):
    return sp.run(args, input="", text=True, capture_output=True, timeout=timeout, check=check)


def output(*args):
    return run(*args).stdout.strip()


def find(pattern, text):
    m = re.search(pattern, text)
    return m[1] if m else None


def initialize():
    Path("/run/sshd").mkdir(exist_ok=True)
    Path("/run/sshd").chmod(0o755)
    Path("/lab").chmod(0o755)
    run("ssh-keygen", "-A")
    run("ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", "/lab/user")
    run(
        "openssl",
        "req",
        "-nodes",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-x509",
        "-days",
        "1",
        "-subj",
        "/CN=localhost",
        "-keyout",
        "server.key",
        "-out",
        "server.pem",
    )


def owner(path):
    for name in (path, path.removeprefix("/usr"), "/usr" + path):
        result = run("dpkg-query", "-S", name, check=False)
        if result.returncode == 0:
            return result.stdout.split(":")[0]
    return None


def libraries():
    result = {}
    for cmd in (
        "/usr/bin/openssl",
        "/usr/bin/ssh",
        "/usr/sbin/sshd",
        "/usr/sbin/nginx",
        "/usr/lib/openssh/sftp-server",
    ):
        text = output("ldd", cmd)
        if "not found" in text:
            raise ValueError("missing runtime")
        result[cmd] = {p: owner(p) for p in re.findall(r"lib(?:crypto|ssl)\.so\S* => (\S+)", text)}
    return result


def mapped(pid):
    return sorted(
        set(
            line.split(None, 5)[-1].strip()
            for line in Path(f"/proc/{pid}/maps").read_text().splitlines()
            if re.search(r"/lib(crypto|ssl)\.so", line)
        )
    )


def ssh(options):
    args = [
        "ssh",
        "-vvv",
        "-i",
        "user",
        "-p",
        "2222",
        "-oIdentitiesOnly=yes",
        "-oBatchMode=yes",
        "-oUserKnownHostsFile=/dev/null",
        "-oStrictHostKeyChecking=no",
        "-oConnectTimeout=4",
    ]
    if options:
        args.append("-oKexAlgorithms=" + options)
    r = run(*args, "root@127.0.0.1", "true", check=False, timeout=12)
    if r.returncode:
        if "no matching key exchange method" in r.stderr:
            return {"group": "rejected"}
        raise ValueError("SSH session failed: " + r.stderr[-160:])
    return dict(
        group=find("kex: algorithm: (\\S+)", r.stderr),
        host=find("kex: host key algorithm: (\\S+)", r.stderr),
        user=find("signing using (\\S+)", r.stderr),
    )


def tls(groups):
    args = ["openssl", "s_client", "-brief", "-connect", "127.0.0.1:8443", "-tls1_3"]
    if groups:
        args += ["-groups", groups]
    r = run(*args, check=False)
    if r.returncode or "TLSv1.3" not in r.stderr:
        return "rejected" if "alert handshake failure" in r.stderr else None
    return find(r"(?:Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key): ([^,\s]+)", r.stderr)


def probe(configure=False, strict=False, legacy=False):
    algorithms = output("ssh", "-Q", "kex").splitlines()
    hybrids = [k for k in algorithms if k.startswith(("sntrup", "mlkem"))]
    groups = [
        g
        for g in GROUPS
        if run("openssl", "s_client", "-groups", g, "-connect", "127.0.0.1:8443", check=False).stderr.find(
            "SSL_CONF_cmd"
        )
        == -1
    ]
    args = [
        "/usr/sbin/sshd",
        "-p",
        "2222",
        "-oListenAddress=127.0.0.1",
        "-oPidFile=/lab/sshd.pid",
        "-oAuthorizedKeysFile=/lab/user.pub",
        "-oPermitRootLogin=prohibit-password",
        "-oPasswordAuthentication=no",
        "-oKbdInteractiveAuthentication=no",
    ]
    if legacy:
        args += ["-oKexAlgorithms=" + ",".join([x for x in hybrids if x.startswith("sntrup")] + [CLASSIC])]
    if configure and ML in hybrids:
        args += ["-oKexAlgorithms=" + ML + ("" if strict else "," + CLASSIC)]
    curves = ":".join(groups[:-1] if strict and len(groups) > 1 else groups) if configure else "auto"
    if legacy:
        curves = "X25519"
    Path("nginx.conf").write_text(
        "pid /lab/nginx.pid; events {} http { server { listen 127.0.0.1:8443 ssl; ssl_protocols TLSv1.3; ssl_certificate /lab/server.pem; ssl_certificate_key /lab/server.key; ssl_prefer_server_ciphers on; ssl_ecdh_curve "
        + curves
        + "; return 200; } }"
    )
    nginx = ["nginx", "-c", "/lab/nginx.conf"]
    run(*nginx, "-t")
    server = find(r"(?m)^kexalgorithms (.+)", output(*args, "-T"))
    client = find(r"(?m)^kexalgorithms (.+)", output("ssh", "-G", "127.0.0.1"))
    processes = []
    try:
        for command in (args + ["-D", "-e"], nginx + ["-g", "daemon off; master_process off;"]):
            processes.append(sp.Popen(command, stderr=sp.DEVNULL))
        for _ in range(100):
            if all(Path(f"/lab/{name}.pid").exists() for name in ("sshd", "nginx")):
                break
            time.sleep(0.1)
        time.sleep(0.2)
        if any(p.poll() is not None for p in processes):
            raise ValueError("loopback service failed")
        default = ssh(None)
        return dict(
            ssh=dict(
                available=algorithms,
                client=client,
                server=server,
                default=default["group"],
                host=default["host"],
                user=default["user"],
                forced={k: ssh(k)["group"] for k in hybrids + [CLASSIC]},
            ),
            tls=dict(
                available=groups,
                server=curves,
                default=tls(None),
                forced={g: tls(g) for g in groups},
                signature=output("openssl", "x509", "-in", "server.pem", "-noout", "-text")
                .split("Signature Algorithm: ")[1]
                .splitlines()[0],
            ),
            maps=[mapped(p.pid) for p in processes],
            providers=output("openssl", "list", "-providers"),
            runtime=output("openssl", "version"),
            libraries=libraries(),
        )
    finally:
        for p in processes:
            p.terminate()
            p.wait(timeout=8)
