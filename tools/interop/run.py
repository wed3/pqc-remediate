#!/usr/bin/env python3
"""Cross-version clients against one disposable server; no host networking or bind mounts."""

import argparse
import json
import os
from pathlib import Path
import subprocess as sp
import uuid

ROOT = Path(__file__).resolve().parents[2]
IMAGES = ("debian:12", "debian:13", "ubuntu:22.04", "ubuntu:24.04", "ubuntu:26.04")


def run(*args, **kw):
    return sp.run(args, check=True, text=True, timeout=600, **kw)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", choices=IMAGES, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if os.getenv("GITHUB_ACTIONS") != "true":
        parser.error("run on an isolated disposable Actions runner")
    args.output.mkdir(parents=True, exist_ok=False)
    network = "pqc-interop-" + uuid.uuid4().hex
    containers = []
    run("docker", "network", "create", network, stdout=sp.DEVNULL)
    try:
        def start(image, name):
            cid = run("docker", "run", "-d", "--network", network, "--network-alias", name,
                      "--pids-limit", "256", "--security-opt=no-new-privileges", "-w", "/lab", image,
                      "sleep", "3600", stdout=sp.PIPE).stdout.strip()
            containers.append(cid)
            for file in ("guest.py", "runtime.py"):
                run("docker", "cp", str(ROOT / "tools/interop" / file), cid+":/lab/"+file)
            # APT executes only in these new unprivileged-network containers.
            run("docker", "exec", "-e", "DEBIAN_FRONTEND=noninteractive", cid, "sh", "-ec",
                "printf '#!/bin/sh\\nexit 101\\n' >/usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d; "
                "apt-get -o APT::Update::Error-Mode=any update -qq; "
                "apt-get install -y --no-install-recommends python3 openssh-client openssh-server nginx openssl curl ca-certificates gnutls-bin",
                stdout=sp.DEVNULL)
            if name == "server":
                run("docker", "exec", "-e", "DEBIAN_FRONTEND=noninteractive", cid, "sh", "-ec",
                    'for package in apache2 haproxy caddy; do '
                    'if apt-cache show "$package" >/dev/null 2>&1; then '
                    'apt-get install -y --no-install-recommends "$package"; fi; done',
                    stdout=sp.DEVNULL)
            return cid

        server = start(args.server, "server")
        metadata = json.loads(run("docker", "exec", server, "python3", "-B", "guest.py", "server", stdout=sp.PIPE).stdout)
        metadata["image"] = run("docker", "inspect", "--format", "{{.Image}}", server, stdout=sp.PIPE).stdout.strip()
        (args.output / "server.json").write_text(json.dumps(metadata, indent=2))
        # Only dedicated disposable credentials and the public lab CA leave the server.
        for name in ("user", "server.pem", "server-capabilities.json"):
            run("docker", "cp", server+":/lab/"+name, str(args.output / name))
        known = run("docker", "exec", server, "cat", "/etc/ssh/ssh_host_ed25519_key.pub", stdout=sp.PIPE).stdout
        known = " ".join(known.split()[:2])
        (args.output / "known").write_text("".join(f"[server]:{p} {known}\n" for p in (2222,2223,2224,2225)))
        for image in IMAGES:
            client = start(image, "client-"+image.replace(":", "-"))
            for name in ("user", "server.pem", "known", "server-capabilities.json"):
                run("docker", "cp", str(args.output / name), client+":/lab/"+name)
            result = json.loads(run("docker", "exec", client, "python3", "-B", "guest.py", "client", stdout=sp.PIPE).stdout)
            result.update(server_image=args.server, client_image=image,
                          client_digest=run("docker", "inspect", "--format", "{{.Image}}", client, stdout=sp.PIPE).stdout.strip())
            (args.output / (image.replace(":", "-")+".json")).write_text(json.dumps(result, indent=2))
    finally:
        for cid in reversed(containers):
            run("docker", "rm", "-f", cid, stdout=sp.DEVNULL)
        run("docker", "network", "rm", network, stdout=sp.DEVNULL)
        # Never publish private keys or credential material as artifacts.
        for name in ("user", "server.pem", "known", "server-capabilities.json"):
            (args.output / name).unlink(missing_ok=True)


if __name__ == "__main__":
    main()
