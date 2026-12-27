"""Read-only runtime ownership inventory. Configuration text and credentials are never exported."""

from pathlib import Path
import re
import subprocess as sp


def inventory():
    programs = {"nginx", "apache2", "httpd", "haproxy", "caddy"}
    result = []
    for process in sorted(Path("/proc").iterdir()):
        if not process.name.isdigit():
            continue
        try:
            name = (process / "comm").read_text().strip()
            if name not in programs:
                continue
            executable = str((process / "exe").resolve())
            paths = sorted(set(re.findall(r"/[^\n ]*lib(?:ssl|crypto)\.so[^\n ]*",
                                         (process / "maps").read_text())))
            owners = {}
            for path in paths:
                probe = sp.run(["dpkg-query", "-S", path], capture_output=True, text=True,
                               timeout=10)
                owners[path] = probe.stdout.strip() if not probe.returncode else "unresolved"
            row = dict(process=name, executable=executable, mapped_crypto=owners)
            if name == "caddy":
                info = sp.run([executable, "build-info"], capture_output=True, text=True, timeout=10)
                compiler = re.search(r"\bgo1\.[0-9]+(?:\.[0-9]+)?\b", info.stdout)
                row.update(go_version=compiler[0] if compiler else "unverified",
                           implementation="Go TLS candidate; verify negotiated exchange independently",
                           openssl_inference=False)
            elif not paths:
                row["implementation"] = "unknown; no mapped OpenSSL observed"
            result.append(row)
        except (OSError, ProcessLookupError):
            continue
    return result
