"""Read official InRelease and signed SHA256 indexes without touching system APT."""
import hashlib
import lzma
import os
import re
import shutil
import subprocess
import tempfile
from datetime import timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

DAY = 86400


def fields(paragraph):
    result = {}
    key = None
    for line in paragraph.splitlines():
        if not line:
            continue
        if line.startswith((" ", "\t")) and key:
            result[key] += "\n" + line.strip()
        else:
            key, sep, value = line.partition(":")
            if not sep or not re.fullmatch("[A-Za-z0-9-]+", key) or key in result:
                raise ValueError("malformed or duplicate control field")
            result[key] = value.strip()
    return result


def verify(path, keyring, tmp):
    out = tmp / "verified"
    out.unlink(missing_ok=True)
    if shutil.which("sqv"):
        args = ["sqv", "--keyring", keyring, "--cleartext", "--output", out, path]
    else:
        args = ["gpgv", "--keyring", keyring, "--output", out, path]
    subprocess.run(args, check=True, capture_output=True, timeout=25)
    return fields(out.read_text())


def timestamp(value):
    date = parsedate_to_datetime(value)
    if date.tzinfo is None:
        raise ValueError("unsigned timezone")
    return int(date.astimezone(timezone.utc).timestamp())


def validate_release(meta, vendor, code, arch, suffix, now, cached):
    ubuntu = vendor["origin"] == "Ubuntu"
    expected = code + suffix
    alias = vendor["releases"][code].get("alias", code) + suffix
    origin = vendor["backports_origin"] if suffix == "-backports" else vendor["origin"]
    if (meta["Origin"] != origin or meta["Codename"] != (code if ubuntu else expected)
            or meta["Suite"] != alias or arch not in meta["Architectures"].split()
            or ("updates/main" if not ubuntu and suffix == "-security" else "main") not in meta["Components"].split()):
        raise ValueError("unexpected release identity")
    issued = timestamp(meta["Date"])
    if not 0 <= now - cached <= 7*DAY or not -10 <= now - issued <= (7 if suffix else 3650)*DAY:
        raise ValueError("stale or future index")
    if "Valid-Until" in meta and now >= timestamp(meta["Valid-Until"]):
        raise ValueError("expired InRelease")
    return issued


def checksum(meta, name):
    lines = [line.split() for line in meta["SHA256"].splitlines() if line.split() and line.split()[-1] == name]
    if len(lines) != 1:
        raise ValueError("missing or duplicate signed index")
    digest, size, _ = lines[0]
    if not re.fullmatch("[0-9a-f]{64}", digest) or not size.isdecimal():
        raise ValueError("invalid index identity")
    return digest, int(size)


def fetch(url, path, limit):
    subprocess.run(["curl", "-q", "--proto", "=https", "--fail", "--silent", "--show-error",
                    "--connect-timeout", "15", "--max-time", "120", "--retry", "2",
                    "--max-filesize", str(limit), "--output", path, url],
                   check=True, capture_output=True, timeout=380)
    if path.stat().st_size > limit:
        raise ValueError("download exceeds limit")


def unpack(source, destination, compressed, plain):
    if source.stat().st_size != compressed[1] or compressed[1] > 32*1024**2 or plain[1] > 192*1024**2:
        raise ValueError("index size out of bounds")
    if hashlib.sha256(source.read_bytes()).hexdigest() != compressed[0]:
        raise ValueError("compressed index checksum")
    digest = hashlib.sha256()
    with lzma.open(source) as reader, destination.open("wb") as writer:
        while chunk := reader.read(256*1024):
            if writer.tell() + len(chunk) > plain[1]:
                raise ValueError("expanded index size")
            writer.write(chunk)
            digest.update(chunk)
        if writer.tell() != plain[1] or digest.hexdigest() != plain[0]:
            raise ValueError("expanded index checksum")


def repository(vendor, code, arch, suffix, cache, offline, work, now):
    suite = code + suffix
    root = vendor.get("ports", {}).get(arch, vendor["security" if suffix == "-security" else "archive"])
    url = root + "/dists/" + suite
    name = "main/binary-" + arch + "/Packages"
    cache = cache / suite
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache) as stage:
        stage = Path(stage)
        local = cache if offline else stage
        signed, index = local/"InRelease", local/"Packages.xz"
        if not offline:
            fetch(url + "/InRelease", signed, 4*1024**2)
        if signed.is_symlink() or index.is_symlink():
            raise ValueError("unexpected cache link")
        if signed.stat().st_size > 4*1024**2:
            raise ValueError("oversized InRelease")
        meta = verify(signed, vendor["keyring"], stage)
        issued = validate_release(meta, vendor, code, arch, suffix, now, int(signed.stat().st_mtime) if offline else now)
        compressed = checksum(meta, name+".xz")
        if not offline:
            relative = (name.rsplit("/", 1)[0] + "/by-hash/SHA256/" + compressed[0]
                        if meta.get("Acquire-By-Hash") == "yes" else name + ".xz")
            fetch(url + "/" + relative, index, 32*1024**2)
        prefix = root.split("://")[1].replace("/", "_") + "_dists_" + suite + "_"
        target = work/(prefix+name.replace("/", "_"))
        unpack(index, target, compressed, checksum(meta, name))
        shutil.copyfile(signed, work/(prefix+"InRelease"))
        retrieved = int(signed.stat().st_mtime)
        if not offline:
            for file in (signed, index):
                os.replace(file, cache/file.name)
        return dict(origin=meta["Origin"], suite=suite, component="main", signed_suite=meta["Suite"],
                    url=root, issued=issued, retrieved=retrieved, expires=meta.get("Valid-Until"), authenticated=True,
                    sha256=compressed[0]), target
