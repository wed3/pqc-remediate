"""Bounded data-only readers for local observations and Actions ZIP archives."""

import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import stat
import struct
import zipfile

MAX_FILE = 2 * 1024**2
MAX_TOTAL = 64 * 1024**2
MAX_FILES = 512
MAX_DEPTH = 32


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("nonfinite JSON number")
    return value


def decode(data):
    if len(data) > MAX_FILE:
        raise ValueError("oversized JSON record")
    value = json.loads(data, object_pairs_hook=unique, parse_float=finite_float,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        if depth > MAX_DEPTH:
            raise ValueError("excessive JSON depth")
        if isinstance(item, dict):
            pending.extend((v, depth + 1) for v in item.values())
        elif isinstance(item, list):
            pending.extend((v, depth + 1) for v in item)
    return value


def safe_name(name):
    p = PurePosixPath(name)
    if (not name or len(name) > 240 or "\\" in name or ":" in name
            or any(ord(c) < 32 for c in name) or p.is_absolute()
            or any(c in ("", ".", "..") for c in name.rstrip("/").split("/"))
            or len(p.parts) > MAX_DEPTH):
        raise ValueError("unsafe input path")
    return name.rstrip("/")


def read_file(path, limit):
    # O_NOFOLLOW also protects against replacement of the final component.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("nonregular or oversized input")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("oversized input")
    return data


def collect(root):
    """Return fully checked input or fail atomically; never extract an archive."""
    root = Path(root).absolute()
    if any(p.is_symlink() for p in (root, *root.parents)):
        raise ValueError("symlink input")
    records, count, total = [], 0, 0
    compressed_total = 0

    def consume(name, data, archive):
        nonlocal count, total
        count += 1
        total += len(data)
        if count > MAX_FILES or total > MAX_TOTAL:
            raise ValueError("input budget exceeded")
        if name.endswith(".json"):
            value = decode(data)
            if isinstance(value, dict) and "scenario" in value:
                records.append(dict(name=name, record=value, archive=archive))
            elif Path(name).name not in ("summary.json", "discovery.json", "requests.json", "reproduction.json"):
                raise ValueError("unrecognized JSON record")
        elif not name.endswith(".md"):
            raise ValueError("unsupported archive member")

    def archive(path):
        nonlocal compressed_total
        import io

        data = read_file(path, MAX_TOTAL - compressed_total)
        compressed_total += len(data)
        # Inspect the fixed EOCD before ZipFile allocates one object per central
        # directory entry. ZIP64/multidisk archives exceed this protocol's limits.
        offset = data.rfind(b"PK\x05\x06", max(0, len(data)-65557))
        if offset < 0 or len(data)-offset < 22:
            raise ValueError("missing ZIP directory")
        _, disk, directory_disk, disk_count, entries, size, start, comment = struct.unpack_from(
            "<4s4H2IH", data, offset)
        if (disk or directory_disk or disk_count != entries or entries > MAX_FILES
                or entries == 65535 or size > 512*1024 or start + size != offset
                or offset + 22 + comment != len(data)):
            raise ValueError("unsupported or oversized ZIP directory")
        digest = hashlib.sha256(data).hexdigest()
        source = dict(name=path.name, sha256=digest)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            entries = z.infolist()
            if len(entries) > MAX_FILES:
                raise ValueError("archive file count exceeded")
            names, expanded = set(), 0
            for info in entries:
                if info.orig_filename != info.filename or info.compress_type not in (
                        zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise ValueError("unsafe name or unsupported compression")
                name = safe_name(info.filename)
                if name in names:
                    raise ValueError("duplicate archive name")
                names.add(name)
                mode = info.external_attr >> 16
                if (stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR)
                        or info.flag_bits & 1):
                    raise ValueError("special or encrypted archive member")
                if info.is_dir():
                    continue
                expanded += info.file_size
                if (info.file_size > MAX_FILE or expanded + total > MAX_TOTAL
                        or info.file_size > max(1, info.compress_size) * 100):
                    raise ValueError("archive expansion budget exceeded")
                with z.open(info) as stream:
                    payload = stream.read(MAX_FILE + 1)
                if len(payload) != info.file_size or len(payload) > MAX_FILE:
                    raise ValueError("invalid archive size")
                consume(name, payload, source)

    if root.is_file():
        paths = [root]
    elif root.is_dir():
        paths = []
        visited = 0
        pending = [root]
        while pending:
            directory = pending.pop()
            with os.scandir(directory) as entries:
                for entry in entries:
                    visited += 1
                    if visited > MAX_FILES:
                        raise ValueError("input entry count exceeded")
                    p = Path(entry.path)
                    safe_name(p.relative_to(root).as_posix())
                    if entry.is_symlink():
                        raise ValueError("symlink input")
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(p)
                    else:
                        paths.append(p)

    else:
        raise ValueError("input must be a directory or ZIP")
    for path in sorted(paths):
        if path.suffix == ".zip":
            archive(path)
        else:
            consume(safe_name(path.relative_to(root).as_posix() if root.is_dir() else path.name),
                    read_file(path, MAX_FILE), None)
    return records
