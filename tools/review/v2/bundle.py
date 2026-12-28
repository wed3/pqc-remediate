"""Bounded v2 ZIP bundle reader. No extraction, keys or executable input paths."""

import hashlib
import io
from pathlib import Path
import stat
import struct
import zipfile

from inputs import decode, read_file, safe_name
from .protocol import Objects, MAX_OBJECT, MAX_TOTAL, MAX_ARTIFACTS, validate, canonical

MAX_FILES = MAX_ARTIFACTS+2
MAX_MANIFEST = 2 * 1024**2


class Bundle(Objects):
    """An immutable in-memory ZIP snapshot implementing the supporting-object API."""

    def __init__(self, path):
        path = Path(path).absolute()
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('symlink bundle')
        data = read_file(path, MAX_TOTAL)
        offset = data.rfind(b'PK\x05\x06', max(0, len(data)-65557))
        if offset < 0 or len(data)-offset < 22:
            raise ValueError('missing ZIP directory')
        _, disk, directory_disk, disk_count, count, size, start, comment = struct.unpack_from(
            '<4s4H2IH', data, offset)
        if (disk or directory_disk or disk_count != count or count > MAX_FILES
                or size > 1024*1024 or start+size != offset or offset+22+comment != len(data)):
            raise ValueError('unsupported or oversized ZIP directory')
        self.archive = dict(name=path.name, sha256=hashlib.sha256(data).hexdigest())
        self.zip = zipfile.ZipFile(io.BytesIO(data))
        self.entries = {}
        expanded = 0
        try:
            if len(self.zip.infolist()) > MAX_FILES:
                raise ValueError('ZIP member count exceeded')
            for info in self.zip.infolist():
                name = safe_name(info.filename)
                mode = stat.S_IFMT(info.external_attr >> 16)
                if (name in self.entries or info.filename != info.orig_filename
                        or mode not in (0, stat.S_IFREG) or info.is_dir() or info.flag_bits & 1
                        or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                        or info.file_size > max(1, info.compress_size)*100):
                    raise ValueError('unsafe or duplicate ZIP member')
                if name == 'manifest.json':
                    limit = MAX_MANIFEST
                elif name.startswith('objects/') and len(name) == 72:
                    import re
                    if not re.fullmatch(r'objects/[0-9a-f]{64}', name):
                        raise ValueError('invalid supporting-object filename')
                    limit = MAX_OBJECT
                else:
                    raise ValueError('unexpected ZIP member')
                expanded += info.file_size
                if info.file_size > limit or expanded > MAX_TOTAL:
                    raise ValueError('ZIP expansion budget exceeded')
                self.entries[name] = info
            self.manifest = validate(decode(self._read('manifest.json', MAX_MANIFEST)))
            expected = {'manifest.json'} | {'objects/'+k for k in self.manifest['artifacts']}
            if set(self.entries) != expected:
                raise ValueError('ZIP members do not match manifest')
            if sum(v['size'] for v in self.manifest['artifacts'].values()) > MAX_TOTAL:
                raise ValueError('supporting-object budget exceeded')
        except BaseException:
            self.zip.close()
            raise

    def _read(self, name, limit):
        info = self.entries[name]
        with self.zip.open(info) as stream:
            data = stream.read(limit+1)
        if len(data) != info.file_size or len(data) > limit:
            raise ValueError('oversized or truncated ZIP member')
        return data

    def read(self, key):
        entry = self.manifest['artifacts'][key]
        data = self._read('objects/'+key, min(entry['size'], MAX_OBJECT))
        if len(data) != entry['size'] or hashlib.sha256(data).hexdigest() != key:
            raise ValueError('supporting-object size or digest mismatch')
        return data

    def verify_all(self):
        if canonical(decode(self._read('manifest.json',MAX_MANIFEST))) != canonical(self.manifest):
            raise ValueError('manifest differs from immutable artifact bytes')
        super().verify_all()

    def close(self):
        self.zip.close()
