#!/usr/bin/env python3
"""Consolidated read-only v2 review, conflicts and local retirement restrictions."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import time
import zipfile

import jsonschema

from inputs import decode, read_file
from review_v2 import review, record_provenance
from v2.bundle import Bundle
from v2.lifecycle import consolidate
from v2.protocol import ROOT, canonical, digest, MAX_TOTAL


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', action='append', type=Path, required=True)
    parser.add_argument('--restrictions', type=Path, help='separate local reviewer decisions; never acquired from an artifact')
    parser.add_argument('--signer', action='append', default=[])
    parser.add_argument('--verify-github', action='store_true')
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--now', type=int)
    args = parser.parse_args()
    try:
        if not 1 <= len(args.bundle) <= 32:
            raise ValueError('bundle count exceeded')
        inputs = args.bundle + ([args.restrictions] if args.restrictions else [])
        paths = [p.absolute() for p in [*inputs, args.output]]
        if (any(p.is_symlink() for path in paths for p in (path, *path.parents))
                or any(args.output.absolute() == p or p in args.output.absolute().parents for p in paths[:-1])
                or sum(p.stat().st_size for p in inputs) > MAX_TOTAL):
            raise ValueError('unsafe, overlapping or oversized inputs')
        restrictions = decode(read_file(args.restrictions, 256*1024)) if args.restrictions else None
        now = int(time.time()) if args.now is None else args.now
        policy = digest(json.loads((ROOT/'compatibility/distributions.json').read_text()))
        with ExitStack() as stack:
            entries = []
            expanded = 0
            for path in args.bundle:
                bundle = Bundle(path)
                stack.callback(bundle.close)
                expanded += sum(v['size'] for v in bundle.manifest['artifacts'].values())
                if expanded > MAX_TOTAL:
                    raise ValueError('collection expansion budget exceeded')
                result = review(bundle.manifest, bundle, now, args.signer)
                if args.verify_github:
                    from v2.provenance import check
                    record_provenance(result, check(bundle.manifest, bundle.archive))
                entries.append((bundle, result))
            report = consolidate(entries, now, policy, restrictions)
            with args.output.open('xb') as stream:
                stream.write(canonical(report)+b'\n')
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RecursionError,
            zipfile.BadZipFile, jsonschema.ValidationError, subprocess.SubprocessError):
        parser.exit(2, 'v2 collection or local restrictions rejected; no conclusions written\n')


if __name__ == '__main__':
    main()
