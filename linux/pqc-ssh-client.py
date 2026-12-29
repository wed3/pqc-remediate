#!/usr/bin/env python3
"""Opt-in per-destination SSH hybrid preference. Default invocation is read-only.

Creates a separate file for explicit ssh -F use. Never edits user/system SSH
configuration, installs packages, changes a server or claims authentication PQC.
Conservative policy inspection refuses scoped or explicit algorithm overrides.
"""

import argparse
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess

HYBRIDS = ('mlkem768x25519-sha256', 'sntrup761x25519-sha512',
           'sntrup761x25519-sha512@openssh.com')
HEADER = '# pqc-check explicit per-destination SSH preference v1\n'
MAX_CONFIG = 256 * 1024


def read_regular(path):
    path = Path(path).absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('symlink configuration is report-only')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CONFIG:
            raise ValueError('nonregular or oversized configuration')
        data = stream.read(MAX_CONFIG+1)
    if len(data) > MAX_CONFIG:
        raise ValueError('oversized configuration')
    return data


def inspect_policy(user, system, dropins):
    """Recognize only ordinary global defaults and the standard drop-in include.

    Host/Match/Include semantics are not approximated. Unrecognized scopes and
    directives that affect algorithm or configuration selection stay report-only.
    """
    seen, identities, total = set(), {}, 0
    pending = [Path(user), Path(system)]
    while pending:
        path = pending.pop().absolute()
        if path in seen:
            raise ValueError('recursive or repeated configuration include')
        seen.add(path)
        if len(seen) > 64:
            raise ValueError('configuration count exceeded')
        if path.is_symlink():
            raise ValueError('symlink configuration is report-only')
        if not path.exists():
            # Dangling links rejected above; absent standard config is permitted.
            continue
        data = read_regular(path)
        total += len(data)
        if total > MAX_CONFIG:
            raise ValueError('configuration budget exceeded')
        identities[str(path)] = hashlib.sha256(data).hexdigest()
        for line in data.decode('utf-8').splitlines():
            lexer = shlex.shlex(line, posix=True)
            lexer.whitespace_split = True
            words = list(lexer)
            if not words:
                continue
            # OpenSSH permits option=value as well as option value.
            if '=' in words[0]:
                key, value = words.pop(0).split('=', 1)
                words = [key, value, *words]
            elif len(words) > 1 and words[1] == '=':
                words.pop(1)
            key, values = words[0].lower(), words[1:]
            if key == 'host' and values == ['*']:
                continue
            if key in ('host', 'match', 'kexalgorithms', 'canonicalizehostname',
                       'canonicaldomains', 'canonicalizemaxdots', 'hostname',
                       'proxycommand', 'proxyjump', 'tag'):
                raise ValueError('explicit policy or scoped connection is report-only')
            if key == 'include':
                expected = str(Path(dropins).absolute() / '*.conf')
                if path != Path(system).absolute() or values != [expected]:
                    raise ValueError('nonstandard include is report-only')
                matches = sorted(glob.glob(expected))
                if len(matches) > 64:
                    raise ValueError('configuration count exceeded')
                pending.extend(Path(p) for p in matches)
    return identities


def effective(destination, config=None):
    args = ['ssh']
    if config is not None:
        args += ['-F', str(config)]
    text = subprocess.check_output(args + ['-G', destination], text=True, stderr=subprocess.DEVNULL,
                                   timeout=10)
    result = {}
    # ssh -G has repeated multi-value keys; retain ordering and every value.
    for line in text.splitlines():
        fields = line.split(None, 1)
        if len(fields) != 2:
            raise ValueError('invalid effective SSH configuration')
        key, value = fields
        result.setdefault(key.lower(), []).append(value.strip())
    if len(result.get('kexalgorithms', [])) != 1:
        raise ValueError('effective key exchange list unavailable')
    return result


def plan(destination, user=None, system=Path('/etc/ssh/ssh_config'),
         dropins=Path('/etc/ssh/ssh_config.d')):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', destination):
        raise ValueError('use a literal destination name or IPv4 address without user, options or patterns')
    user = Path.home() / '.ssh/config' if user is None else Path(user)
    if Path('/etc/crypto-policies/back-ends/openssh.config').exists():
        raise ValueError('distribution crypto policy is report-only')
    identities = inspect_policy(user, system, dropins)
    original = effective(destination)
    allowed = original['kexalgorithms'][0].split(',')
    supported = subprocess.check_output(['ssh', '-Q', 'kex'], text=True, timeout=10).splitlines()
    choices = [h for h in HYBRIDS if h in allowed and h in supported]
    result = dict(destination=destination, state='report_only', allowed=allowed,
                  proposed=allowed, configuration=identities, policy_paths=[str(user), str(system), str(dropins)], backups_required=False,
                  scope='explicit ssh -F invocation for this destination only',
                  authentication='unchanged; signature algorithms not assessed', original=original)
    if choices and allowed[0] in choices and (allowed[0] == HYBRIDS[0] or choices[0] != HYBRIDS[0]):
        result['state'] = 'already_hybrid'
        return result
    if not choices:
        return result
    result['proposed'] = choices + [a for a in allowed if a not in choices]
    paths = [Path(p).absolute() for p in (user, system) if Path(p).exists()]
    if any(not re.fullmatch(r'/[A-Za-z0-9_./-]+', str(p)) for p in paths):
        raise ValueError('configuration path cannot be represented safely')
    content = (HEADER + f'Host {destination}\n    KexAlgorithms '+','.join(result['proposed'])+'\nHost *\n'
               + ''.join(f'    Include {p}\n' for p in paths))
    result.update(state='available', algorithm=choices[0], content=content,
                  change='hybrid_algorithm_transition' if allowed[0] in HYBRIDS else 'preference_improvement')
    return result


def confirm(action):
    with open('/dev/tty', 'w', encoding='utf-8') as tty:
        tty.write(f'Type {action} to authorize this separate SSH configuration file: ')
        tty.flush()
    with open('/dev/tty', 'r', encoding='utf-8') as tty:
        if tty.readline().strip() != action:
            raise ValueError('authorization declined')


def deploy(result, output):
    if result['state'] != 'available':
        raise ValueError('no eligible preference change')
    output = Path(output).absolute()
    if any(p.is_symlink() for p in (output, *output.parents)):
        raise ValueError('symlink output is refused')
    # Resolve dot segments only after refusing existing symlink components.
    output = output.resolve(strict=False)
    if (output.name == 'config' or output.suffix == '.conf'
            or any(str(output).startswith(p) for p in ('/etc/', '/usr/', '/var/', '/proc/', '/sys/'))):
        raise ValueError('choose a separate user file outside automatic include paths, without .conf suffix')
    parent_info = output.parent.stat()
    if parent_info.st_uid != os.geteuid() or parent_info.st_mode & 0o022:
        raise ValueError('output directory must be owned and writable only by this user')
    content = result['content'].encode('utf-8')
    if output.exists():
        existing = output.lstat()
        if existing.st_uid != os.geteuid() or stat.S_IMODE(existing.st_mode) != 0o600:
            raise ValueError('existing managed file must be owned and mode 0600')
        if read_regular(output) == content:
            return 'unchanged'
        raise ValueError('existing output differs; it is never overwritten')
    # Preflight in a private sibling directory is required before asking consent.
    import tempfile
    with tempfile.TemporaryDirectory(prefix='.pqc-ssh-', dir=output.parent) as tmp:
        candidate = Path(tmp) / 'candidate'
        candidate.write_bytes(content)
        if inspect_policy(*result['policy_paths']) != result['configuration']:
            raise ValueError('configuration changed before validation')
        got = effective(result['destination'], candidate)
        expected = dict(result['original'], kexalgorithms=[','.join(result['proposed'])])
        if got != expected:
            changed = sorted(k for k in got.keys() | expected.keys() if got.get(k) != expected.get(k))
            raise ValueError('effective settings changed outside the requested preference: '+','.join(changed))
        control = 'pqc-unrelated.invalid'
        if effective(control, candidate) != effective(control):
            raise ValueError('unrelated destination configuration changed')
        confirm('CONFIGURE')
        if inspect_policy(*result['policy_paths']) != result['configuration']:
            raise ValueError('configuration changed during confirmation')
        if effective(result['destination']) != result['original']:
            raise ValueError('effective configuration changed during confirmation')
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
    return 'created'


def rollback(path):
    path = Path(path).absolute()
    data = read_regular(path)
    info = path.stat()
    if (not data.startswith(HEADER.encode()) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError('not an owned private managed configuration')
    confirm('REMOVE')
    if read_regular(path) != data:
        raise ValueError('managed configuration changed during confirmation')
    path.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', nargs='?')
    parser.add_argument('--write', type=Path, metavar='FILE', help='confirm creation for explicit ssh -F use')
    parser.add_argument('--rollback', type=Path, metavar='FILE', help='confirm removal of a managed file')
    args = parser.parse_args()
    try:
        if args.rollback:
            if args.destination or args.write:
                raise ValueError('rollback cannot be combined with a destination or write')
            rollback(args.rollback)
            print('Removed explicit configuration. Use the original ssh invocation.')
            return
        if not args.destination:
            raise ValueError('destination required')
        result = plan(args.destination)
        if args.write:
            result['write_result'] = deploy(result, args.write)
        # Configuration file contents and host/user effective settings are not logs.
        print(json.dumps({k: v for k, v in result.items() if k not in ('original', 'content', 'configuration', 'policy_paths')},
                         sort_keys=True, indent=2))
    except UnicodeError:
        parser.exit(2, 'Report-only: configuration encoding is unsupported.\n')
    except ValueError as exc:
        parser.exit(2, 'Report-only: '+str(exc)+'.\n')
    except (OSError, subprocess.SubprocessError):
        parser.exit(2, 'Report-only: configuration access or SSH validation failed.\n')


if __name__ == '__main__':
    main()
