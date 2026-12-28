"""Verify separate APT simulation and full observed installed-package deltas.

Records remain untrusted until source/run provenance is checked. Nothing here
installs packages, refreshes lists or accepts an imported command for execution.
"""

import re
import sys

from .protocol import ROOT
from .measurements import command, inventory, COMMANDS

sys.path.insert(0, str(ROOT / 'tools/discovery'))
from candidates import newer


def changes(text, before_inventory, allowed_architecture):
    """Parse an executed simulation without presupposing its dependency closure."""
    if re.search(r'(?m)^\s*(?:Remv|Purg)\s', text):
        raise ValueError('resolver removed packages')
    found = {}
    lines = re.findall(r'(?m)^Inst .*$', text)
    for line in lines:
        match = re.fullmatch(r'Inst ([a-z0-9.+-]+)(?::(amd64|arm64|all))? '
                             r'\[([^\]]+)\] \(([^ ]+) [^\n]*\[([^\]]+)\]\)', line)
        if not match:
            raise ValueError('unrecognized resolver change')
        name, arch, before, after, index_arch = match.groups()
        if not re.fullmatch(r'[0-9][a-zA-Z0-9.+:~\-]{0,127}',after):
            raise ValueError('invalid resolver version operand')
        architecture = arch or index_arch
        package = name+':'+architecture
        if (package in found or architecture not in (allowed_architecture, 'all')
                or index_arch != architecture or before_inventory.get(package) != before):
            raise ValueError('resolver architecture, duplicate or starting version mismatch')
        found[package] = after
    for package, version in found.items():
        # Established distribution version ordering. Missing dpkg is a blocker on
        # CachyOS; run this verifier in a disposable Debian/Ubuntu environment.
        if not newer(version, before_inventory[package]):
            raise ValueError('transaction is not an upgrade')
    return found


def verify(objects):
    record = objects.manifest
    tx = record['transaction']
    expected = {a['package']: a['version'] for a in tx['archives']}
    if not expected:
        raise ValueError('no package transaction to qualify')
    resolver = command(objects, tx['resolver'], 'resolver')
    args = [*COMMANDS['resolver'], *(n+'='+expected[n] for n in sorted(tx['requested']))]
    if resolver['argv'] != args:
        raise ValueError('independent resolver command does not bind exact targets')
    found = changes(resolver['stdout'], tx['before'], record['environment']['architecture'])
    if found != expected:
        raise ValueError('independent resolver dependency closure differs')
    actual = objects.json(tx['actual'])
    if set(actual) != {'schema', 'kind', 'before', 'after'} or actual['schema'] != 2 or actual['kind'] != 'installed_transaction':
        raise ValueError('actual transaction proof missing')
    before = inventory(objects, actual['before'])
    after = inventory(objects, actual['after'])
    if before != tx['before'] or after != tx['after']:
        raise ValueError('unexpected actual package changes')
    return dict(expected=expected, independently_simulated=found,
                before=before, after=after, unexpected_changes=[])
