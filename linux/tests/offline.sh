#!/bin/bash
set -euo pipefail
tmp=$(mktemp -d)
for f in linux/pqc-check.sh config-audit/pqc-config-audit.sh linux/tests/*.sh linux/tests/integration/*.sh linux/tests/vm/*.sh; do
  bash -n "$f"
done
sh -n freebsd/pqc-check.sh
shellcheck -S error linux/pqc-check.sh config-audit/pqc-config-audit.sh freebsd/pqc-check.sh
shellcheck linux/tests/*.sh linux/tests/integration/*.sh linux/tests/vm/*.sh
PYTHONPYCACHEPREFIX="$tmp" python3 -m compileall -q linux tools/discovery tools/compatibility tools/review tools/lab
python3 -B -m unittest discover -s linux/tests -v
python3 linux/validate_evidence.py
for f in config-audit/tests/*.xml; do
  expected=2
  [[ $f == *-pq.xml ]] && expected=0
  rc=0
  config-audit/pqc-config-audit.sh --quiet --json "$tmp/fw.json" "$f" || rc=$?
  test "$rc" = "$expected"
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["checks"] and d["exit_code"]==int(sys.argv[2])' "$tmp/fw.json" "$expected"
done
linux/pqc-check.sh --no-local --json "$tmp/audit.json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["checks"] and d["mode"]=="audit" and not d["exit_code"]' "$tmp/audit.json"
python3 -B -m unittest discover -s tools/discovery -v
shellcheck tools/compatibility/provision.sh
python3 -B -m unittest discover -s tools/compatibility -v
python3 -B -m unittest discover -s tools/review -v
