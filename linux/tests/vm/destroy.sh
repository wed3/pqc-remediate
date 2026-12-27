#!/bin/bash
set -eu
[[ $# == 1 && $1 == --all ]] || { echo 'Usage: destroy.sh --all'; exit 2; }
exec python3 -B "$(dirname "$0")/host.py" --destroy
