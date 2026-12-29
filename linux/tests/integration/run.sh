#!/bin/bash
# No host mounts. Copy the Linux tree and historical test inputs into a disposable container.
set -euo pipefail
image=$1
mode=$2
case "$image" in debian:12|debian:13|ubuntu:24.04|ubuntu:26.04) ;; *) exit 2 ;; esac
case "$mode" in inventory|transaction) ;; *) exit 2 ;; esac
out=$(mktemp -d)
echo "Reports in $out"
if [[ -n ${GITHUB_OUTPUT:-} ]]; then echo "reports=$out" >>"$GITHUB_OUTPUT"; fi
id=$(docker run -d --init --pids-limit 512 "$image" sleep 1800)
finish() {
  status=$?
  trap - EXIT
  for f in report evidence; do
    docker exec "$id" cat "/tmp/$f.json" >"$out/$f.json" || status=1
  done
  docker rm -f "$id" >/dev/null
  if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    {
      echo "### $image / $mode (exit $status)"
      echo '    Container result'
      sed 's/^/    /' "$out/report.json"
    } >>"$GITHUB_STEP_SUMMARY"
  fi
  exit "$status"
}
trap finish EXIT
docker cp linux "$id":/
docker cp compatibility "$id":/
docker exec "$id" bash linux/tests/integration/setup.sh "$mode"
docker exec "$id" python3 linux/tests/integration/applications.py
docker exec "$id" python3 linux/tests/check_apt_api.py
docker exec "$id" python3 -B -m unittest discover -s linux/tests
docker exec "$id" python3 -B linux/tests/integration/check.py "$mode"
