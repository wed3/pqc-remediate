#!/bin/bash
set -euo pipefail
test "$PWD" = /lab
if [[ ! -f /.dockerenv ]]; then
  [[ ${4:-} =~ ^guest-[a-f0-9]{32}$ && $(cat /sys/class/dmi/id/product_serial) == "$4" ]] || exit 2
  systemctl stop apt-daily.timer apt-daily-upgrade.timer
fi
export DEBIAN_FRONTEND=noninteractive
# shellcheck source=/dev/null
. /etc/os-release
arch=$(dpkg --print-architecture)
test "$arch" = "$1"
test "$VERSION_CODENAME" = "$2"
case "$ID-$arch" in
  debian-*) base=deb.debian.org/debian; security=$base-security ;;
  ubuntu-amd64) base=archive.ubuntu.com/ubuntu; security=security.ubuntu.com/ubuntu ;;
  ubuntu-arm64) base=ports.ubuntu.com/ubuntu-ports; security=$base ;;
  *) exit 2 ;;
esac
dpkg-query -W -f='${Package}\n' >initial
if [[ -f /.dockerenv ]]; then
  printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
  chmod 755 /usr/sbin/policy-rc.d
fi
shopt -s nullglob
for f in /etc/apt/sources.list.d/*; do mv "$f" /lab/; done
source_line() {
  local freshness=""
  if [[ -n $2 ]]; then freshness="valid-until-max=604800 "; fi
  echo "deb [${freshness}signed-by=/usr/share/keyrings/$ID-archive-keyring.gpg] http://$1 $VERSION_CODENAME$2 main"
}
source_line "$base" '' >/etc/apt/sources.list
update() { apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=2 update; }
update
# Reconstruct the signed release family in a disposable lab only.
packages=(openssh-client openssh-server openssh-sftp-server openssl)
for lib in libssl3t64 libssl3 openssl-provider-legacy; do
  if grep -q /main <<<"$(apt-cache madison "$lib")"; then packages+=("$lib"); fi
done
pins=()
for p in "${packages[@]}"; do
  if [[ $3 == previous ]]; then
    # Keep only the family under test on its signed release revision.
    if [[ ($5 == openssl && $p == openssh-*) || ($5 == openssh && $p != openssh-*) ]]; then
      pins+=("$p")
      continue
    fi
  fi
  v=$(apt-cache madison "$p" | awk '/\/main / {print $3; exit}')
  test -n "$v"
  pins+=("$p=$v")
done
source_line "$base" -updates >>/etc/apt/sources.list
source_line "$security" -security >>/etc/apt/sources.list
update
if [[ $3 == cloud || $3 == updated ]]; then
  pins=()
  for p in openssh-server openssh-client openssh-sftp-server openssl; do
    # dpkg-query can return success for an uninstalled package in the status database.
    if [[ $(dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null || true) != installed ]]; then
      pins+=("$p")
    fi
  done
fi
if [[ $3 == services ]]; then pins+=(ca-certificates curl); fi
printf '%s\n' "${pins[@]}" >pins
apt-get -o Dpkg::Options::=--force-confold -y --allow-downgrades --no-remove --no-install-recommends install python3-apt nginx "${pins[@]}"
if [[ $3 == updated ]]; then apt-get -y --with-new-pkgs --no-remove upgrade; fi
