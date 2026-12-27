#!/bin/bash
set -euo pipefail
test -f /.dockerenv && test "$PWD" = /lab || exit 2
export DEBIAN_FRONTEND=noninteractive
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
printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
chmod 755 /usr/sbin/policy-rc.d
shopt -s nullglob
for f in /etc/apt/sources.list.d/*; do mv "$f" /lab/; done
source_line() {
  echo "deb [signed-by=/usr/share/keyrings/$ID-archive-keyring.gpg] http://$1 $VERSION_CODENAME$2 main"
}
source_line "$base" '' >/etc/apt/sources.list
update() { apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=2 update; }
update
# Reconstruct the signed release family in a fresh, unpublished container only.
packages=(openssh-client openssh-server openssh-sftp-server openssl)
for lib in libssl3t64 libssl3 openssl-provider-legacy; do
  if apt-cache madison "$lib" | grep -q /main; then packages+=("$lib"); fi
done
pins=()
for p in "${packages[@]}"; do
  v=$(apt-cache madison "$p" | awk '/\/main / {print $3; exit}')
  test -n "$v"
  pins+=("$p=$v")
done
source_line "$base" -updates >>/etc/apt/sources.list
source_line "$security" -security >>/etc/apt/sources.list
update
apt-get -y --allow-downgrades --no-remove --no-install-recommends install python3-apt nginx "${pins[@]}"
if [[ $3 == updated ]]; then apt-get -y --no-remove upgrade; fi
