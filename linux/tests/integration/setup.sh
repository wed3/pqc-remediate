#!/bin/bash
set -euo pipefail
test -f /.dockerenv
export DEBIAN_FRONTEND=noninteractive
printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
chmod +x /usr/sbin/policy-rc.d
apt-get -o APT::Update::Error-Mode=any update
packages=(openssh-client openssh-server openssh-sftp-server)
if [[ $1 == transaction ]]; then
  # Seed from the oldest listed signed main build in a fresh container.
  base=$(apt-cache madison openssh-client | awk '/\/main / {v=$3} END {print v}')
  if [[ -n $base ]]; then
    packages=("openssh-client=$base" "openssh-server=$base" "openssh-sftp-server=$base")
  fi
fi
apt-get install -y --no-install-recommends python3-apt python3-jsonschema gpgv openssl iproute2 procps util-linux "${packages[@]}"
mkdir -p /run/sshd
chmod 755 /run/sshd
ssh-keygen -A
sshd -t
