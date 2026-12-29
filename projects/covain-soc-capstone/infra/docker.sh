#!/usr/bin/env bash
# Fresh Ubuntu 22.04 only. Run this before installing other components.
set -euo pipefail
[[ $(id -u) == 0 ]] || exit 1
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 22.04 ]] || exit 2
if command -v docker >/dev/null; then echo 'Docker already present. Review the version first.'; exit 3; fi
apt-get update
apt-get install -y ca-certificates curl git gnupg jq less nano nginx openssl python3 python3-defusedxml python3-venv sqlite3 unzip
install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
cat > /etc/apt/sources.list.d/docker.sources <<END
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $VERSION_CODENAME
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
END
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker
docker compose version
docker run --rm hello-world
install -d -m 0700 /etc/covain /etc/covain/tls /var/lib/covain
install -d -m 0750 /var/log/covain
