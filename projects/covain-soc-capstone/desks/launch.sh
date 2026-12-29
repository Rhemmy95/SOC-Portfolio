#!/usr/bin/env bash
# Use once on a new host. Refuse to replace existing workloads or re-key existing state.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $(id -u) == 0 ]] || { echo 'Run via sudo.' >&2; exit 1; }
case "${1:-}" in
  g1) expected=covain-iris; mem=192m; cookie=corvane_G1 ;;
  g2) expected=covain-openvas; mem=320m; cookie=COVG2 ;;
  g3) expected=covain-wazuh; mem=192m; cookie=COVG3 ;;
  *) echo 'Usage: sudo bash desks/launch.sh g1|g2|g3' >&2; exit 2 ;;
esac
g=$1
[[ $(hostname -s) == "$expected" ]] || { echo "Expected $expected"; exit 1; }
root=/opt/covain
[[ ! -e $root/state && ! -e $root/private && ! -e /etc/nginx/covain-gate.conf ]] || { echo 'Existing installation, stop and review.'; exit 1; }
if docker container inspect "web-$g" >/dev/null 2>&1; then echo 'Container already exists'; exit 1; fi
if [[ $g == g2 ]]; then docker build --pull -f Dockerfile.jdk -t covain-java-base:local .; fi
docker build -f "Dockerfile.$g" -t "covain-$g:local" .
install -d -m 0755 "$root"
install -d -m 0700 "$root/private"
install -d -m 0700 -o 10001 -g 10001 "$root/state"
openssl rand -hex 32 > "$root/private/gate"
openssl rand -hex 32 > "$root/state/key"
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 90 \
  -keyout "$root/private/tls.key" -out "$root/private/tls.crt" \
  -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'
# A fresh Java or PHP desk needs the same schema the original migration retained.
sqlite3 "$root/state/covain.db" 'CREATE TABLE tickets(id INTEGER PRIMARY KEY,owner TEXT,client INTEGER,service INTEGER,phase INTEGER,stamp TEXT,ref TEXT);'
chown 10001:10001 "$root"/private/{gate,tls.key,tls.crt} "$root"/state/{covain.db,key}
chmod 0600 "$root"/private/{gate,tls.key,tls.crt} "$root"/state/{covain.db,key}
printf 'proxy_set_header X-Retail-Gate "%s";\nproxy_set_header Cookie "%s=$cookie_%s";\n' \
  "$(cat "$root/private/gate")" "$cookie" "$cookie" > /etc/nginx/covain-gate.conf
chmod 0600 /etc/nginx/covain-gate.conf
docker network inspect covain-desk >/dev/null 2>&1 || docker network create covain-desk >/dev/null
docker run -d --name "web-$g" --network covain-desk --publish 127.0.0.1:8080:8080 \
  --restart always --user 10001:10001 --read-only --tmpfs /tmp:size=24m,noexec,nosuid,nodev \
  --cap-drop ALL --security-opt no-new-privileges --memory="$mem" --cpus 0.25 --pids-limit 64 \
  --log-opt max-size=5m --log-opt max-file=3 -v "$root/state:/data" \
  -v "$root/private/tls.crt:/data/tls.crt:ro" -v "$root/private/tls.key:/data/tls.key:ro" \
  -v "$root/private/gate:/gate:ro" "covain-$g:local"
curl --noproxy '*' --retry 25 --retry-delay 2 --retry-all-errors --max-time 5 \
  --cacert "$root/private/tls.crt" -fsS https://localhost:8080/health
echo
