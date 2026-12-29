#!/usr/bin/env bash
# Install code and units, but leave synchronization and new listeners disabled for review.
set -euo pipefail
umask 077
[[ $(id -u) == 0 ]] || exit 2
cd /opt/covain/code
case "$(hostname -s)" in
  covain-wazuh) mode=publish; web=none ;;
  covain-openvas) mode=greenbone; web=gsad ;;
  covain-iris) mode=iris; web=portal ;;
  *) echo 'Unexpected host'; exit 2 ;;
esac
# The web service runs without root. Only executable code belongs in this environment.
(
  umask 022
  python3 -m venv /opt/covain/access-venv
  /opt/covain/access-venv/bin/pip install -r requirements-test.txt 'gunicorn>=23,<27'
)
install -d -m 0700 /etc/covain/access /var/lib/covain-access
group=www-data
if [[ $web != none ]]; then
  getent group covain-web >/dev/null || groupadd --system covain-web
  id covain-web >/dev/null 2>&1 || useradd --system -g covain-web --home-dir /nonexistent --shell /usr/sbin/nologin covain-web
  group=covain-web
  # An installation previously created under umask 077 needs a clean venv rebuild.
  runuser -u covain-web -- /opt/covain/access-venv/bin/gunicorn --version >/dev/null || {
    echo 'Rebuild the code-only virtual environment with umask 022.' >&2
    exit 1
  }
  if [[ ! -e /etc/covain/access/web.local.json ]]; then
    install -m 0600 "access/$web.example.json" /etc/covain/access/web.local.json
  fi
  install -m 0644 access/covain-web.service /etc/systemd/system/
fi
if [[ $mode == iris ]]; then
  install -d -m 0755 /etc/systemd/system/covain-web.service.d
  printf '[Service]\nLoadCredential=semaphore.token:/etc/covain/access/semaphore.token\n' > /etc/systemd/system/covain-web.service.d/token.conf
fi
if [[ ! -e /etc/covain/access/site.local.json ]]; then
  install -m 0600 "access/$mode.example.json" /etc/covain/access/site.local.json
fi
printf 'd /run/covain-access 0750 root %s -\n' "$group" > /etc/tmpfiles.d/covain-access.conf
systemd-tmpfiles --create /etc/tmpfiles.d/covain-access.conf
install -m 0644 access/covain-sync@.{service,timer} /etc/systemd/system/
systemctl daemon-reload
printf 'Installed %s. Complete private configuration and run the preview before enabling the timer.\n' "$mode"
