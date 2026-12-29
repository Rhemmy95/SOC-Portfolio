[Project](../README.md) / 02 of 09

# Install the four core services

These commands target **fresh Ubuntu 22.04 x86-64 hosts**. Use a separate private Session Manager shell per host. Keep installation output private. Record the actual package versions and Compose image digests for your build. Update unsupported dependencies before any external exposure. The original footprint is tight, particularly Wazuh with Authentik and the 4 GiB IRIS host. Do not treat it as production sizing.

## 1. Prepare all three hosts

On each machine set only the matching hostname from [the inventory](01-aws.md). Review the cloud-init hostname policy and verify the chosen name after reboot.

```bash
sudo -i
read -rp 'Assigned hostname from inventory: ' LAB_HOST
case "$LAB_HOST" in covain-iris|covain-openvas|covain-wazuh) ;; *) exit 2;; esac
hostnamectl set-hostname "$LAB_HOST"
printf 'preserve_hostname: true\n' > /etc/cloud/cloud.cfg.d/95-covain-hostname.cfg
apt-get update
apt-get install -y git ca-certificates
install -d -m 0755 /opt/covain
git clone https://github.com/Rhemmy95/SOC-Portfolio.git /opt/covain/portfolio
cd /opt/covain/portfolio
git log -1 --oneline
# Compare with the commit reviewed on the workstation before executing scripts.
ln -s "$PWD/projects/covain-soc-capstone" /opt/covain/code
cd /opt/covain/code
less infra/docker.sh
bash infra/docker.sh
hostname -s
df -h /
free -h
timedatectl status
ss -ltn
```

The [bootstrap script](../infra/docker.sh) uses the [Docker Ubuntu repository](https://docs.docker.com/engine/install/ubuntu/), the Compose plugin, Nginx, SQLite and Python. Verify Docker’s signed repository configuration. Disable the distribution's default HTTP welcome site on these new hosts if present.

```bash
if [ -L /etc/nginx/sites-enabled/default ]; then unlink /etc/nginx/sites-enabled/default; fi
nginx -t && systemctl reload nginx
```

## 2. Wazuh host only

Use the [Wazuh 4.14 all-in-one instructions](https://documentation.wazuh.com/4.14/quickstart.html). The original manager was 4.14.12. Run only on a clean host. Review the assistant before running it. Preserve the generated archive outside the repository.

```bash
umask 077
install -d -m 0700 /root/covain-wazuh
cd /root/covain-wazuh
curl -fsSLO https://packages.wazuh.com/4.14/wazuh-install.sh
less wazuh-install.sh
bash ./wazuh-install.sh -a
chmod 600 wazuh-install-files.tar
systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
filebeat test output
dpkg-query -W wazuh-manager
/var/ossec/bin/wazuh-control status
```

Move administrator credentials into an instructor vault. Confirm HTTPS on 443 through the private tunnel and review index health. Keep the indexer and server API private. Record the manager's private hostname from the Terraform hosts output, not the browser URL.

## 3. IRIS and Greenbone hosts only

Run this on each of the two hosts. Follow [Wazuh's Linux deployment guide](https://documentation.wazuh.com/4.14/installation-guide/wazuh-agent/wazuh-agent-package-linux.html). The agent package must be compatible with the manager. Check the exact package version in the previous step.

```bash
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH -o /tmp/wazuh-signing-key
gpg --show-keys --fingerprint /tmp/wazuh-signing-key
# Verify against the publisher's signing key before continuing.
gpg --dearmor --output /usr/share/keyrings/wazuh.gpg /tmp/wazuh-signing-key
chmod 0644 /usr/share/keyrings/wazuh.gpg
echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list
apt-get update
apt-cache policy wazuh-agent
read -rp 'Wazuh private DNS name: ' MANAGER
read -rp 'Matching available package version, including release suffix: ' AGENT_VERSION
WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$(hostname -s)" apt-get install -y "wazuh-agent=$AGENT_VERSION"
systemctl daemon-reload
systemctl enable --now wazuh-agent
systemctl is-active wazuh-agent
```

Back on the manager, run `/var/ossec/bin/agent_control -lc`. Record each ID next to its desk. The manager’s local events use ID `000`. Do not install a second agent there. Review upgrades of all four Wazuh components together.

## 4. IRIS host only

Follow the [DFIR-IRIS quick start](https://docs.dfir-iris.org/latest/getting_started/) for the documented v3 schema. Use a DNS name under your control, such as `iris.example.org` with private resolution to the IRIS host. The example certificate below is for private bootstrap. Replace it with a trusted certificate covering the exact hostname before onboarding other users.

```bash
umask 077
git clone --branch v3.0.0 --depth 1 https://github.com/dfir-iris/iris-web.git /opt/iris-web
cd /opt/iris-web
cp .env.example .env
chmod 600 .env
editor .env
```

In the editor set distinct random values for `POSTGRES_PASSWORD`, `POSTGRES_ADMIN_PASSWORD`, `IRIS_SECRET_KEY` and `IRIS_SECURITY_PASSWORD_SALT`. Set `IRIS_HOSTNAME` to the chosen name. Keep demo mode off. Check the example file for other required variables. Set up the certificate and start the vendor stack.

```bash
install -d -m 0755 certificates/web_certificates
read -rp 'IRIS DNS name: ' IRIS_NAME
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 90 \
  -keyout certificates/web_certificates/iris_dev_key.pem \
  -out certificates/web_certificates/iris_dev_cert.pem \
  -subj "/CN=$IRIS_NAME" -addext "subjectAltName=DNS:$IRIS_NAME,DNS:localhost,IP:127.0.0.1"
chmod 600 certificates/web_certificates/iris_dev_key.pem
docker compose config -q
docker compose pull
docker compose up -d
docker compose ps
openssl x509 -in certificates/web_certificates/iris_dev_cert.pem -noout -fingerprint -sha256
```

Allow migrations to finish. In the protected administrative session only, inspect `docker compose logs app | grep 'create_safe_admin'` for the provisioning message. Secure and rotate any initial credential immediately. Verify sign-in, then create the four customer scopes in [step 5](05-integration.md). Preserve certificate trust when replacing the bootstrap certificate. The bridge requires hostname validation.

## 5. Greenbone host only

Use the official [Greenbone Community Containers guide](https://greenbone.github.io/docs/latest/22.4/container/index.html). Inspect the current Compose download and check its port bindings. Keep the management listener on loopback. The official feed data uses moving tags.

```bash
install -d -m 0700 /opt/greenbone
cd /opt/greenbone
curl -fL https://greenbone.github.io/docs/latest/_static/compose.yaml -o compose.yaml
less compose.yaml
docker compose config -q
docker compose pull
docker compose up -d
docker compose ps -a
docker compose logs --tail=40 gvmd
```

Once gvmd has finished its database migration, use a private terminal to replace its initial password. The upstream utility takes a process argument. Use an isolated administrator session and avoid shell tracing.

```bash
read -rsp 'New Greenbone admin password: ' GB_NEW
echo
test -n "$GB_NEW" && docker compose exec -T -u gvmd gvmd gvmd --user=admin --new-password="$GB_NEW"
unset GB_NEW
docker compose logs --tail=40 ospd-openvas gvmd
```

Use the private HTTPS tunnel. In **Administration → Feed Status**, verify the feed versions and dates, then confirm import activity has finished. Completed data-only containers can exit successfully. A login screen alone does not establish feed readiness. Resolve a failed import before relying on reports. See the [maintenance workflows](https://greenbone.github.io/docs/latest/22.4/container/workflows.html). Preserve volumes during restart.

[Next · Publish the desks behind Authentik](03-desks.md)
