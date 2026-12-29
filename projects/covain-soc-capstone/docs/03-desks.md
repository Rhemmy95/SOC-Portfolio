[Project](../README.md) / 03 of 09

# Set up identity and the three service desks

All shell commands here run as root on the specified host. The original lab used an Authentik embedded outpost. These files replace the original address-specific migration with DNS examples. Choose a private DNS suffix you control. **Do not use the example domains literally.**

## 1. Prepare DNS and certificates

For a full build, prepare [the gateway certificates and DNS records](../access/README.md) first. Use the same private suffix in every chapter. Resume the onboarding steps after installing Authentik and creating the required IRIS cases.

| Private name | Target | HTTPS listener |
|---|---|---|
| identity.example.org | Wazuh host | 9445 |
| detection.example.org | IRIS host | 9443 |
| response.example.org | Greenbone host | 9443 |
| exposure.example.org | Wazuh host | 9443 |
| iris.example.org | IRIS host | 443 |

Use split DNS or managed host entries with each host’s private address. Confirm resolution on the servers with `getent hosts`. For the instructor workstation, forward each named service through SSM one at a time and map its test name to loopback. Preserve the registered port and DNS name. A full multi-user rollout needs a separately approved browser access path to these origins, such as an existing private network with trusted DNS and TLS. The Terraform configuration deliberately leaves internet ingress closed.

Issue a certificate per origin using your trusted CA. Copy the full chain and corresponding private key privately to `/etc/covain/tls/desk-chain.pem` and `desk-key.pem` on each desk host. On Wazuh also install `identity-chain.pem` and `identity-key.pem`. Store private keys with mode 0600. Add both custom gateway names to the identity server’s allowed outpost host names. Install the issuer's public CA certificate in client and server trust stores. Check the SAN and expiry before enabling any proxy. Use `update-ca-certificates` after placing a verified private CA certificate under `/usr/local/share/ca-certificates/`.

## 2. Install Authentik on the Wazuh host

Use the [official Compose installer](https://docs.goauthentik.io/install-config/install/docker-compose/). Run once in a fresh directory. Do not regenerate the keys on upgrades.

```bash
umask 077
install -d -m 0700 /opt/authentik
cd /opt/authentik
curl -fsSL https://docs.goauthentik.io/compose.yml -o compose.yml
test ! -e .env || exit 1
printf 'PG_PASS=%s\nAUTHENTIK_SECRET_KEY=%s\n' "$(openssl rand -hex 36)" "$(openssl rand -hex 60)" > .env
chmod 600 .env
read -rp 'Private Authentik hostname without a port: ' IDENTITY_HOST
[[ "$IDENTITY_HOST" =~ ^[a-z0-9][a-z0-9.-]+[.][a-z]{2,}$ ]] || exit 2
printf 'AUTHENTIK_WEB__BASE_URL=https://%s:9445\n' "$IDENTITY_HOST" >> .env
editor compose.yml
```

Set the [Authentik base URL](https://docs.goauthentik.io/install-config/configuration/#authentik_web__base_url) before the initial start. Use the browser-facing identity origin, including its port. Automated first boot may otherwise fail after provisioning. The bootstrap setting cannot replace a value already saved in Authentik. Check the server and worker after migrations finish.

In the vendor file keep the server’s sole published port `127.0.0.1:9000:9000`. Remove Docker socket mounts when using only the embedded outpost. Keep database volumes and generated environment references. Record the release tag. On this shared VM check memory before pulling. The original tuning allowed approximately 512 MiB for PostgreSQL, 1,400 MiB for the server and 1,100 MiB for the worker. Reassess headroom with the indexer running.

```bash
docker compose config -q
docker compose pull
docker compose up -d
docker compose ps
docker stats --no-stream
cd /opt/covain/code
install -m 0644 desks/identity.conf.example /etc/nginx/sites-available/covain-identity
editor /etc/nginx/sites-available/covain-identity
# Replace all four example names before enabling the site.
ln -s /etc/nginx/sites-available/covain-identity /etc/nginx/sites-enabled/covain-identity
nginx -t && systemctl reload nginx
```

Use an instructor tunnel to 9000 for initial setup following the downloaded release's instructions. Set the administrator password privately, enroll MFA, save recovery methods securely and test a separate login. Use the HTTPS identity origin for subsequent work. Verify the configured external URL and callback scheme.

## 3. Bind the three desk applications

1. In Authentik create `G1`, `G2`, `G3` and `Reviewers`. Keep administrators separate. Each student belongs to one student group. Reviewers have no student membership.
2. Under **Applications → Applications**, create one proxy provider per desk. Select **Forward auth (single application)** and set the external host to the complete desk HTTPS origin including 9443. Choose the default authorization flow and bind the provider to its named application.
3. Add all three providers to the embedded outpost. For each application allow **any** of the three student groups or the reviewers. Add the approved instructor through a separate binding. Check access with the policy tester, including an unassigned user.
4. Set the launch URL to the desk root. Confirm the outpost can reach the identity origin. Use the [vendor Nginx forward-auth guide](https://docs.goauthentik.io/add-secure-apps/providers/proxy/server_nginx/) when adapting header handling.

## 4. Build one desk per machine

Use **one** matching invocation per host. Start from `/opt/covain/code`. Review [launch.sh](../desks/launch.sh) before use. The script refuses to replace an existing state directory.

```bash
cd /opt/covain/code
# Run the single matching line
case "$(hostname -s)" in
  covain-iris)    bash desks/launch.sh g1 ;;
  covain-openvas) bash desks/launch.sh g2 ;;
  covain-wazuh)   bash desks/launch.sh g3 ;;
  *) exit 2 ;;
esac
docker ps --filter name=web- --format '{{.Names}} {{.Status}}'
curl --cacert /opt/covain/private/tls.crt -fsS https://localhost:8080/health
```

| Desk | Build inputs | What to check |
|---|---|---|
| Managed Detection | [Flask](../desks/app.py) · [Gunicorn image](../desks/Dockerfile.g1) | Triage and escalate a ticket |
| Incident Response | [Java servlet](../desks/Desk.java) · [Tomcat dependencies](../desks/Dockerfile.jdk) · [image](../desks/Dockerfile.g2) | Review business impact and brief the client |
| Exposure Management | [PHP](../desks/index.php) · [Apache configuration](../desks/site.conf) · [image](../desks/Dockerfile.g3) | Plan remediation and mark readiness for retest |

The original migration inherited a SQLite database. The fresh installer creates the schema before Java and PHP start. Each desk has its own database, random proxy secret, private TLS material and isolated session cookie. Docker binds the backend to loopback with a read-only root filesystem, resource limits and UID 10001. Containers still share the host kernel. Use only trusted application code.

## 5. Enable the local gateway on each host

```bash
cd /opt/covain/code
install -m 0644 desks/desk.conf.example /etc/nginx/sites-available/covain-desk
editor /etc/nginx/sites-available/covain-desk
# Replace desk.example.org throughout with this desk's name and set identity.example.org.
ln -s /etc/nginx/sites-available/covain-desk /etc/nginx/sites-enabled/covain-desk
nginx -t && systemctl reload nginx
ss -ltn | grep -E ':(8080|9443|9445)\b'
```

The [desk configuration](../desks/desk.conf.example) overwrites identity headers and forwards only the desk cookie to the application. The generated include contains a private value. Keep `nginx -T` output private. Verify a signed-out request redirects to Authentik, a normal login opens the right desk, and a second account cannot see the first person's ticket. A direct unauthenticated request to the desk root on loopback should yield 403. The health endpoint returns JSON without ticket content.

[Next · Collect and decode events](04-detection.md)
