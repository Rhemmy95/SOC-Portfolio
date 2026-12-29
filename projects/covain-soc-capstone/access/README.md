# Rebuild authentication and automatic onboarding

[Covain project](../README.md) · [Access model](../docs/06-access.md) · [Automation runner](../automation/README.md) · [Acceptance checks](../docs/07-evidence.md)

A student joins **one** Authentik group. The next roster cycle provisions the student's IRIS identity and individual Greenbone reader. The Automation portal resolves the same identity to its fixed project. Wazuh and the three desks use Authentik's application policies. No one needs a shared dashboard password or an AWS login.

The original exercise used custom integrations. This edition replaces fixed addresses, named exceptions and installation-specific credentials with private configuration, per-host certificates, dedicated readers and expiring snapshots. It targets Ubuntu 22.04, IRIS **v3.0.0**, an Authentik server with `ak shell`, nginx with `auth_request`, the Greenbone Community UI using GSAD, and Semaphore UI. Validate on a disposable deployment before bringing in a cohort.

```mermaid
flowchart LR
    AK[Authentik] -->|90 second publisher| R[Protected roster]
    R -->|mutual TLS| I[IRIS reconciler]
    R -->|mutual TLS| G[Greenbone reconciler]
    I --> C[Cases, alerts and follows]
    I --> P[Automation portal]
    G --> A[Individual reader and report grants]
    A --> B[Greenbone gateway]
    AK -->|SAML| W[Wazuh]
    AK -->|OIDC| C
    AK -->|Forward auth| B & P & D[Three desks]
    P --> S[Fixed Semaphore templates]
```

## 1. Prepare the hosts and site names

Complete [Terraform](../docs/01-aws.md), [host installations](../docs/02-platforms.md) and the base [Authentik installation](../docs/03-desks.md). Use the latest reviewed commit on all three hosts. These commands assume a fresh lab. Keep the original installation intact if it exists. Use DNS you control. Substitute your private suffix for `lab.example.org` throughout.

| Private destination | DNS labels under the chosen suffix | Ports |
|---|---|---|
| Wazuh host | identity, roster, exposure, wazuh, job-g3 | 9445, 9446, 9443, 9447, 9448 |
| IRIS host | iris, detection, automation, job-g1 | 443 and 9447, 9443, 9447, 9448 |
| Greenbone host | greenbone, response, job-g2 | 9447, 9443, 9448 |

Use private addresses on the three hosts, the participating containers and the instructor network. The Terraform configuration permits cross-host roster requests from IRIS and Greenbone, and fixed jobs from IRIS to the two remote nodes. The G1 job stays on the IRIS host. There is no student-facing public ingress. Use a private network path or the instructor tunnels. Per-host DNS overrides on the host do not automatically reach Docker containers. Test issuer discovery from inside IRIS and job DNS from inside Semaphore.

On each host run as root in a private Session Manager shell.

```bash
cd /opt/covain/code
git rev-parse HEAD
hostname -s
nginx -V 2>&1 | grep http_auth_request_module
bash access/install.sh
```

The [installer](install.sh) creates a virtual environment, root-only registry, runtime directory, service units and missing private configuration templates. It leaves the timers and listeners disabled. Verify `/opt/covain/code` and its parents are root-owned, readable by the gateway service and never writable by students. If the current source checkout is private to root, install a reviewed, world-readable **code-only** copy for the web unit. Never relax permissions on secret directories.

## 2. Issue private lab certificates

Use your own PKI or the [offline helper](pki.sh). On a trusted Linux workstation, in the project directory, choose an absolute path outside every repository. The helper refuses an existing destination. The workstation needs Bash, Git and OpenSSL.

```bash
umask 077
read -rp 'New absolute private bundle directory: ' OUT
bash access/pki.sh lab.example.org "$OUT"
openssl verify -CAfile "$OUT/iris/server-ca.crt" -verify_hostname automation.lab.example.org "$OUT/iris/server.crt"
openssl verify -CAfile "$OUT/wazuh/clients-ca.crt" -purpose sslclient "$OUT/iris/reader.crt"
openssl verify -CAfile "$OUT/openvas/jobs-ca.crt" -purpose sslclient "$OUT/iris/runner.crt"
```

Three independent issuers cover HTTPS servers, roster clients and job clients. Leaf certificates last 90 days. Keep `issuer/` encrypted offline. Deliver only each host's corresponding directory through an authenticated private channel to `/root/covain-bundle`. Never send the issuer keys. Install only the **public** server CA on authorized client devices. Add the public CA to application trust stores that need it, including the IRIS backend's HTTP client and Wazuh indexer for provider metadata downloads. Keep trust scoped to this training environment.

On each host after verifying the bundle provenance and hostname, install its own files.

```bash
cd /opt/covain/code
D=/etc/covain/access
for f in /root/covain-bundle/*.crt /root/covain-bundle/*.key; do
  install -o root -g root -m 0600 "$f" "$D/"
done
install -m 0644 "$D/server-ca.crt" /usr/local/share/ca-certificates/covain-lab.crt
update-ca-certificates
install -d -m 0700 /etc/covain/tls
install -m 0644 "$D/server.crt" /etc/covain/tls/desk-chain.pem
install -m 0600 "$D/server.key" /etc/covain/tls/desk-key.pem
openssl x509 -in "$D/server.crt" -noout -dates -ext subjectAltName
```

On Wazuh also install those server files as `identity-chain.pem` and `identity-key.pem` in `/etc/covain/tls`, as described in [the desk guide](../docs/03-desks.md). Include `automation.lab.example.org` and `greenbone.lab.example.org` in the identity server's list of recognized outpost hosts. On IRIS and Wazuh the native loopback listener on 443 must present a matching certificate. Configure IRIS's vendor certificate mount and Wazuh dashboard's `server.ssl.certificate` and `server.ssl.key` using copies with the minimum service-readable permissions. Leave the Wazuh indexer transport certificates untouched. Test both loopback origins with hostname validation before enabling 9447.

```bash
# On IRIS. Change iris to wazuh for the Wazuh host.
curl --resolve iris.lab.example.org:443:127.0.0.1 --cacert "$D/server-ca.crt" -IsS https://iris.lab.example.org/
```

## 3. Bootstrap Authentik on the Wazuh host

```bash
cd /opt/covain/code
PY=/opt/covain/access-venv/bin/python
"$PY" -B -m access.sync bootstrap --commit
editor /etc/covain/access/site.local.json
"$PY" -B -m access.sync publish
"$PY" -B -m access.sync publish --commit
systemctl enable --now covain-sync@publish.timer
```

The bootstrap creates four unprivileged groups if absent. An empty `reviewer_uids` list denies all reviewer enrollment. For authorized reviewers add the individual Authentik **UID** values, not usernames, UUIDs or database primary keys. Retrieve them only in a protected administrative session. The UID is the 64-character value also supplied in `X-Authentik-Uid`. Update the local file before adding Reviewers membership. The publisher excludes superusers, service accounts, ambiguous membership and any reviewer outside the allowlist. A reviewer cannot fall back into G1, G2 or G3 on removal.

Create application bindings using [the access guide](../docs/06-access.md). The three desks and two custom gateways use the [embedded outpost in single-application forward-auth mode](https://docs.goauthentik.io/add-secure-apps/providers/proxy/forward_auth/). The new gateway origins are `https://greenbone.lab.example.org:9447` and `https://automation.lab.example.org:9447`. Configure all five proxy providers on the embedded outpost. Require sign-in, MFA and a valid single role for each tile. Use direct, non-nested group membership. The [policy expression](role-policy.example) refuses overlapping student and reviewer assignments. Bind it as a required condition and review the separate instructor policy. Keep self-service group edits disabled. Confirm the outpost returns the username, UID and pipe-separated group names. The [generated nginx configuration](render.py) overwrites browser identity headers.

**Native federation.** Wazuh uses SAML and IRIS uses OIDC with their own application entries. Use [the Wazuh mapping steps](../docs/06-access.md) with `https://wazuh.lab.example.org:9447` and a reader role. Configure the IRIS redirect as `https://iris.lab.example.org:9447/oidc-authorize`. Give only the IRIS provider a custom scope named `covain_iris`. Use [this Authentik scope mapping](authentik_claim.py), including the final return statement specified there. Attach it to the provider and request the scope. Confirm the two claims in Authentik's protected preview. The IRIS username claim must match the alias the publisher derives from the user's immutable UUID. No human username or alias should imply administrative access.

Use the IRIS configuration from [step 6](../docs/06-access.md). Explicitly disable automatic unscoped first-login creation. Keep provider-verified email and MFA policies as required by your deployment. Test instructor recovery through the private administrator path before removing any local fallback. Never delegate a platform administrator credential through the student portal. The public adapters intentionally exclude shared admin impersonation.

## 4. Render and enable the site gateways

On each host render once after installing certificates. Substitute your DNS suffix. The native HTTPS proxies use upstream verification. The roster and job listeners require separate client CAs. The local web sockets may return 502 until their units start below.

```bash
cd /opt/covain/code
NODE=$(hostname -s | sed 's/^covain-//')
/opt/covain/access-venv/bin/python -B -m access.render "$NODE" lab.example.org > /etc/nginx/sites-available/covain-access
less /etc/nginx/sites-available/covain-access
ln -s /etc/nginx/sites-available/covain-access /etc/nginx/sites-enabled/covain-access
nginx -t && systemctl reload nginx
```

On IRIS and Greenbone use this probe. It discards the roster body. A request without a client certificate must fail. Use only the private roster origin on 9446.

```bash
D=/etc/covain/access
curl -fsS --cert "$D/reader.crt" --key "$D/reader.key" --cacert "$D/roster-ca.crt" \
  -o /dev/null -w '%{http_code}\n' https://roster.lab.example.org:9446/roster
```

## 5. Configure IRIS membership and the Automation portal

Create the scoped customers, non-admin groups, case pairs and dashboards in IRIS before starting synchronization. In [iris.example.json](iris.example.json), IDs illustrate the historical layout. Replace all IDs in the private copy. Set `demo_cases` to the actual excluded cases or an empty array. Reviewers need the union of the service cases, all relevant customers and a read-only dashboard group. Verify that no group grants administrative permissions. The assigned customer must own each case. A mismatch prevents activation.

The reconciler uses the IRIS v3 management API for user creation, assignment and deactivation. Use a dedicated restricted provisioning token with the necessary management rights. It also runs [a version-specific check](iris_check.py) inside the IRIS application container. It verifies group and customer links, reduces reviewer links to read-only, compares computed and cached permissions, and seeds Following only while the account is inactive. Recheck that helper against the pinned release after upgrades. Back up IRIS first. Changes to the configured case list require a deliberate map update and verification.

```bash
cd /opt/covain/code
D=/etc/covain/access
PY=/opt/covain/access-venv/bin/python
install -m 0600 "$D/server-ca.crt" "$D/iris-ca.crt"
editor "$D/site.local.json"
# Provision iris.token through a secret store at the path below, mode 0600, owner root.
test -s "$D/iris.token" || exit 1
"$PY" -B -m access.sync iris
```

Review the desired and missing counts before writing. Start with one disposable user and no entitlement to privileged roles. Grant only after checking the correct host and IDs.

```bash
"$PY" -B -m access.sync iris --commit
systemctl enable --now covain-sync@iris.timer
```

Follow [the Semaphore and fixed job instructions](../automation/README.md) before starting the Automation web unit. Its private configuration is [portal.example.json](portal.example.json). The project and template IDs must be taken from your Semaphore deployment. The browser portal needs only a private execution token, never the provisioning token.

## 6. Configure Greenbone and one-click login

Test effective access before enrollment. On a fresh Community Containers build the Guest role could not list even explicitly granted archives. The Observer role plus per-task grants passed the one-group and reviewer checks for empty archives. Confirm the actual permissions of your installed role and test with real, approved report data before relying on it. An import-only container task can hold an approved report without running a scan. Use three different task IDs. Confirm a student sees only the intended task and the reviewer sees all three. Never treat an empty archive as a completed report.

On the Greenbone host identify the local gvmd Unix socket and the SHA-256 fingerprint of the actual local GSA certificate. Verify the fingerprint through a separate trusted view of the installed certificate before pinning. Refresh the pin after rotation. The backend is fixed to loopback HTTPS port 443.

```bash
cd /opt/covain/code
D=/etc/covain/access
PY=/opt/covain/access-venv/bin/python
find /var/lib/docker/volumes -type s -name gvmd.sock -print
openssl s_client -connect 127.0.0.1:443 -servername localhost </dev/null 2>/dev/null |
  openssl x509 -noout -fingerprint -sha256
editor "$D/site.local.json"
editor "$D/web.local.json"
test -s "$D/gvmd.secret" || exit 1
"$PY" -B -m access.sync greenbone
```

Use a dedicated provisioning identity with permission to read users and tasks, create reader accounts and manage their report grants. Store its secret in `gvmd.secret`, root-only. Set the [local configuration](greenbone.example.json) to the actual restricted reader role and three distinct existing task UUIDs. Each task must belong to a single service. Never map a global reader role that already sees every report. If the tasks do not exist yet, keep the Greenbone sync disabled until the instructor supplies the approved mappings. Check [the GSA settings](gsad.example.json) for the correct public-facing origin and private leaf certificate fingerprint.

```bash
"$PY" -B -m access.sync greenbone --commit
systemctl enable --now covain-sync@greenbone.timer
systemctl enable --now covain-web.service
systemctl status covain-web.service --no-pager
```

The [GMP adapter](greenbone.py) grants task read access for one team or all three for approved reviewers. It only removes grants it owns. The [browser adapter](launch.js) supplies a constant, non-secret session marker. The [server](greenbone_web.py) exchanges the marker for the user's individual native login using a pinned local TLS connection. The native GSAD cookie stays in the service process. The browser gets a random Secure, HttpOnly, SameSite handle bound to the Authentik identity and group. Idle expiry is 15 minutes, with a one-hour maximum. Use one Gunicorn worker for the in-memory mapping. Restarting it signs out native sessions from the gateway. Verify your Greenbone UI's sign-in form, session cookie name and route set on every upgrade. If the UI changes, hold rollout and use a private individual login until the adapter has been checked.

## 7. Enroll and remove students

Create a named, active Authentik account through your approved invitation or first-login flow. Enforce a password change and MFA in that flow. Account invitation and password handling stay in Authentik. The synchronizer does not collect student passwords. On Wazuh either assign the group in Authentik or run the following for an existing **disposable** user.

```bash
cd /opt/covain/code
PY=/opt/covain/access-venv/bin/python
read -rp 'Existing disposable Authentik username: ' LOGIN
"$PY" -B -m access.sync assign --login "$LOGIN" --team G1 --commit
systemctl start covain-sync@publish.service
```

Allow two timer cycles, about three minutes, then use a fresh browser profile. Check all seven tiles, correct personal identity, only the expected two IRIS follows, no demo access and only the assigned report set. Confirm that automation cannot open the other two groups. Repeat with separate G2 and G3 users. A reviewer should see all three report sets and all six cases with no write access to investigation cases. Verify direct reads under the real user context using [the checklist](../docs/07-evidence.md).

To offboard the same disposable account, remove its entitlement and revoke active Authentik sessions. Terminate any native sessions requiring immediate revocation. Use the original team value.

```bash
"$PY" -B -m access.sync remove --login "$LOGIN" --team G1 --commit
systemctl start covain-sync@publish.service
```

IRIS deactivates managed identities. Greenbone loses the gateway entry and controlled report grants. Native identities and audit history are preserved. Disable native accounts separately if a separate login path exists. Group transfers and unmanaged collisions are held for explicit reconciliation. Never delete a registry to resolve a collision.

## 8. Operations and failure behavior

- **Preview** reads a verified snapshot and local ownership registry. It does not exercise native writes. Only `--commit` or the installed timer changes memberships.
- **A missing or old snapshot** blocks the custom gateways after six minutes. IRIS and Wazuh maintain independent native sessions. Revoke those explicitly for urgent cases.
- **A valid empty roster** removes managed access. Compare preview counts before changing group names, switching providers or publishing after a restore.
- **Private material** lives in `/etc/covain/access`, `/var/lib/covain-access`, `/var/lib/covain-web` and `/run/covain-access`. The Greenbone ownership registry and volatile web snapshot contain native reader secrets. Use encrypted storage, restrict local access and protect backups. Never copy these files to Git. Provisioning and job execution tokens must be different.
- **Rollback** stops the affected timer, removes that site's Nginx enablement link and reloads only after `nginx -t`. Revoke service tokens if necessary. Restore the matching private registry and vendor backups together. Pausing a sync does not reverse earlier grants.

```bash
systemctl list-timers 'covain-sync@*' --all
journalctl -u covain-sync@iris.service --since '15 minutes ago' --no-pager
# On the relevant host, substitute publish or greenbone for iris.
```

Read [IRIS access control](https://docs.dfir-iris.org/latest/operations/access_control/), [Authentik's nginx guidance](https://docs.goauthentik.io/add-secure-apps/providers/proxy/server_nginx/) and the [GMP reference](https://docs.greenbone.net/API/GMP/gmp-22.7.html) when adapting versions. The scripts are a reconstruction of the lab services. The public build has offline tests and needs a fresh, private integration test with the operator's own identities, issuer, tasks and case IDs.
