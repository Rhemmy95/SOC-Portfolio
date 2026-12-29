# Connect Covain Automation to Semaphore

[Project](../README.md) · [Identity and private PKI](../access/README.md) · [Case workflow](../docs/08-investigation.md)

A student's browser signs in at the **Automation** Authentik tile. The [portal](../access/portal.py) checks the current UID, username and group against the IRIS enrollment snapshot. It selects a fixed project and template. A private Semaphore service account queues the task. The target host chooses the group from its own hostname. It has no endpoint for a playbook path, terminal command or arbitrary variables.

## 1. Prepare all three hosts

Complete [the Ansible installation](../docs/08-investigation.md) and install [the approved host wrapper](run-approved.sh) under `/usr/local/sbin/covain-job`. Review the actual target files and services on each new deployment. Missing historical logs are expected on a fresh lab. Leave any non-applicable target out of a new, reviewed copy. The published examples stop if their recorded preconditions are absent.

Install the [site-specific Nginx listener](../access/render.py) and private job certificate authorities as described in [the access guide](../access/README.md). Then, as root on each server, enable the local fixed-action handler.

```bash
cd /opt/covain/code
test -x /usr/local/sbin/covain-job || exit 1
install -m 0644 automation/covain-job.socket automation/covain-job@.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now covain-job.socket
systemctl status covain-job.socket --no-pager
nginx -t
```

The socket accepts one local request per systemd instance. [job_http.py](job_http.py) sends only the fixed host group and `check` or `apply` to the root-owned wrapper. It refuses unexpected paths, payloads and apply requests while disabled. No student may write to the source checkout, wrapper, systemd units, approved playbooks, Nginx configuration or job socket.

## 2. Prepare the IRIS host's Semaphore runner

Install [Semaphore on loopback](../docs/08-investigation.md) first. Inspect the user ID of the Semaphore container. The following steps assume the standard service name and a private Compose directory. Run as root.

```bash
cd /opt/covain/semaphore
docker compose exec -T semaphore sh -ec 'id; command -v curl; command -v git; command -v bash'
RUN_UID=$(docker compose exec -T semaphore id -u)
RUN_GID=$(docker compose exec -T semaphore id -g)
D=/etc/covain/access
PY=/opt/covain/access-venv/bin/python
install -d -o root -g root -m 0755 /opt/covain/runner
install -d -o "$RUN_UID" -g "$RUN_GID" -m 0700 /opt/covain/runner/tls
for f in server-ca.crt runner.crt runner.key; do
  install -o "$RUN_UID" -g "$RUN_GID" -m 0400 "$D/$f" "/opt/covain/runner/tls/$f"
done
"$PY" /opt/covain/code/automation/setup_jobs.py --create lab.example.org
chown -R "$RUN_UID:$RUN_GID" /opt/covain/runner/jobs
install -m 0600 /opt/covain/code/automation/runner.yml compose.override.yml
docker compose config -q
docker compose up -d
docker compose exec -T semaphore git -C /opt/covain/runner/jobs log -1 --oneline
```

Use a supported runner image with Bash, Git and curl 7.76 or newer. Review any existing override before merging [runner.yml](runner.yml). The [generator](setup_jobs.py) creates a local Git repository of six fixed scripts and refuses to overwrite an existing directory. It stores no private certificate in Git. The two read-only mounts are separate. Keep the **whole Semaphore instance dedicated** to trusted projects. Anyone able to edit or execute arbitrary jobs in this runner could use its client certificate. Do not give students or reviewers direct repository, template or shell access.

Resolve `job-g1.lab.example.org`, `job-g2.lab.example.org` and `job-g3.lab.example.org` inside the container. The G1 name must resolve to the IRIS host interface, never container loopback. If using local hosts entries, configure `extra_hosts` privately for the service. Never disable TLS verification.

## 3. Create projects, map IDs and start the portal

In the private Semaphore UI generate a temporary project provisioning API token for the instructor. Store it in `/etc/covain/access/provision.token` with mode 0600. Keep it outside the repository and shell history. The helper uses the [Semaphore API](https://api.semaphoreui.com/) only on loopback. Verify your release supports Bash templates before proceeding.

```bash
cd /opt/covain/code
D=/etc/covain/access
PY=/opt/covain/access-venv/bin/python
test -s "$D/provision.token" || exit 1
"$PY" -B automation/setup_jobs.py --provision
editor "$D/web.local.json"
```

Compare the returned map with the three projects in Semaphore. Put the real project and template IDs under `projects` in [the portal configuration](../access/portal.example.json). Replace the historical case labels with the IDs in the new IRIS deployment. Verify **one concurrent job per project**, fixed inventory and environment, no argument override and no user-supplied script. Review any pre-existing project manually. If your release uses different API fields, create the same projects and templates through the [task template UI](https://semaphoreui.com/docs/user-guide/task-templates) and record their IDs.

Revoke the provisioning token and remove its local copy. Create a separate account limited to executing the six approved templates and reading their task state. Put only its own API token in `/etc/covain/access/semaphore.token` with root ownership and mode 0600. Keep `enable_apply` false. Verify the custom portal origin is `https://automation.lab.example.org:9447` with the installed domain.

```bash
test -s /etc/covain/access/semaphore.token || exit 1
systemctl daemon-reload
systemctl enable --now covain-web.service
systemctl is-active covain-web.service
journalctl -u covain-web.service -n 15 --no-pager
```

## 4. Test without applying changes

1. Open the Automation tile as a G1 student. Run **Run check mode** once. Compare the portal job ID and alias with the task in Semaphore. The portal shows job status only. The reviewer obtains the detailed recap from the private console.
2. Check that a request for G2 or G3 is denied. Repeat for one student in each remaining team. A reviewer may inspect all three histories and run checks but cannot request apply.
3. Review the recorded role, action, template, host and check result. If the original sample targets are missing, record the hold. Do not recreate weaknesses for the sake of a successful check.
4. Confirm that no permissions changed. Attach the [change worksheet](../templates/change.md) and result to the appropriate IRIS case. The software never closes an investigation automatically.

## 5. Enable an approved change only when required

Apply has three separate controls. The operator must enable `enable_apply` in the IRIS web configuration and restart the gateway. The matching target must have a root-controlled `/etc/covain/access/enable-apply` file. Finally the instructor must grant a one-use approval on the correct VM under [the ten-minute change procedure](../docs/08-investigation.md). **Do not create the approval until the job queue is clear and the designated operator is ready.** Any eligible team member can initiate its next apply during that window. Remove unused authorizations and disable the route when finished.

For rollback, stop the web unit and timers as appropriate, disable the job socket on each target, revoke the execution token and retire its client certificate. Resolve queued jobs before restoring state. Keep the protected audit database and IRIS evidence.
