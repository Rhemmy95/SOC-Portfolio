[Project](../README.md) / 08 of 09

# Investigate the cases and propose a change

The client stories are fictional. The linked alert numbers are historical lab references. Use current records and case IDs on a new installation. Never recreate a historical alert as if it were a new finding.

## 1. Assign the work

Each student acts as a consultant. Each team appoints an incident lead, evidence custodian, technical analyst and client liaison. Rotate roles across sessions. The three cross-team reviewers check scope, evidence and change safety. Only the instructor authorizes an apply.

| Team and client | Baseline | Investigation | Decision |
|---|---|---|---|
| G1 · Aster Freight | #5 | #8 · Access denials and gateway controls | Can dispatch continue using a manual manifest? |
| G2 · Beacon Learning | #6 | #9 · Tomcat interruption and recovery | Should registration pause, and what proves recovery? |
| G3 · Cedar Energy | #7 | #10 · Container identity and image changes | Should supervisors use the offline contractor roster? |

Use [the case worksheet](../templates/investigation.md) for each engagement. Keep completed copies in the customer's private case.

### G1 · Managed Detection

Trace alerts **#793–#805**. Separate expected policy denials from evidence of successful access. Compare gateway and application events. For #793, use historical Wazuh record `1798403860.427234` as a starting point. Check whether dispatch records changed before making a statement about impact. Review the rotated gateway log and SQLite permissions in #583 and #584.

### G2 · Incident Response

Review **#813–#818, #821–#823 and #828–#831**. Establish the first sign of service interruption and first confirmed successful business action. Compare #821 with Wazuh `1798403915.463065`. State what evidence is missing to assess loss of applicant data. Review #585–#587 for the gateway archive, SQLite file and Greenbone audit log.

### G3 · Exposure Management

Review **#806–#812, #819–#820 and #824–#827**. Compare service identity, container image and runtime state at each checkpoint. Correlate #810 with Wazuh `1798403896.451314`. Check whether successful ticket processing resumed after #820. Assess the gateway archive and database controls in #588 and #589.

### Suggested ten sessions

| Session | Deliverable |
|---|---|
| 1 | Confirm seven tiles, both cases, group scope, roles and backup operators |
| 2 | Map the client service, create a personal ticket at each desk and record references |
| 3 | Triage linked alerts and write a first client update |
| 4 | Reconcile all 13 investigation alerts with Wazuh and build a UTC timeline |
| 5 | Document corroboration, conflicting evidence and one alternative explanation |
| 6 | Review completed OpenVAS results and classify confidence in service attribution |
| 7 | Define containment options, business impact and rollback triggers |
| 8 | Run one team check and request a reviewer decision |
| 9 | If approved, apply once and retest. Otherwise document the hold |
| 10 | Present findings, residual risk, open work and individual contributions |

## 2. Install the reviewed playbook locally on each host

The seven baseline observations are file-permission issues. They are distinct from scanner findings. A rebuilt host may have secure defaults or no rotated log. **Do not weaken permissions or fabricate missing evidence.** Scope the signed-off target list to what is actually present. Each sample fails closed if the recorded paths, owner, directory protection, service names or expected log rotation policy differ. The G2 audit log requires a real Greenbone gateway with that log configured.

| Host | Reviewed playbook | Expected scope |
|---|---|---|
| covain-iris | [G1 case 5](../automation/G1-case-5.yml) | Two files |
| covain-openvas | [G2 case 6](../automation/G2-case-6.yml) | Three files |
| covain-wazuh | [G3 case 7](../automation/G3-case-7.yml) | Two files |

On each host as instructor, inspect the selected file, confirm the actual targets, and securely capture original metadata. The playbooks use a local connection. A controller running them inside its own container would target that container and fail the hostname check.

```bash
cd /opt/covain/code
case "$(hostname -s)" in
  covain-iris) GROUP=G1; CASE=5 ;;
  covain-openvas) GROUP=G2; CASE=6 ;;
  covain-wazuh) GROUP=G3; CASE=7 ;;
  *) exit 2 ;;
esac
python3 -m venv /opt/covain/ansible
/opt/covain/ansible/bin/pip install ansible-core
/opt/covain/ansible/bin/ansible-playbook --version
PLAY="$GROUP-case-$CASE.yml"
less "automation/$PLAY"
install -d -m 0700 /opt/covain/approved
install -o root -g root -m 0600 "automation/$PLAY" /opt/covain/approved/
install -o root -g root -m 0700 automation/run-approved.sh /usr/local/sbin/covain-job
/opt/covain/ansible/bin/ansible-playbook -i localhost, --syntax-check "/opt/covain/approved/$PLAY"
/usr/local/sbin/covain-job "$GROUP" check
```

See [Ansible check mode](https://docs.ansible.com/ansible/latest/playbook_guide/playbooks_checkmode.html). A changed count can describe one looping task covering several files. Read every item. For an existing compliant file expect no change. Capture the run ID, proposed changes, failures and readiness decision. Avoid pasting log contents or database rows.

## 3. Install Semaphore UI privately on the IRIS host

Use [Semaphore's Docker guide](https://docs.semaphoreui.com/administration-guide/installation/docker/). The [Compose example](../automation/semaphore.yml) uses SQLite and named volumes. Pick a supported immutable release tag. Secure the encryption key for restore.

```bash
umask 077
install -d -m 0700 /opt/covain/semaphore
cd /opt/covain/semaphore
install -m 0600 /opt/covain/code/automation/semaphore.yml compose.yml
test ! -e .env || exit 1
read -rp 'Reviewed Semaphore image tag: ' TAG
read -rp 'Private instructor email: ' OWNER
printf 'SEMAPHORE_VERSION=%s\nADMIN_EMAIL=%s\n' "$TAG" "$OWNER" > .env
printf 'ADMIN_PASSWORD=%s\nKEY_ENCRYPTION=%s\n' "$(openssl rand -hex 28)" "$(openssl rand -base64 32)" >> .env
chmod 600 .env
docker compose config -q
docker compose pull
docker compose up -d
docker compose ps
curl -fsS http://127.0.0.1:3000/api/ping
```

Use an instructor tunnel to port 3000, change the initial password and keep the administrative console private. Set the public origin only after commissioning the approved HTTPS gateway.

## 4. Connect identity and define the execution boundary

1. Follow [Authentik's Semaphore integration](https://integrations.goauthentik.io/infrastructure/semaphore/) and [Semaphore OpenID settings](https://semaphoreui.com/docs/admin-guide/openid). Use a confidential OIDC provider, client ID and private secret. For provider key `authentik`, register the exact redirect configured by your release, typically `https://automation.example.org/api/auth/oidc/authentik/redirect`. Match trailing slashes exactly.
2. Set `web_host` to the HTTPS origin. Under `oidc_providers.authentik` set the discovery issuer, client ID and secret, the same redirect URL, `openid profile email` scopes and the approved unique username claim. Restart the service. Verify that an ordinary account receives no administrative privileges.
3. Create three isolated projects. Give each only its own approved job templates, fixed inventory and private execution identity. Use a dedicated trusted runner per host or an instructor-mediated job. Never map the Docker socket, arbitrary extra variables, credential editing, editable repositories or a general shell into a student role.
4. For each [task template](https://semaphoreui.com/docs/user-guide/task-templates), bind one exact group and action to the chosen host. A site adapter should execute the [fixed wrapper](../automation/run-approved.sh) locally on that host. Log the Authentik subject, service, case, action, job ID and result in the private audit trail. Check the caller's entitlement on every request. Deny mismatched group and host pairs.
5. In the original build the Covain Automation tile opened a custom authorization portal with a private Semaphore worker. Installing stock Semaphore alone does not recreate that portal or associate job identities with Authentik. Until a reviewed runner or adapter is in place, use the instructor command above for check mode. Students should work from the recorded recap.

## 5. Review and retest

The operator submits a [change record](../templates/change.md). The instructor verifies evidence, confirms a current private backup and records the approved scope, expiry and rollback owner. On an authorized host the following example grants one use for up to ten minutes. **Stop before this block during training checks.** The instructor controls the marker and the executable. A playbook variable alone cannot enforce approvals.

```bash
# Authorized change window only, with GROUP and CASE still bound to the intended host.
install -o root -g root -m 0600 /dev/null "/run/covain-approve-$CASE"
/usr/local/sbin/covain-job "$GROUP" apply
/usr/local/sbin/covain-job "$GROUP" check
```

The wrapper consumes the marker before starting. A failed job needs investigation before another authorization. Verify the same inode and owner, expected mode, service health, new ticket event, Wazuh collection and IRIS delivery. Recheck permissions after the next log rotation. On a regression stop changes, preserve current tickets, restore only the verified original metadata under approval and repeat the checks. Close the case only when the reviewer accepts the evidence.
 
[Next · Operate and retire the environment](09-operations.md)
