[Project](../README.md) / 05 of 09

# Deliver Wazuh alerts and completed Greenbone results

**Two inputs, one destination.** Wazuh provides endpoint and identity evidence. Greenbone provides report findings. Both use the IRIS v3 endpoint `/api/v2/alerts` with distinct service identities. Review the [IRIS API version notes](https://docs.dfir-iris.org/latest/changelog/) and your deployment's generated API schema before enabling delivery.

## 1. Establish ownership in IRIS

1. As administrator, create four customers. Use Shared Operations for reviewer-only identity events, G1 Managed Detection, G2 Incident Response and G3 Exposure Management for the desks. Record their numeric IDs privately.
2. Create two restricted API users. Give the Wazuh writer alert read/write for its four customers. Give the report writer alert read/write for the three desk customers only. Neither needs administration or case-management privileges. Issue separate tokens.
3. Record the instance's status ID for New and severity IDs for informational, low, medium, high and critical. The [example JSON](../integration/bridge.example.json) is a schema example. Check **every** number. The user that sends a record also needs to read that record for replay reconciliation.
4. Verify that `iris.example.org` resolves privately on Wazuh and Greenbone. Copy the verified issuing CA public certificate as `/etc/covain/iris-ca.pem` on each sender. For a private bootstrap certificate compare fingerprints with the instructor's copy first. Never export the IRIS private key.

## 2. Configure both sending hosts

Run once on the Wazuh and Greenbone machines as root. Enter only that host's token. Use a private session with shell tracing off. If session transcripts could expose the secret, use an approved secret store to populate the token file directly.

```bash
cd /opt/covain/code
umask 077
install -d -m 0700 /etc/covain /var/lib/covain
install -m 0600 integration/bridge.example.json /etc/covain/bridge.local.json
editor /etc/covain/bridge.local.json
read -rsp 'IRIS integration token: ' KEY
echo
test -n "$KEY" || exit 1
printf '%s' "$KEY" > /etc/covain/iris.token
unset KEY
chmod 0600 /etc/covain/iris.token
install -m 0644 integration/covain-bridge@.service integration/covain-bridge@.timer /etc/systemd/system/
systemctl daemon-reload
```

Replace the origin, CA path, customer and enumeration IDs. The HTTPS client verifies the hostname and rejects redirects. On Wazuh replace the `agents` mapping with the IDs from `agent_control -lc`. Desk codes represent services. On Greenbone use a root-only inbox and a trusted `tasks` map whose keys are actual Greenbone task UUIDs and whose values are `G1`, `G2` or `G3`. Only map a task if its complete report belongs to one service. Hold mixed or unassigned reports for manual attribution. The bridge refuses unknown tasks.

## 3. Validate Wazuh delivery

```bash
cd /opt/covain/code
python3 integration/bridge.py wazuh
# Review the eligible count and resolve every rejected input before enabling delivery.
systemctl start covain-bridge@wazuh.service
journalctl -u covain-bridge@wazuh.service -n 15 --no-pager
systemctl enable --now covain-bridge@wazuh.timer
```

Use a normal desk action from [step 4](04-detection.md). In IRIS filter by the expected customer and source Wazuh. Match **lab_id**, **wazuh_id**, **agent_id** and **rule_id** with the manager record. An event arriving at the wrong customer is an access incident. Stop the timer, preserve the record for review and correct the mapping before sending more.

## 4. Use completed reports

The deployed service read completed reports from the local Greenbone Management Protocol socket. It recorded report/result pairs and repeated the check roughly every five minutes. The public version consumes approved XML exports. This keeps Greenbone credentials outside the importer and makes the review boundary explicit. The timer automates delivery after export. It does not collect reports by itself.

1. In Greenbone open **Scans → Reports**, choose an existing completed report with an authorized owner and record its task ID, report ID, completion date, visible result count and filters. Check the [GMP report schema](https://docs.greenbone.net/API/GMP/gmp-22.7.html).
2. Export the full report in native XML, one report per file. Keep it in controlled evidence storage. Never put the XML into GitHub. Confirm the task belongs to the configured service. A report of a shared gateway can describe a different layer from the backend.
3. On Greenbone set `inbox` to `/var/spool/covain` in the local configuration. Stage an approved copy atomically. Use the actual local export path when prompted.

```bash
cd /opt/covain/code
install -d -m 0700 /var/spool/covain
read -rp 'Absolute path of approved XML on this machine: ' REPORT
test -f "$REPORT" || exit 1
sha256sum "$REPORT"
STAGE=$(mktemp /var/spool/covain/.pending.XXXXXX)
install -m 0600 "$REPORT" "$STAGE"
mv "$STAGE" "$STAGE.xml"
python3 integration/bridge.py reports
```

Only a complete, recognized report is eligible. Compare the count of positive scores with the source report. A score of zero is informational. A negative status is excluded. A missing end time, partial export, invalid ID or unknown task needs review. The [bridge](../integration/bridge.py) rejects DTDs and oversized files and never sends raw XML.

```bash
systemctl start covain-bridge@reports.service
journalctl -u covain-bridge@reports.service -n 15 --no-pager
systemctl start covain-bridge@reports.service
journalctl -u covain-bridge@reports.service -n 6 --no-pager
systemctl enable --now covain-bridge@reports.timer
```

On replay expect **New deliveries 0** for unchanged evidence. In IRIS each positive finding should carry **Requires Validation**, the source score, report ID, result ID, host and port. Verify each source pair in Greenbone. Keep unsupported attribution unresolved.

## 5. Understand retry behavior

The worker holds a local lock, checks the SQLite ledger and reconciles unseen references against paginated IRIS alerts before sending. A timeout after a successful POST can recover on the next run if IRIS exposes the saved reference. Use one writer per input. Independent concurrent writers could race. A different report ID creates a distinct historical observation. Delivery deduplication does not merge recurring exposures across reports.

Wazuh spool copies are removed after successful delivery. Source logs and XML remain with the operator. Archive reconciled XML outside the inbox, keep a protected ledger backup, and investigate rejected inputs. The worker sends eligible files even if a different file fails validation. Disable a timer with `systemctl disable --now covain-bridge@reports.timer` or its Wazuh counterpart and check for an already running service before changing mappings.

[Next · Limit access and automate onboarding](06-access.md)
