[Project](../README.md) / 04 of 09

# Collect events and verify Wazuh

Use a root session on the indicated hosts. The original applications retain some `corvane` identifiers from the first version. The final service names and the event field `brand` use Covain. The collector accepts only its assigned desk.

## 1. Start local collection on all three VMs

```bash
cd /opt/covain/code
case "$(hostname -s)" in
  covain-iris) DESK=G1; UNIT=wazuh-agent ;;
  covain-openvas) DESK=G2; UNIT=wazuh-agent ;;
  covain-wazuh) DESK=G3; UNIT=wazuh-manager ;;
  *) exit 2 ;;
esac
printf 'DESK=%s\n' "$DESK" > /etc/covain/desk.env
install -d -m 0750 -o root -g wazuh /var/log/covain
touch /var/log/covain/desk.json
chown root:wazuh /var/log/covain/desk.json
chmod 0640 /var/log/covain/desk.json
install -m 0644 detection/covain-events.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now covain-events
systemctl is-active covain-events
```

[events.py](../detection/events.py) reads the local container's output, normalizes Apache-escaped JSON and tracks the latest Docker timestamp. The same timestamped line produces the same reference after restart. Creation and subsequent changes to a ticket remain distinct. The collector needs Docker access and therefore runs as a trusted host service. Never give students access to the Docker socket.

## 2. Register the JSON log

On each host back up `ossec.conf`, then copy the complete [localfile stanza](../detection/localfile.xml) inside an existing `<ossec_config>` block exactly once. Check existing entries before editing.

```bash
cd /opt/covain/code
cp -p /var/ossec/etc/ossec.conf "/var/ossec/etc/ossec.conf.$(date -u +%Y%m%dT%H%M%SZ).bak"
cat detection/localfile.xml
editor /var/ossec/etc/ossec.conf
/var/ossec/bin/wazuh-logcollector -t
systemctl restart "$UNIT"
systemctl is-active "$UNIT"
```

If validation fails, restore the saved file before restarting. The manager also receives its own desk events. Review existing FIM, security configuration assessment, rootcheck, inventory and agent health in Wazuh. Keep normal endpoint monitoring active. Only the selected desk and identity rules below go through this public connector.

## 3. Install identity collection on the Wazuh host

[identity.py](../detection/identity.py) reads selected event columns from the local Authentik PostgreSQL container in a read-only transaction. This adapter assumes a service called `postgresql`, database and user `authentik` and the original event schema. Check it on every upgrade. It uses a local cursor and UUID ledger. The first run looks back two minutes.

```bash
cd /opt/authentik
docker compose exec -T postgresql psql -U authentik -d authentik -c '\d authentik_events_event'
cd /opt/covain/code
install -d -m 0750 -o root -g wazuh /var/log/corvane
touch /var/log/corvane/authentik.json
chown root:wazuh /var/log/corvane/authentik.json
chmod 0640 /var/log/corvane/authentik.json
install -m 0644 detection/covain-identity.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now covain-identity
systemctl status covain-identity --no-pager
```

The spelling of the identity log must match the correlation rule. Identity logs are private. Rotate both JSON logs, recreate them as `0640 root wazuh` and confirm collection after rotation. The ticket and identity readers reopen their destination on each event or cycle.

## 4. Register the rules and hook on the manager

Check for conflicting rule IDs first. Stop if any existing rules use this range. Review [desk rules](../detection/desks.xml), [identity rules](../detection/identity.xml), the [integration block](../detection/manager.xml) and [spool hook](../detection/custom-covain).

```bash
cd /opt/covain/code
grep -RE 'id="1105(0[01345]|1[0-7])"' /var/ossec/etc/rules/ || true
install -m 0640 -o root -g wazuh detection/desks.xml /var/ossec/etc/rules/covain-desks.xml
install -m 0640 -o root -g wazuh detection/identity.xml /var/ossec/etc/rules/covain-identity.xml
install -d -m 0700 -o wazuh -g wazuh /var/spool/covain
install -m 0750 -o root -g wazuh detection/custom-covain /var/ossec/integrations/custom-covain
cat detection/manager.xml
editor /var/ossec/etc/ossec.conf
```

Add the displayed `<ossec_config>` block once as a separate top-level block, or merge its two children into the existing block. Ensure the JSON alert threshold includes level 3. Never paste a bearer token into this file. Follow the [Wazuh integration reference](https://documentation.wazuh.com/4.14/user-manual/reference/ossec-conf/integration.html).

```bash
/var/ossec/bin/wazuh-analysisd -t
/var/ossec/bin/wazuh-logcollector -t
/var/ossec/bin/wazuh-integratord -t
systemctl restart wazuh-manager
/var/ossec/bin/wazuh-control status
```

## 5. Generate a normal trace

Use a designated test user. Open one desk from Authentik, create a ticket and move it forward once. Record UTC, service, ticket reference and expected group. In Wazuh search for `rule.id:110503` and `rule.id:110504`. On the manager, select only the matching metadata.

```bash
tail -n 500 /var/ossec/logs/alerts/alerts.json | jq -c '
  select(.rule.id=="110503" or .rule.id=="110504") |
  {time:.timestamp,wazuh:.id,agent:.agent.id,rule:.rule.id,group:.data.lab_group,event:.data.lab_id}'
find /var/spool/covain -maxdepth 1 -name '*.json' | wc -l
```

| Rule | Meaning | Where to look |
|---|---|---|
| 110501 | Request rejected by the desk | Desk queue |
| 110503 / 110504 / 110505 | Successful login, ticket update, logout | Desk queue |
| 110511–110514 | Authentik login, failure, logout, app authorization | Staff |
| 110515 / 110516 | Account changes or elevated identity events | Staff |
| 110517 | Five failures for the same named account within 120 seconds | High priority staff review |

Use recorded events for correlation review. An authentication threshold is a reason to investigate. It cannot establish malicious intent by itself. The original deployment also captured operational service and gateway events. Its additional host-specific rule set is outside the portable rule subset here.

[Next · Route evidence into IRIS](05-integration.md)
