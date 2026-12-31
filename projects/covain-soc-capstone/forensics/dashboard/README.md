[Project](../../README.md) · [Live case study](../../docs/endpoint-security.md) · [Forensic tasks](../../docs/velociraptor.md)

# Read-only endpoint dashboard

This is a portable version of the Covain interface. It reads prepared JSON files. The public snapshot builder takes reviewed exports in place of the deployed collector's private connections. It does not create users, collect endpoint data, run scans or submit case notes.

## Run the offline checks

From the capstone project directory, use Python 3.11 or newer.

```bash
python3 -B -m unittest discover -s tests -p 'test_endpoint*.py' -v
python3 forensics/plan.py G1
```

The test fixtures are isolated in memory. There are no sample reports in the queue. The planner prints task text only.

## Prepare private inputs

Keep these files outside Git. See [the projection test](../../tests/test_endpoint_security.py) for exact input shapes. Provide one reviewed mapping and inventory per group.

| Input | Required fields |
|---|---|
| Team mapping | `group` (G1, G2 or G3), `host`, numeric `agent`, numeric IRIS `customer`, `client`, `service`, HTTPS `iris` dashboard URL and a nonempty `cases` list. Each case has numeric `id`, `name`, `action` and numeric `tasks`. |
| Inventory | Matching `group`, `host` and `agent`. Include `system`, `arch`, `version`, `status`, `beat`, `at`, `captured`, numeric `files` and a `processes` list. Use Unix seconds for times. Each process has `pid`, `parent`, `name`, `state` and `seen`. |
| IRIS export | A JSON object with `captured` in Unix seconds, `total` and an array of v2 alert records in `data`. Preserve original timestamps and the correct total if the export covers a subset. |

The builder matches `alert_customer_id` and `alert_source_content.lab_group`. Wazuh events must identify the expected `wazuh_agent`. Velociraptor summaries must identify the expected `hostname` and `flow_id`. Adapt these keys if your connector uses another schema. Keep only authorized display data in the inputs. The projection is a field allowlist, and it cannot recognize secrets embedded in a permitted text field.

## Connect a private deployment

1. Use a Linux host behind an existing authenticated gateway. Create a dedicated unprivileged web account. Keep the application directory read-only to it. Prepare a private, setgid snapshot directory writable only by the publisher and readable by the web account's snapshot group.
2. Replace the reserved `.invalid` links in `index.html` and `main.js` with your HTTPS destinations. Configure the explicit **Endpoint Reviewers** role for authorized reviewers and administrators. Single-group membership is required for students. Match the role names to your identity provider before activation.
3. Use the private publisher account to create each group snapshot. Set the three input variables to reviewed files for that group. Repeat for the other groups.

```bash
python3 forensics/dashboard/project.py "$TEAM_JSON" "$INVENTORY_JSON" "$ALERTS_JSON" /var/lib/covain-endpoint
```

4. Install `server.py`, `index.html`, `main.css`, `main.js` and `mark.svg` in `/opt/covain-endpoint`. Give the service a private runtime directory at `/run/covain-endpoint` with a group shared only with the gateway worker. Run `python3 -IB /opt/covain-endpoint/server.py` under the web account. On Linux it creates a mode 0660 Unix socket at `/run/covain-endpoint/web.sock`.
5. Protect the entire `/endpoint/` path using [Authentik forward authentication](https://docs.goauthentik.io/add-secure-apps/providers/proxy/server_nginx/). Drop incoming identity headers. Set `X-Covain-User` and pipe-separated `X-Covain-Groups` only from a successful internal authentication response. Forward the original path to the socket. Disable shared caching. Never expose this trusted-header service directly.
6. Test an anonymous browser, each group and a reviewer before enabling the portal link. Verify both wrong-group requests for each student identity. Confirm old grants disappear after membership changes. Check the separate IRIS and Velociraptor permissions as well.
7. Schedule a reviewed publisher job if continuous updates are required. The lab refreshed about every five minutes and marked snapshots stale after 15 minutes. Preserve capture times even when republishing an old export. Keep the previous valid file if ingestion fails.

The public dashboard has no signed-in session until a gateway is configured. Browser filters, selected case numbers and task IDs cannot replace authorization at the source. Never commit the mapping, snapshots, real participant accounts or authentication material.
