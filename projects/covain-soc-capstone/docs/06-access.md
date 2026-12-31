[Project](../README.md) / 06 of 09

# Scope the seven core applications through Authentik

Authentik is the sign-in portal. The seven core destinations are the three service desks, Wazuh, DFIR-IRIS, OpenVAS and Covain Automation. The application still needs to authorize every request. Hiding a tile alone cannot protect a record.

| Role | Three desks | IRIS | Wazuh | Greenbone | Automation |
|---|---|---|---|---|---|
| Student | All, own tickets | One customer and two assigned cases | Reader | Assigned reports | Group check, approved change only |
| Reviewer | All | Read all six investigations and all alerts | Reader | All three report sets | Review all groups |
| Instructor | All | Administrative | Administrative | Administrative | Approval and recovery |
| Unassigned | Denied | Denied | Denied | Denied | Denied |

Use [the installation guide](../access/README.md) alongside this chapter. Run the group bootstrap once, create the providers below, verify the private IDs and enable one consumer at a time. Use a private instructor recovery login. The public sync excludes superusers from student and reviewer automation.

## 1. Set up accounts and MFA

1. Create named human accounts in Authentik. Use a stable unique username, verified email and an individually issued temporary credential. Require a password change at first login. Do not publish access slips.
2. Put each student in exactly one of G1, G2 or G3. Give reviewers an independently approved reviewer role. Keep the instructor outside student groups. Test the MFA and recovery flows before enforcing the policy.
3. Apply the shared access policy from [step 3](03-desks.md) to the appropriate applications. Confirm the authorization flow denies a user with no entitlement. Add applications one at a time. Keep an independent, tested recovery path during federation changes.

## 2. Configure IRIS federation

Select the **Authorization Code** grant on the confidential provider. Keep PKCE enabled. Set the launch URL to the IRIS origin followed by `/oidc-login`. A visit to the root can display the local login page when recovery is enabled. The callback ends in `/oidc-authorize`. Use the same origin and port throughout.

Read the [Authentik verification guide](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/verify-email-address/). The default email mapping on recent releases can return `email_verified=false`. IRIS v3.0.0 rejects first-time linking to a pre-created user in this situation. Use a real address-verification process and a mapping restricted to this provider that checks the current address against the confirmed address. Keep confirmation data administrator-controlled. Clear it when an address changes. Never set a blanket true claim. Verify that an unconfirmed identity is refused. Check the user's own case list after login.

Confirm the application container can resolve the issuer over HTTPS and validate its chain. When using private host records, add the identity name to both app and worker containers and install the private CA alongside the standard roots. Check discovery from the container. A working request from the host alone is insufficient.

Follow the [IRIS authentication guide](https://docs.dfir-iris.org/latest/operations/access_control/authentication/). In Authentik create a confidential OAuth2/OpenID provider with an exact callback such as `https://iris.example.org:9447/oidc-authorize`. Attach it to the IRIS application. Record the issuer from discovery, the client ID and the client secret privately. Attach [the dedicated claim mapping](../access/authentik_claim.py) to this provider. The returned `covain_account` alias must match the account staged by the roster sync.

On the IRIS host, merge these settings into `/opt/iris-web/.env` using a private editor. Resolve example values before restart.

```dotenv
IRIS_AUTHENTICATION_TYPE=oidc
IRIS_AUTHENTICATION_LOCAL_FALLBACK=True
IRIS_AUTHENTICATION_CREATE_USER_IF_NOT_EXIST=False
OIDC_ISSUER_URL=https://identity.example.org:9445/application/o/iris/
OIDC_CLIENT_ID=REPLACE_IN_PRIVATE_FILE
OIDC_CLIENT_SECRET=REPLACE_IN_PRIVATE_FILE
OIDC_SCOPES=openid email profile covain_iris
OIDC_MAPPING_USERNAME=covain_account
OIDC_MAPPING_EMAIL=covain_mail
```

```bash
cd /opt/iris-web
chmod 600 .env
docker compose config -q
docker compose up -d
docker compose ps
```

Check that both the browser and the backend can resolve and trust the issuer. Test federation and the administrator recovery procedure. The vendor supports setting `IRIS_AUTHENTICATION_LOCAL_FALLBACK=False` to redirect login directly to the provider. Enable that only after verifying recovery. An OIDC role must be protected by MFA at the identity provider.

## 3. Build the case boundaries

In IRIS administration configure [groups, customers and case access](https://docs.dfir-iris.org/latest/operations/access_control/). Record new IDs at creation. The historical IDs illustrate the mapping.

| Scope | Customer | Case work | Reviewer |
|---|---|---|---|
| G1 | Managed Detection | #5 and #8 | Read |
| G2 | Incident Response | #6 and #9 | Read |
| G3 | Exposure Management | #7 and #10 | Read |
| Shared Operations | Central identity and unassigned evidence | No student scope | Read |

1. Use one group per service and one cross-group reviewer group. Give the baseline analyst group only the permissions needed to work assigned cases. Remove its grant to the demo case. Keep administrative access to that case. Exclude demo, shared and foreign customers from new student assignments.
2. Give each student one customer link with alert access and the appropriate case work permissions. Give reviewers all four customer links, read access to the six cases and dashboard viewing privileges. Do not allocate students a service-account role.
3. Create a dashboard for each customer plus a central reviewer board. Add widgets for total alerts, priority, assignment, status, cases, alert list and linked evidence. Filter each group dashboard by the customer's actual ID. Add case and alert navigation links. Filters complement the server-side access checks.
4. In the user context, follow the assigned cases and verify **Home → Following**. A follow is a shortcut. It does not grant permission. Check direct access to demo and foreign records, even if a dashboard has no visible rows.

### How the original automatic onboarding worked

The original privileged roster service refreshed Authentik membership and synchronized each host roughly every 90 seconds. Allow two cycles. Its sequence was to stage a student inactive, require exactly one permitted group, assign the customer and roles, compare effective case access with that customer's cases, deny demo access, seed the allowed follows once and then activate. A conflicting membership or group transfer stopped for review. Removing the user revoked the managed access while preserving audit records.

Install [the roster service and both reconcilers](../access/README.md). Run the preview, then commit one pilot before enabling the timers. Use the installed IRIS OpenAPI schema to read `GET /api/v2/cases`, `GET /api/v2/me/followed-cases` and every page of `GET /api/v2/alerts` in the new user's context. Check direct access to an out-of-scope case and alert. Inspect effective role assignments as an administrator. [The IRIS reconciler](../access/iris.py) manages account activation. The separate [policy check](../access/policy.py) validates private snapshots.

Copy [the policy example](../access/policy.example.json) locally and replace the IDs. For each group include one observed account row in a private JSON array. Here is the format for one example row.

```json
{
  "groups":["G1"], "roles":["Analysts","G1 dashboard"],
  "staff":false, "demo_access":false,
  "customers":[3], "alert_customers":[3],
  "effective_cases":[5,8], "following":[5,8],
  "foreign_dashboard_rows":0, "foreign_record_access":false
}
```

```bash
python3 access/policy.py access/policy.local.json access/observations.local.json
```

A green result confirms the supplied observations agree with policy. Only a separate browser test can establish the actual sign-in experience. If another group's board title appears, confirm it shows no rows.

## 4. Add Wazuh through SAML

Use the [Wazuh Authentik guide](https://documentation.wazuh.com/current/user-manual/user-administration/single-sign-on/authentik.html) and [Authentik's Wazuh integration](https://integrations.goauthentik.io/services/wazuh/). Match the documentation to the installed indexer version.

1. Create a SAML provider and attach the Wazuh application. Select **POST** for the service provider response binding. With the redirect binding the dashboard can reject the ACS callback with HTTP 401. Set the dashboard HTTPS origin as the launch URL. Append `/_opendistro/_security/saml/acs` for the ACS and `/_opendistro/_security/saml/logout` for logout. Use an exact service provider entity ID and the same issuer at the indexer. Export the signed metadata privately.
2. Map the NameID to each person's identity. Emit a `Roles` claim for authorized readers. Reserve administrative claims for separately approved administrators.
3. Back up the indexer security configuration and dashboard configuration. Select the installed security plugin and tools before editing.

```bash
dpkg-query -W wazuh-indexer wazuh-dashboard
find /etc/wazuh-indexer -name config.yml -o -name roles_mapping.yml
find /usr/share/wazuh-indexer/plugins -name securityadmin.sh
grep -n 'run_as' /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
```

4. Add the SAML domain under `authc` using the vendor example. Preserve the internal authentication domain for service access. Set the IdP metadata, SP entity ID, canonical dashboard URL, `roles_key` and a private exchange key. Map the reader role to the minimum index and dashboard permissions. Apply the reviewed config and role mappings with the matching vendor security administration tool and private administrator certificates. Never load a stock security directory over a configured cluster.
5. Configure the dashboard's SAML login and callback allowlist. Restart `wazuh-dashboard`. If `run_as` is enabled, configure an API role mapping in Wazuh as well. Test reading events and confirm a student cannot change settings. Review index and agent scopes separately from IRIS customer restrictions.

## 5. Make Greenbone reports visible to the right team

Use [the Greenbone provisioning and gateway instructions](../access/README.md). Supply a restricted native role and three task UUIDs. The [reconciler](../access/greenbone.py) creates individual aliases, verifies their role, and manages only its own marked task grants. Use [the server-side gateway](../access/greenbone_web.py) with the embedded outpost. Confirm that students can open only their reports, reviewers can read all three report sets, and the native GSAD listener remains private.

## 6. Add Covain Automation

Follow [the worker and job setup](../automation/README.md) after [the Semaphore installation](08-investigation.md). The portal uses Authentik forward auth. Its runner connects with a dedicated API token. Only authorized operators need a login to the underlying Semaphore UI. Verify the two templates in each of the three projects, and test the negative authorization checks before allowing a cohort to use the portal.

## Optional eighth application

The expanded portal adds [Covain Endpoint Security](endpoint-security.md) and Prowler. The endpoint tile opens the read-only dashboard. Its Forensics view opens [Velociraptor](velociraptor.md) using the existing OIDC provider and organization permissions. Recheck both systems on each roster change. Never rely on a hidden tile for isolation.

[Next · Verify the student experience](07-evidence.md)
