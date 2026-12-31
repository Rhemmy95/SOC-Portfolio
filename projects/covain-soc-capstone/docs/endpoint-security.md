[Project overview](../README.md) · [Case briefs](08-investigation.md) · [Dashboard source](../forensics/dashboard/) · [Note template](../templates/endpoint-note.md)

# Covain Endpoint Security

Which requests reached the application? Was a container restarted, or did the host reboot? Can a supervisor trust a recovered roster? I built a read-only dashboard so three investigation teams could answer different questions from the same evidence pipeline.

The [public implementation](../forensics/dashboard/) includes the eight views, a per-group snapshot builder, the access policy and offline tests. The operating lab uses private feeds and single sign-on. No credentials, student records or case exports are included here.

## How evidence moves

```mermaid
flowchart LR
  A[Authentik] -->|verified user and groups| E[Endpoint Security]
  W[Wazuh] -->|agent and file inventory| S[Snapshot builder]
  W -->|selected detections| I[DFIR-IRIS]
  V[Velociraptor] -->|completed collection summaries| I
  I -->|alert references| S
  S -->|separate group files| E
  E -->|original evidence via SSO| V
  E -->|analyst copies a reviewed note| I
```

The dashboard shares the existing Wazuh host. Its web service reads prepared files over a private filesystem and serves the authenticated gateway through a Unix socket. Only the scheduled collector reads upstream data. I kept the Velociraptor identity provider, organization boundaries and collections when I changed the portal tile.

Each event must match the IRIS customer, lab group and expected host. The service resolves authorized groups before opening a file. It rejects missing and conflicting roles. A browser query can narrow reviewer scope, but it cannot grant access. The dashboard shows process names and parent IDs without command lines or environment variables.

## What changed in IRIS

I revised **12 existing tasks across six cases**. Each team kept its lead investigation, one permission review, one timeline task and one independent review. I compared all 34 tasks before and after the update. All titles, assignees, case IDs and statuses were preserved. The other 22 tasks stayed unchanged.

| Team | Lead investigation | Endpoint evidence and peer decision |
|---|---|---|
| G1 · Aster Freight | Distinguish gateway denials from requests forwarded to Flask. | Compare dated permissions with the host inventory. Ask what transaction record would establish an interruption to dispatch. |
| G2 · Beacon Learning | Bound the observed Tomcat interruption using the restart, error and recovery records. | Separate the VM from its container. Identify the first evidence of a successful enrolment before recommending that service resume. |
| G3 · Cedar Energy | Reconcile the container ID, image digest and isolation setting for the PHP service. | Compare release and recovery records. Decide whether supervisors can trust the roster or should retain the offline fallback. |

## Reproduce an analyst handover

1. In **Overview** and **Endpoints**, check the assigned client, host, agent and snapshot age. Use the case directory when the exercise falls outside the seven-day chart.
2. Select **IRIS cases → Linked alerts**. The lab had 13 exercise alerts per investigation. Keep test labels visible. Select a row in **Detections** and record the IRIS alert ID, Wazuh event ID and rule separately.
3. Rebuild the timeline from the original source timestamps. The dashboard displays West Africa Time, one hour ahead of UTC. Preserve the original offset and check for a date change on conversion.
4. Review **Processes** and **File integrity**. A process observed today cannot establish which process served an earlier request. An absent change record cannot prove that nobody read a file.
5. In **Forensics**, match the endpoint, inventory alert and flow ID. Open [Velociraptor](velociraptor.md) for the original fields. The saved host inventory followed the isolated exercise by three days. Keep the two times separate.
6. Select **Response** and check the case number. Copy the draft into IRIS Notes, complete the [evidence template](../templates/endpoint-note.md), save and reopen it. Have a second analyst challenge one conclusion. The dashboard cannot approve an action or execute remediation.

For a new cohort, generate the three supporting cards per group with [the offline planner](../forensics/plan.py). The existing investigation brief supplies the fourth task. Reuse each case and task code when revising a running lab.

## What I verified

| Check | Observed result |
|---|---|
| Sign in from Authentik | One test identity per group reached all eight views and the native Velociraptor console. |
| Case and collection scope | Each session showed its assigned host, two cases, 13 linked exercise alerts and one saved collection. |
| Cross-group requests | The six requests for another team's records returned HTTP 403. Unauthenticated requests redirected to sign-in. |
| IRIS handoff | The three test identities reached their own case references and named dashboards without entering another password. The first IRIS sign-in took about 20 seconds. |
| Reviewer access | Policy and service checks verified the combined scope. I did not sign into personal reviewer or administrator accounts. |
| Cost | I reused the existing three machines and schedule. The [30-day estimate](01-aws.md) is a planning figure. No new instance, disk, public listener or subscription was needed. |

The live checks establish access and traceability. The students still own their conclusions, supporting notes and approved remediation. The [offline tests](../tests/test_endpoint_security.py) exercise filtering and scope without contacting any production service.
