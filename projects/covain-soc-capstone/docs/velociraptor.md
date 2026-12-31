[Project](../README.md) / Optional extension to steps 6–9

# Velociraptor evidence in DFIR-IRIS

**Current entry point** · Open [Covain Endpoint Security](endpoint-security.md) in Authentik. The **Forensics** view links to the original Velociraptor console. This page describes the collection service and the three forensic tasks for each team.

A service recovered after a container change. Can a host inventory collected three days later tell the incident lead whether the application was trustworthy at the time? I used that question to extend six existing cases with endpoint forensics.

**What I verified in the deployed lab** · Three agents returned three completed inventories. Each returned 22 rows across its sources. IRIS received one informational summary per endpoint. I added nine tasks to six existing cases and checked the assignments for 14 students. All 16 earlier tasks and 46 case-to-alert links remained in place. The new tasks were left open for the analysts.

## Follow the evidence

```mermaid
flowchart LR
    A["Authentik"] --> EP["Covain Endpoint Security"]
    EP -->|Forensics via OIDC| V["Velociraptor on the Greenbone host"]
    E["Three agents, one per VM"] -->|private listener| V
    V -->|completed flow metadata| B["Delivery service"]
    B -->|one summary per flow| I["DFIR-IRIS"]
    W["Wazuh"] -->|event ID and time| I
    I --> T["Six cases with three tasks per team"]
    V -.->|read-only results| R["Analyst"]
    R -->|observations and limits| T
```

I kept the inventory separate from the **39 isolated exercise alerts** and **seven permission findings**. The endpoint inventory establishes what the agent reported at collection time. Earlier requests, process state and file access each require their own evidence. Raw collection rows stay in Velociraptor.

## Reuse the design

The seven-tile Terraform and access build can run independently. I added the eighth tile and the delivery service separately in the deployed lab. This repository provides the design, task planner and review worksheet. A new installation needs its own server configuration, certificates, organization grants and connector.

1. **Keep the agent network private.** Follow the [server deployment guide](https://docs.velociraptor.app/docs/deployment/server/deployment_example/) and [client documentation](https://docs.velociraptor.app/docs/deployment/clients/). I placed the server on the Greenbone VM, kept the GUI backend and administration interfaces on loopback and used the existing TLS proxy for the browser. Check memory, disk and CPU contention with Greenbone before enrollment.
2. **Separate the workspaces.** Create one [organization](https://docs.velociraptor.app/docs/deployment/orgs/) per team. Enroll each endpoint with the intended organization's client configuration. Use a dedicated Authentik OpenID Connect provider and an exact redirect URI for your console. Grant [read-only access](https://docs.velociraptor.app/docs/deployment/security/) to the team's organization. Reviewers need read access in all three. Check memberships separately when the roster changes. The core onboarding scripts cover seven destinations.
3. **Route by verified identity.** Maintain a private mapping from organization and client ID to the designated IRIS customer. In my build a scheduled service checked the three registered endpoints about every five minutes during lab hours. It accepted completed collections with results, sent a summary and kept a local delivery ledger. Quarantine an unknown identity or changed binding for review.
4. **Verify delivery before assigning work.** Match the organization, client, flow, artifact, UTC start and row count. Keep a stable source reference for each organization, endpoint and flow. Check IRIS for that reference before replay after an uncertain response. A repeat poll should leave a single summary. Record a delivery only after confirming it. Verify the intended student can read their evidence and a reviewer can see all three groups.
5. **Keep case scope intact.** A completion summary belongs in the customer's alert queue. Reference its ID from the existing case. A later inventory alone cannot justify declaring an incident or closing one.

## Give each team a different decision

| Team | Permissions case | Investigation | Independent review |
|---|---|---|---|
| G1 · Managed Detection | Compare the gateway archive with the protected ticket database | Distinguish blocked requests from requests reaching Flask | Can dispatch continue, and what evidence would establish shipment access? |
| G2 · Incident Response | Separate Tomcat records from the scanner audit log | Bound the interruption using restart, failure and recovery times | Is there enough evidence to resume registration? |
| G3 · Exposure Management | Evaluate PHP storage access and required log readers | Track host identity, container ID, image digest and isolation separately | Does a healthy service establish that the contractor roster is current? |

From the project directory, print the [three task cards](../forensics/plan.py) for the team you are onboarding. The planner uses only the Python standard library and writes to the terminal. It has no API calls or cloud dependencies.

```bash
python3 forensics/plan.py G1
python3 forensics/plan.py G2
python3 forensics/plan.py G3
```

In [IRIS Tasks](https://docs.dfir-iris.org/latest/operations/cases/tasks/), look up the team and task code. Update existing tasks in place. Preserve the case, assignees and status. For a fresh build, assign card 01 to the permissions case and cards 02–03 to the investigation. Use your own alert and flow references. Assign a separate peer reviewer. Reopen the tasks and verify every field.

## Work one task

1. In **Covain Endpoint Security → Forensics**, match the group, endpoint, IRIS inventory record and saved flow. Select **Open Velociraptor** and check the organization, client and [Collected Artifacts](https://docs.velociraptor.app/docs/clients/artifacts/). Stop on any mismatch.
2. In [Generic.Client.Info](https://docs.velociraptor.app/artifact_references/pages/generic.client.info/) review the **BasicInformation** source. Compare the hostname, operating system and architecture with the expected endpoint. Keep the flow start and the event time in separate UTC fields.
3. For an incident, cross-check the Wazuh agent and event ID. For a permission question, use the dated file and parent-directory observations. Record one counterexample that would weaken your interpretation.
4. Draft the [forensic note](../templates/endpoint-note.md) in **Response**. Copy it into IRIS and save the note in the assigned case. Ask another analyst to reopen the original evidence and challenge the conclusion. Keep any unexplained gap visible in the [handover](../templates/investigation.md).

**Example of a defensible conclusion** · A host name agrees across the inventory and the earlier restart record. That supports the host mapping. To decide whether the VM rebooted, request a boot record covering the incident window. To decide whether registration resumed, look for a successful business transaction.

## Capacity and exit checks

I reused three VMs, their existing volumes and the daily shutdown schedule. The [30-day model](01-aws.md) estimated $145.53. Two $1 rehearsal allowances and $1 for variable usage brought the working projection to **$148.53**. The $1.47 margin is small. Reprice the deployment before reuse and check actual costs and remaining disk space regularly. Restrict collection volume and set an approved retention period before expanding the exercise.

After a scheduled restart, verify the three agent check-ins, organization grants, delivery timer and absence of duplicate summaries. On retirement, preserve authorized evidence, revoke grants and remove the connector's credentials. Use the [operations runbook](09-operations.md) for the rest of the lab.
