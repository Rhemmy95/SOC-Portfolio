<img src="assets/covain.svg" alt="Covain" width="210">

# Covain SOC Lab — From Alert to Remediation

How do you give three teams the same tools without showing them each other's investigations? I built **Covain**, a fictional managed security service provider, to work through that problem on three AWS instances.

A trainee signs in once, opens a service desk and changes a ticket. Wazuh records the action. DFIR-IRIS receives an alert for the service that handled the ticket. A reviewer can trace it across systems, while the assigned team investigates and proposes a change in Ansible.

**[Build the lab with Terraform](docs/01-aws.md)** · **[Set up SSO and onboarding](access/README.md)** · **[See the evidence](docs/07-evidence.md)** · **[Work a case](docs/08-investigation.md)** · **[Review endpoint evidence](docs/velociraptor.md)** · **[Check AWS evidence](docs/prowler.md)** · **[Operate and dismantle](docs/09-operations.md)**

| What I measured in the deployed lab | Result |
|---|---|
| Access | 14 students across three groups, four cross-group reviewers after expansion |
| Portal | Nine Authentik tiles, including [Covain Endpoint Security](docs/endpoint-security.md) and Prowler |
| Onboarding | Two correct cases per new student, no demo access |
| Investigation | 39 linked alerts across three incident cases |
| Endpoint forensics | Three saved inventories, three investigations and nine forensic tasks across six cases |
| Cloud security | [16 Prowler results, ten IRIS alerts and nine tasks](docs/prowler.md) |
| Baseline | Seven permission findings covered by three check-mode playbooks |
| Cost model | $145.53 over 30 days at 16 hours per day, including estimated tax, or $148.64 including reserves and earlier additional runtime |

## The architecture

```mermaid
flowchart TB
  T["Three student groups"] --> AK["Authentik · identity and policy"]
  R["Reviewers"] --> AK
  subgraph A["IRIS host · 4 GiB"]
    G1["Managed Detection<br/>Flask + Gunicorn"]
    I["DFIR-IRIS<br/>alerts, cases and tasks"]
    P["Prowler CLI and four dashboard views"]
    S["Covain Automation<br/>Semaphore + Ansible"]
  end
  subgraph B["Greenbone host · 8 GiB"]
    G2["Incident Response<br/>Java + Tomcat"]
    V["OpenVAS / Greenbone<br/>completed reports"]
    VR["Velociraptor<br/>three endpoint organizations"]
  end
  subgraph C["Wazuh host · 8 GiB"]
    G3["Exposure Management<br/>PHP + Apache"]
    W["Wazuh manager, indexer and dashboard"]
    EP["Covain Endpoint Security<br/>read-only case workspace"]
    AK
  end
  AK -->|forward auth| G1 & G2 & G3
  AK -->|identity events| W
  AK -.->|authenticated views| P
  P -.->|scoped alert summaries| I
  AK -->|forward auth| EP
  W -.->|inventory| EP
  I -.->|scoped alert references| EP
  EP -->|original collection via OIDC| VR
  VR -.->|completed flow summaries| I
  G1 & G2 -->|agent| W
  G3 -->|local| W
  W -->|selected alerts| I
  V -->|findings for validation| I
  I -.->|reviewed change request| S
```

All desks use Nginx at the front door. A gateway banner alone cannot identify which backend handled a request. The desk code travels with the event, and the connector checks the originating agent before routing it. A Group 1 user visiting Incident Response creates a Group 2 service event. Shared identity activity goes to the reviewer queue.

## Rebuild in order

| Step | Runbook | Exit condition |
|---|---|---|
| 1 | [Terraform, AWS, IAM, network, schedules and budget](docs/01-aws.md) | Three managed hosts online |
| 2 | [Docker, Wazuh, IRIS and Greenbone](docs/02-platforms.md) | Healthy services, two agents, feeds checked |
| 3 | [Authentik, certificates and the three desks](docs/03-desks.md) | Authenticated traffic only, private containers |
| 4 | [Desk and identity events, Wazuh rules](docs/04-detection.md) | Local events indexed with source IDs |
| 5 | [Wazuh and Greenbone delivery to IRIS](docs/05-integration.md) | Correct owner, one record per reference |
| 6 | [Access and scopes](docs/06-access.md) · [Install the gateways and sync](access/README.md) | Each student sees only their assignment |
| 7 | [Evidence and acceptance tests](docs/07-evidence.md) | Positive and negative checks documented |
| 8 | [Case briefs and Ansible](docs/08-investigation.md) · [Connect Semaphore](automation/README.md) | Change reviewed, rollback recorded |
| 9 | [Operations, troubleshooting and teardown](docs/09-operations.md) | Costs reconciled and evidence protected |

**Endpoint investigations** · After step 7, [follow a detection through Covain Endpoint Security](docs/endpoint-security.md). The [dashboard source](forensics/dashboard/) and [task planner](forensics/plan.py) show the analyst workflow. [Velociraptor](docs/velociraptor.md) retains the original evidence. The live collector and authentication gateway run separately from Terraform.

**Cloud security** · Follow the [Prowler case study](docs/prowler.md) to compare an approved inventory with a private export. Use the [offline checker](cloud/verify_export.py) and [decision worksheet](templates/cloud-note.md). The live service runs separately from Terraform.

## Try the offline checks first

Use Python 3.11 or newer. From this project directory on Linux or macOS, run the following.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-test.txt
python -B -m unittest discover -s tests -v
python infra/cost.py
```

On Windows use `py -m venv .venv` and `.\.venv\Scripts\python.exe` in place of `python`. The tests use temporary files and an in-memory delivery ledger. They have no live credentials or cloud dependency.

Use `terraform -chdir=infra init -backend=false` and `terraform -chdir=infra test` to check both infrastructure plans with a mock provider. See [step 1](docs/01-aws.md) for the full instructions.

## What this repository reproduces

The code includes the three desk implementations, Terraform configuration for an isolated build, event collectors, Wazuh rules, an IRIS connector, access checks, and three Ansible playbooks. The runbooks distinguish the deployed build from the public reconstruction. Fresh builds use private listeners and an approved XML inbox for completed reports. The original deployment polled completed Greenbone reports directly. The public connector processes approved XML exports.

The [access package](access/README.md) publishes Authentik group membership, stages IRIS users, checks case rights, assigns Greenbone readers and generates private Nginx routes for all four security platforms. The [Automation portal](automation/README.md) scopes Semaphore jobs to a team and uses separate approval controls on the target host. Supply your own issuer, group and case IDs, existing Greenbone task mappings, service tokens and private certificates. The public build never imports the original roster, administrator passwords or session keys.

The results are a historical snapshot of the deployed lab. A new installation gets different IDs and begins with its own data. Publishing these materials did not redeploy the lab or apply student remediation.
