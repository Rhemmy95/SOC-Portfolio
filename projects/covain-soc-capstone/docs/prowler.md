[Project](../README.md) / [Investigation guide](08-investigation.md) / Cloud security

# Could the team recover the records behind a healthy service?

In the Covain lab, the enrolment service returned to a healthy state after an interruption. That answered one question about availability. The client also needed to know whether every application was still present and whether duplicate submissions could be reconciled.

I added [Prowler Local Dashboard](https://docs.prowler.com/user-guide/cli/tutorials/dashboard) to the existing IRIS host and used that distinction to design **nine investigation tasks across six cases**. Three student groups received different recovery decisions. Four reviewers retained a combined view.

## From a cloud check to a case note

```mermaid
flowchart LR
  A["Read-only AWS configuration"] --> P["Prowler CLI"]
  P --> V["Verify reports against approved inventory"]
  V --> D["Three team views and one reviewer view"]
  V --> I["Ten IRIS alerts"]
  S["Authentik"] -->|identity and group| D
  I --> N["Six existing cases"]
  D -->|check, status and observation time| N
  N --> R["Peer-reviewed recovery decision"]
```

The scheduled collectors produced **16 results**. A team had four observations but only two IRIS records. Three passing observations shared an informational summary. The missing snapshot had its own high-severity alert. The other four findings were shared with reviewers only.

| Evidence | Observed in the lab | What the analyst still needed |
|---|---|---|
| [EBS snapshot coverage](https://hub.prowler.com/check/ec2_ebs_volume_snapshots_exists) | Three failures | Check for backups outside the account or region and request a dated restore test. |
| [Volume encryption](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html) | Three passes | Verify real access to files and the parent directory on the mounted disk. |
| Security group naming and [rule counts](https://hub.prowler.com/check/ec2_securitygroup_with_many_ingress_egress_rules) | Six passes | Request the rules and matching traffic records from the incident window. |
| Reviewer controls | Four failures | Validate logging coverage, regional encryption defaults and whether custom support and audit roles provide equivalent access. |

The three volumes were encrypted even though the [regional default](https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html) was off. The CloudTrail check concerned trail delivery. [Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html) is a separate source. Missing attachments for two named IAM policies call for an access review before anyone considers a grant.

## Nine assignments

Use one task in the permission review and two in the incident case for each group. Each task ends with a [private evidence note](../templates/cloud-note.md). Keep the cloud observation time separate from the earlier exercise. None of the later checks establishes the cause of an earlier event.

| Group | Permission review | Incident timeline | Recovery decision |
|---|---|---|---|
| G1 · Dispatch | Test the difference between disk protection and effective log access. | Compare gateway denials with upstream responses. Identify the historical record that could resolve the cause. | Decide whether to use manual manifests. Reconcile queued shipments against a trusted copy. |
| G2 · Enrolment | Identify which application and audit records fall within backup scope. | Bound the Tomcat interruption using the last healthy observation and the first confirmed recovery. | Check for missing and duplicate submissions before recommending a return to service. |
| G3 · Duty roster | Request evidence of log readers, retention and recovery coverage. | Separate the image change, container replacement and network explanation. | Compare the approved release and an independent roster before lifting the fallback. |

A second analyst reopens one source and challenges the decision. Where no approved [recovery objectives](https://docs.aws.amazon.com/wellarchitected/latest/reliability-pillar/rel_planning_for_recovery_objective_defined_recovery.html) exist, name the owner who should set the acceptable data loss and downtime. The tasks are open for students. No recovery or change was executed as part of this exercise.

## Reproduce the scope check offline

The public [checker](../cloud/verify_export.py) reads two local files with Python 3.11 or later. It compares the four control and resource pairs and accepts changes in status. It prints control names and results only.

1. Obtain an approved volume ARN and security group ARN independently from the team inventory. Create a JSON file **outside the repository** using the two keys below. Replace the placeholder strings with the assigned values.
2. In the matching dashboard, clear the filters, select 100% of the rows and download the CSV to a private folder. A one-row export indicates incomplete evidence.
3. From the project directory run the commands below. Repeat with a different team's approved manifest only if you are an authorised reviewer. A mismatch must be rejected.

```json
{
  "volume": "<approved EBS volume ARN>",
  "security-group": "<approved security group ARN>"
}
```

```bash
python -B -m unittest discover -s tests -p "test_prowler_export.py" -v
python -B cloud/verify_export.py /private/team.local.json /private/team.csv
```

Exit code 0 means the expected four rows were present with recognised statuses, including any failures. Exit code 1 means the inputs need review. The checker cannot authenticate an export, prove freshness or validate arbitrary extra columns. Keep the original report digest and compare the observation time against the collector record. The utility makes no AWS or IRIS calls.

## What ran in the lab

- **Identity.** Authentik protected the dashboard. A separate local worker and report directory served each view. The service checked group membership again. Three simultaneous browser sessions exposed a request limit and a partial-table default. After adjusting the dashboard route and row selection, all three downloaded tables matched the assigned evidence.
- **Delivery.** The backup and configuration jobs ran at 08:15 and 08:25 West Africa Time. The dashboard refreshed at 08:40. A repeat collection retained ten unique IRIS alert references. The [IRIS tasks](https://docs.dfir-iris.org/latest/operations/cases/tasks/) cite those records while preserving the original 46 case-to-alert links.
- **Resources.** The four views used about 419 MiB together in one sample. The lowest available memory sampled during a full collection cycle was 884 MiB. This was a three-session test. Class-wide peak load remains unmeasured.
- **Cost.** The [base model](01-aws.md) came to $145.53 for 30 days. The existing $3 reserve and $0.11 of earlier additional runtime brought the estimate to $148.64. No extra instance, public address or paid subscription was needed. Actual usage can change the total.

The publication covers investigation, evidence validation and testing. The live collectors, identity configuration, routing inventory and private case records stay outside the public project. Terraform provisions the core lab. The Prowler extension was deployed separately.
