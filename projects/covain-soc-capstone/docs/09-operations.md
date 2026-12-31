[Project](../README.md) / 09 of 09

# Operate, recover and retire the lab

## Daily checklist

If [Prowler](prowler.md) is enabled, compare the two collector timestamps with the latest view refresh. Check one private export per group against its approved resources. Review shared findings separately. Remove dashboard access and check stale sessions after a group transfer.

For [Covain Endpoint Security](endpoint-security.md), verify the group, snapshot age, case links and a saved flow after startup. Check the [Velociraptor](velociraptor.md) agents, delivery timer and storage headroom separately. Recheck both authorization layers on roster changes. Disable the dashboard route and its scheduled feed when retiring the extension.

The teaching window is 08:00 to midnight WAT, UTC+1. Scheduled EC2 starts are independent of application readiness. Check after each cold start. Keep system clocks synchronized and record technical evidence in UTC.

```bash
# Instructor workstation, from the project directory
terraform -chdir=infra output -json hosts | jq -r '.[].id'
aws scheduler list-schedules --group-name "$(terraform -chdir=infra output -raw schedule_group)" \
  --query 'Schedules[].[Name,State]' --output table
# On each host
date -u
df -h /
free -h
systemctl --failed --no-pager
docker ps --format '{{.Names}}\t{{.Status}}'
docker stats --no-stream
systemctl is-active docker nginx covain-events
systemctl list-timers 'covain-*' --all
```

On the manager check `/var/ossec/bin/agent_control -lc` and the last bridge run. On IRIS check `docker compose ps` from `/opt/iris-web`. On Greenbone check `docker compose ps -a` from `/opt/greenbone` and review feed dates. Before class, test a normal ticket with a designated account and trace both IDs. Review failed logins and stale memberships. Confirm approval markers expire and queued work is clear before scheduled shutdown.

For vendor projects whose containers do not restart automatically, use an explicit boot unit after verifying the project path. This example runs the same Compose project already installed. Do not change its project name or create a second set of volumes.

```bash
# Root on the relevant host. Use one existing directory per unit.
case "$(hostname -s)" in
  covain-iris) PROJECT=/opt/iris-web ;;
  covain-openvas) PROJECT=/opt/greenbone ;;
  covain-wazuh) PROJECT=/opt/authentik ;;
  *) exit 2 ;;
esac
(cd "$PROJECT" && docker compose config -q) || exit 1
cat > /etc/systemd/system/covain-platform.service <<EOF
[Unit]
Description=Start the installed Covain platform
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=$PROJECT
ExecStart=/usr/bin/docker compose up -d --pull never
TimeoutStartSec=600
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable covain-platform.service
```

Review startup on the next scheduled morning. Confirm the desk containers use `restart always` and Semaphore uses `unless-stopped`. Review CPU credits, memory pressure, low disk, feed age, index health and the actual bill before adding users.

## Troubleshooting by symptom

| Symptom | First checks | Acceptance after repair |
|---|---|---|
| SSM offline | Instance state, EIP association, IGW route, outbound 443, instance profile, SSM agent | All three nodes Online |
| Sign-in loop | Origin, forwarded host and scheme, outpost assignment, browser cookie domain and CA trust | One user reaches the expected app |
| Case visible but no alerts | Customer access, selected customer, owner filter, time range, API pagination | Dashboard and API agree |
| Demo case reappears | Analyst grant, effective access, stale follows and multiple membership | Direct access denied and Following has exactly two |
| No Wazuh record | Desk health, collector journal, JSON file, agent status, rule conflicts | Matching rule and original event reference |
| Wazuh present but IRIS absent | Timer and service journal, rejected input, agent mapping, status IDs, token scope and CA | Exactly one IRIS source reference |
| Greenbone record missing | Report completion, task mapping, score, exported row count, report visibility | Match report and result identifiers |
| Permission playbook stops | Hostname, original state, new rotation or missing gateway log | Updated evidence reviewed before retry |
| Budget close to ceiling | Actual and forecast, remaining storage and address hours, calendar boundary | Written decision to shorten, stop or dismantle |

## Backups and credentials

Store original reports, signed case exports, private metadata, Terraform state and database backups separately under access control. Use database-native consistent backups for PostgreSQL and SQLite. Record versions, key recovery procedures and restore tests. Protect CA material and encryption keys separately. Rotate a connector token by provisioning a replacement in the approved store, testing one delivery, then revoking the old token. Never publish shell transcripts, `docker inspect` environment output, plan files, contact lists, browser state or raw incident evidence.

## Adopting an existing lab

**The published Terraform is a new-build configuration.** The original lab predates this Terraform code. No live resources were imported or replaced. A plan from empty state proposes new infrastructure and can double costs.

For an approved migration, freeze other infrastructure changes and inventory existing VPC and subnet CIDRs, gateway, route associations, SG rules, IAM profile and policies, AMIs, instance properties, EIP allocations, volumes, scheduler groups and schedules. Save an encrypted backup and confirm recovery. The public CIDRs, names, rule set and schedule group differ from the original environment.

1. Build a private copy matching the actual resources. Reconcile provider defaults, existing security rules, names and unmanaged attributes. Never copy live identifiers back to this public project.
2. Confirm the previous management system can release each object **without deleting it**. For resources under CloudFormation, review its [retention behavior](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-deletionpolicy.html) and dependencies before any approved transfer. Preserve all attached storage, networking, identity and schedule relationships. Do not delete the original stack to start a migration.
3. Use a separate secured Terraform state and [declarative imports](https://developer.hashicorp.com/terraform/language/import) with the provider's actual import ID format for each resource. The following address illustrates one mapping only. Supply the ID privately and keep `launch_hosts=true` for imported compute.

```hcl
# Private migration module only
variable "existing_iris_id" { type = string }
import {
  to = aws_instance.node["iris"]
  id = var.existing_iris_id
}
```

4. Reconcile all dependencies before accepting an import plan. Require imports only, zero additions, zero changes and zero destroys. Stop on replacements, missing rules or ownership conflicts. Never let two systems update the same resource. Preserve a rollback decision point.
5. After a separately approved adoption, require a normal no-change plan. Verify the overnight schedule, access isolation, report access, collector health and evidence delivery again.

## Teardown of a disposable Terraform build

Use only for an environment you intend to retire. Confirm the account, workspace, state, cohort sign-off, evidence retention and recovery copies. Disable access, finish queued jobs and review every planned deletion. The root disks are deleted on termination.

```bash
aws sts get-caller-identity
terraform -chdir=infra workspace show
terraform -chdir=infra state list
terraform -chdir=infra plan -destroy -out=retire.tfplan
terraform -chdir=infra show retire.tfplan
```

Only after explicit teardown approval, run `terraform -chdir=infra apply retire.tfplan`. Verify an empty state and confirm release of the three EIPs, EC2 instances, volumes, schedules and network resources in the AWS console. Check for separately retained backups and manual resources. Review the next billing update. Keep the cost warning active until the bill settles.

[Back to the project](../README.md) · [Portfolio](../../../README.md)
