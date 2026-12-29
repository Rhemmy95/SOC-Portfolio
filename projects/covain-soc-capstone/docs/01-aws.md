[Project](../README.md) / 01 of 09

# Build the Stockholm foundation

**Run on an instructor workstation.** Use Bash, Git, Python 3, AWS CLI v2, an MFA-protected role and the [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html). Students need no AWS identities. Use a dedicated training account. The commands assume a clean, separate deployment.

## 1. Check the budget before launching

```bash
git clone https://github.com/Rhemmy95/SOC-Portfolio.git
cd SOC-Portfolio/projects/covain-soc-capstone
git rev-parse HEAD
python3 infra/cost.py
python3 infra/cost.py --hours 24
```

The second estimate deliberately exits nonzero if over budget. Replace the calculator's historical Stockholm rates with a new quote from the [AWS calculator](https://calculator.aws/). The model assumes Linux On-Demand, standard T3 credits, baseline gp3 performance, three Elastic IPs, no NAT gateway, no free credits and a 7.5% tax assumption. EBS pricing is prorated here on a 30-day basis.

| Resource | Calculation | USD |
|---|---|---:|
| Compute | (2 × 0.0864 + 0.0432) × 480 hours | 103.68 |
| gp3 | 250 GiB × 0.0836 | 20.90 |
| IPv4 | 3 × 720 hours × 0.005 | 10.80 |
| Estimated tax | 135.38 × 7.5% | 10.15 |
| **Total** | **30 days** | **145.53** |

Only $4.47 remains. Traffic, backups, DNS, monitoring, extra hours, rate changes and tax can consume it. Do not assume credits. [Elastic IPv4 charges](https://aws.amazon.com/vpc/pricing/) continue during shutdown. [EBS](https://aws.amazon.com/ebs/pricing/) remains allocated too. Prices and the host sizing are specific to this teaching exercise.

In **Billing and Cost Management → Budgets**, check for an existing $150 budget before creating one. For a new lab choose a monthly cost budget for the dedicated account, USD 150, actual thresholds 50%, 75%, 90% and forecast 100%. Configure a monitored address privately. Confirm the notifications. A [budget](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html) warns after billing data arrives. It cannot guarantee a cap. Track both calendar months when a 30-day exercise spans a month boundary.

## 2. Install and test Terraform

Use [Terraform CLI](https://developer.hashicorp.com/terraform/install) 1.9 or newer in the 1.x line. The public build was validated with Terraform 1.17.3. To install on Ubuntu use the official signed APT repository.

```bash
sudo apt-get update
sudo apt-get install -y gnupg curl lsb-release jq
curl -fsSL https://apt.releases.hashicorp.com/gpg | sudo gpg --dearmor -o /usr/share/keyrings/hashicorp-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com $(lsb_release -cs) main" | sudo tee /etc/apt/sources.list.d/hashicorp.list
sudo apt-get update && sudo apt-get install -y terraform
terraform version
```

On Windows download the matching package from HashiCorp, verify its published SHA-256, unzip it to a folder on your PATH and run `terraform version`. Use Bash with jq and the AWS CLI for the following examples.

```bash
# From projects/covain-soc-capstone
terraform -chdir=infra fmt -recursive -check
terraform -chdir=infra init -input=false
terraform -chdir=infra validate
terraform -chdir=infra test
```

[Two plan tests](../infra/tests/lab.tftest.hcl) use a [mock provider](https://developer.hashicorp.com/terraform/language/tests/mocking). They check the network defaults, host sizing, encryption, credit policy and schedules. Downloading the provider requires internet access. These tests need no AWS credentials.

| Terraform file | Responsibility |
|---|---|
| [versions.tf](../infra/versions.tf) and [variables.tf](../infra/variables.tf) | Provider, Stockholm region, inventory and permitted service flows |
| [network.tf](../infra/network.tf) | VPC, routes, subnets, three groups and explicit rules |
| [compute.tf](../infra/compute.tf) | Session Manager profile, EC2 storage, Elastic IPs and outputs |
| [schedule.tf](../infra/schedule.tf) | Schedule group and a role scoped to the three instance ARNs |

## 3. Confirm account and state

**Use a fresh environment.** The code targets Stockholm. If a lab already exists, read [adoption safeguards](09-operations.md) first. Keep generated plans, state and local variables private. The example uses local state for a single operator. Use an encrypted, access-controlled, locking [remote backend](https://developer.hashicorp.com/terraform/language/backend/s3) for team operations. Commit the provider lock file. Never commit state.

```bash
export AWS_PROFILE=covain-lab AWS_REGION=eu-north-1 AWS_DEFAULT_REGION=eu-north-1 AWS_PAGER=""
# Substitute your configured instructor profile and authenticate privately.
aws sts get-caller-identity
aws ec2 describe-availability-zones --query 'AvailabilityZones[].ZoneName' --output text
aws service-quotas get-service-quota --service-code ec2 --quota-code L-1216C47A --query Quota.Value
aws ec2 describe-addresses --query 'length(Addresses)'
aws ec2 describe-vpcs --filters Name=tag:Project,Values=covain-training --query 'Vpcs[].VpcId'
terraform -chdir=infra workspace show
terraform -chdir=infra state list
```

A new local working directory may report no state. Stop if a previous deployment has missing state. Check for six available standard On-Demand vCPUs, three available Elastic IP allocations and no overlapping CIDR. The operator needs EC2, VPC, public SSM parameter read, Session Manager, Scheduler and scoped IAM create/pass-role rights. Never put account credentials in HCL.

## 4. Review the network-only plan

```bash
umask 077
test ! -e infra/terraform.tfvars || exit 1
cat > infra/terraform.tfvars <<'EOF'
name = "covain-training"
az = "eu-north-1a"
launch_hosts = false
EOF
terraform -chdir=infra plan -out=network.tfplan
terraform -chdir=infra show network.tfplan
```

Review all additions. The example `10.73.0.0/16` VPC has two /24 subnets in one AZ. Both have internet gateway routes. Automatic public IPv4 assignment is disabled. Security groups allow outbound web traffic, agent TCP 1514–1515, HTTPS delivery to IRIS and the identity and roster relays on 9445–9446, and fixed automation jobs on 9448 from IRIS to the two remote hosts. There are no public inbound rules, SSH keys or NAT gateway. Expect zero instances, Elastic IPs and schedules. Apply the saved plan only if it matches.

```bash
terraform -chdir=infra apply network.tfplan
terraform -chdir=infra output -raw vpc_id
```

## 5. Resolve the AMI and enable compute

Use the Canonical public parameter once and pin the result. A changing image can otherwise propose replacement of every host.

```bash
AMI=$(aws ssm get-parameter --name /aws/service/canonical/ubuntu/server/22.04/stable/current/amd64/hvm/ebs-gp2/ami-id --query Parameter.Value --output text)
aws ec2 describe-images --image-ids "$AMI" --query 'Images[].[ImageId,Name,Architecture,OwnerId,State]' --output table
# After checking the image, edit the local file. Set launch_hosts = true and add ami_id = "the resolved ID".
editor infra/terraform.tfvars
terraform -chdir=infra plan -out=hosts.tfplan
terraform -chdir=infra show hosts.tfplan
```

Confirm three instances, three Elastic IPs, encrypted gp3 disks, one SSM instance profile, a dedicated scheduler group and six schedules. Reject unexpected deletes and replacements. Applying the reviewed [saved plan](https://developer.hashicorp.com/terraform/cli/commands/plan) starts billing immediately, even outside class hours.

```bash
terraform -chdir=infra apply hosts.tfplan
HOSTS=$(terraform -chdir=infra output -json hosts)
W=$(jq -r .wazuh.id <<<"$HOSTS")
I=$(jq -r .iris.id <<<"$HOSTS")
G=$(jq -r .openvas.id <<<"$HOSTS")
aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$W,$I,$G" \
  --query 'InstanceInformationList[].[InstanceId,PingStatus,PlatformVersion]' --output table
aws scheduler list-schedules --group-name "$(terraform -chdir=infra output -raw schedule_group)" \
  --query 'Schedules[].[Name,State]' --output table
terraform -chdir=infra plan -detailed-exitcode
```

Expect three Online hosts after boot and six enabled [schedules](https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html), with 08:00 start and midnight stop in Africa/Lagos. A refreshed plan exits 0 for no difference, 1 on error or 2 for changes. Do not set `launch_hosts=false` as a nightly stop. Terraform would delete compute and its root volumes. Use the schedules.

## 6. Open the three sessions

```bash
aws ssm start-session --target "$I"
# Exit the remote session before using the next workstation command.
aws ssm start-session --target "$G"
aws ssm start-session --target "$W"
```

| Output | Hostname to set | Primary components | Desk |
|---|---|---|---|
| iris | covain-iris | IRIS and Semaphore, t3.medium, 50 GiB | G1 |
| openvas | covain-openvas | Greenbone, t3.large, 100 GiB | G2 |
| wazuh | covain-wazuh | Wazuh and Authentik, t3.large, 100 GiB | G3 |

For private setup pages, use a separate workstation terminal per [forwarded port](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-sessions-start.html). Leave it open while working. Use a local hostname that matches the certificate and trust the issuing CA.

```bash
tunnel() {
  aws ssm start-session --target "$1" --document-name AWS-StartPortForwardingSession \
    --parameters "{\"portNumber\":[\"$2\"],\"localPortNumber\":[\"$3\"]}"
}
tunnel "$I" 443 8444
# Other examples in separate terminals with the same variables and function
# tunnel "$G" 443 8445
# tunnel "$W" 443 8443
```

[Next · Install the platforms](02-platforms.md)
