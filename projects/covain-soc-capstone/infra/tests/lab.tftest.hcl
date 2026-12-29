# No API calls. All test operations are plans against a mock AWS provider.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "000000000000" }
  }
}

run "network_only" {
  command = plan
  variables {
    launch_hosts = false
  }
  assert {
    condition     = alltrue([for k, flow in local.flows : (flow.first != 9448 || (flow.from == "iris" && flow.last == 9448 && contains(["wazuh", "openvas"], flow.to))) && (flow.first != 9445 || (flow.to == "wazuh" && flow.last == 9446))])
    error_message = "Roster and fixed job connections must be restricted to their designated hosts."
  }
  assert {
    condition     = length(aws_instance.node) == 0 && length(aws_eip.node) == 0 && length(aws_scheduler_schedule.daily) == 0
    error_message = "Defaults must not launch billable hosts or allocate addresses."
  }
  assert {
    condition     = length(aws_subnet.lab) == 2 && length(aws_security_group.node) == 3 && length(aws_vpc_security_group_ingress_rule.internal) == 8
    error_message = "Check network layout."
  }
  assert {
    condition     = alltrue([for v in aws_vpc_security_group_ingress_rule.internal : v.cidr_ipv4 == null && v.cidr_ipv6 == null && contains([1514, 9445, 9448, 443], v.from_port)])
    error_message = "Unexpected ingress rule or CIDR."
  }
}

run "scheduled_lab" {
  command = plan
  variables {
    launch_hosts = true
    ami_id       = "ami-00000000000000000"
  }
  assert {
    condition     = length(aws_instance.node) == 3 && length(aws_eip.node) == 3 && sum([for v in aws_instance.node : v.root_block_device[0].volume_size]) == 250
    error_message = "Expected three hosts, three Elastic IPs and 250 GiB of storage."
  }
  assert {
    condition     = alltrue([for v in aws_instance.node : v.metadata_options[0].http_tokens == "required" && v.root_block_device[0].encrypted && v.credit_specification[0].cpu_credits == "standard" && !aws_subnet.lab["soc"].map_public_ip_on_launch])
    error_message = "Verify IMDSv2, encryption, credits and automatic IP allocation."
  }
  assert {
    condition     = aws_instance.node["iris"].instance_type == "t3.medium" && aws_instance.node["openvas"].instance_type == "t3.large" && aws_instance.node["wazuh"].instance_type == "t3.large"
    error_message = "Host sizes changed. Review cost inputs."
  }
  assert {
    condition     = length(aws_scheduler_schedule.daily) == 6 && alltrue([for key, v in aws_scheduler_schedule.daily : v.schedule_expression_timezone == "Africa/Lagos" && v.state == "ENABLED" && v.schedule_expression == (endswith(key, "start") ? "cron(0 8 * * ? *)" : "cron(0 0 * * ? *)") && endswith(v.target[0].arn, endswith(key, "start") ? ":startInstances" : ":stopInstances")])
    error_message = "Expected midnight stop and 08:00 start for each host in Lagos."
  }
}
