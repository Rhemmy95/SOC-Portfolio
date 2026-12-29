resource "aws_iam_role" "host" {
  count       = var.launch_hosts ? 1 : 0
  name_prefix = "${var.name}-ssm-"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm" {
  count      = var.launch_hosts ? 1 : 0
  role       = aws_iam_role.host[0].name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "host" {
  count       = var.launch_hosts ? 1 : 0
  name_prefix = "${var.name}-host-"
  role        = aws_iam_role.host[0].name
}

resource "aws_instance" "node" {
  for_each                             = local.active
  ami                                  = var.ami_id
  instance_type                        = each.value.instance
  subnet_id                            = aws_subnet.lab["soc"].id
  vpc_security_group_ids               = [aws_security_group.node[each.key].id]
  associate_public_ip_address          = false
  iam_instance_profile                 = aws_iam_instance_profile.host[0].name
  instance_initiated_shutdown_behavior = "stop"

  credit_specification {
    cpu_credits = "standard"
  }
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
  root_block_device {
    encrypted             = true
    volume_type           = "gp3"
    volume_size           = each.value.disk
    delete_on_termination = true
  }
  tags = { Name = "${var.name}-${each.key}", Desk = each.value.desk }

  lifecycle {
    precondition {
      condition     = var.ami_id != null
      error_message = "Resolve and pin the Ubuntu AMI before enabling compute."
    }
  }
  depends_on = [aws_route.internet, aws_route_table_association.lab, aws_iam_role_policy_attachment.ssm]
}

resource "aws_eip" "node" {
  for_each   = aws_instance.node
  domain     = "vpc"
  instance   = each.value.id
  tags       = { Name = "${var.name}-${each.key}" }
  depends_on = [aws_internet_gateway.lab]
}

output "hosts" {
  value = { for k, v in aws_instance.node : k => { id = v.id, private_dns = v.private_dns } }
}

output "vpc_id" {
  value = aws_vpc.lab.id
}
