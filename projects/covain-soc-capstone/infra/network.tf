resource "aws_vpc" "lab" {
  cidr_block           = "10.73.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.name }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = var.name }
}

# Both subnets have an internet route. Security groups limit ingress. Edge is reserved.
resource "aws_subnet" "lab" {
  for_each                = { edge = 0, soc = 1 }
  vpc_id                  = aws_vpc.lab.id
  availability_zone       = var.az
  cidr_block              = cidrsubnet(aws_vpc.lab.cidr_block, 8, each.value)
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.name}-${each.key}" }
}

resource "aws_route_table" "lab" {
  for_each = aws_subnet.lab
  vpc_id   = aws_vpc.lab.id
  tags     = { Name = "${var.name}-${each.key}" }
}

resource "aws_route" "internet" {
  for_each               = aws_route_table.lab
  route_table_id         = each.value.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.lab.id
}

resource "aws_route_table_association" "lab" {
  for_each       = aws_subnet.lab
  subnet_id      = each.value.id
  route_table_id = aws_route_table.lab[each.key].id
}

resource "aws_security_group" "node" {
  for_each    = local.hosts
  name_prefix = "${var.name}-${each.key}-"
  description = "Covain internal service access only"
  vpc_id      = aws_vpc.lab.id
  tags        = { Name = "${var.name}-${each.key}" }
}

resource "aws_vpc_security_group_ingress_rule" "internal" {
  for_each                     = local.flows
  security_group_id            = aws_security_group.node[each.value.to].id
  referenced_security_group_id = aws_security_group.node[each.value.from].id
  ip_protocol                  = "tcp"
  from_port                    = each.value.first
  to_port                      = each.value.last
  description                  = each.key
}

resource "aws_vpc_security_group_egress_rule" "web" {
  for_each = merge([for host in keys(local.hosts) : {
    for port in [80, 443] : "${host}-${port}" => { host = host, port = port }
  }]...)
  security_group_id = aws_security_group.node[each.value.host].id
  ip_protocol       = "tcp"
  from_port         = each.value.port
  to_port           = each.value.port
  cidr_ipv4         = "0.0.0.0/0"
  description       = "Package repositories, SSM and HTTPS"
}

resource "aws_vpc_security_group_egress_rule" "internal" {
  for_each                     = { for k, v in local.flows : k => v if v.first != 443 }
  security_group_id            = aws_security_group.node[each.value.from].id
  referenced_security_group_id = aws_security_group.node[each.value.to].id
  ip_protocol                  = "tcp"
  from_port                    = each.value.first
  to_port                      = each.value.last
  description                  = each.key
}
