variable "admin_cidr" {
  type        = string
  description = "Trusted public IPv4 SSH CIDR."
}
variable "vpn_sources" {
  type        = set(string)
  description = "Public egress IPv4 CIDRs of WireGuard peers."
}
variable "ssh_key" {
  type        = string
  description = "CS2 SSH public key."
}
variable "az" {
  type        = string
  description = "Availability zone for all three subnets."
}

locals {
  prefix = "innovatech-cs2"
  vpc    = "10.72.0.0/16"
  wg     = "10.73.0.0/24"
  mgmt   = "10.73.0.4/32"
  hosts = {
    gateway    = { cidr = "10.72.0.0/24", ip = "10.72.0.10", size = "t3.small", disk = 20 }
    monitoring = { cidr = "10.72.10.0/24", ip = "10.72.10.10", size = "t3.large", disk = 60 }
    soar       = { cidr = "10.72.20.0/24", ip = "10.72.20.10", size = "t3.xlarge", disk = 80 }
  }
  ingress = merge(
    { for cidr in var.vpn_sources : "wg-${cidr}" => { host = "gateway", cidr = cidr, port = 51820, proto = "udp" } },
    {
      gateway_bootstrap = { host = "gateway", cidr = var.admin_cidr, port = 22, proto = "tcp" }
      gateway_ssh       = { host = "gateway", cidr = local.mgmt, port = 22, proto = "tcp" }
      dns_tcp           = { host = "gateway", cidr = local.wg, port = 53, proto = "tcp" }
      dns_udp           = { host = "gateway", cidr = local.wg, port = 53, proto = "udp" }
      monitoring_ssh    = { host = "monitoring", cidr = local.mgmt, port = 22, proto = "tcp" }
      soar_ssh          = { host = "soar", cidr = local.mgmt, port = 22, proto = "tcp" }
      grafana           = { host = "monitoring", cidr = local.wg, port = 3000, proto = "tcp" }
      loki_vpn          = { host = "monitoring", cidr = local.wg, port = 3100, proto = "tcp" }
      loki_gateway      = { host = "monitoring", cidr = "${local.hosts.gateway.ip}/32", port = 3100, proto = "tcp" }
      loki_soar         = { host = "monitoring", cidr = "${local.hosts.soar.ip}/32", port = 3100, proto = "tcp" }
      prometheus_vpn    = { host = "monitoring", cidr = local.wg, port = 9090, proto = "tcp" }
      prometheus_gw     = { host = "monitoring", cidr = "${local.hosts.gateway.ip}/32", port = 9090, proto = "tcp" }
      prometheus_soar   = { host = "monitoring", cidr = "${local.hosts.soar.ip}/32", port = 9090, proto = "tcp" }
      shuffle_ui        = { host = "soar", cidr = local.mgmt, port = 3001, proto = "tcp" }
      shuffle_grafana   = { host = "soar", cidr = "${local.hosts.monitoring.ip}/32", port = 3001, proto = "tcp" }
      responder_metrics = { host = "soar", cidr = "${local.hosts.monitoring.ip}/32", port = 9080, proto = "tcp" }
    }
  )
}

data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/noble/stable/current/amd64/hvm/ebs-gp3/ami-id"
}
resource "aws_vpc" "this" {
  cidr_block           = local.vpc
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = local.prefix }
}
resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = local.prefix }
}
resource "aws_subnet" "host" {
  for_each                = local.hosts
  vpc_id                  = aws_vpc.this.id
  availability_zone       = var.az
  cidr_block              = each.value.cidr
  map_public_ip_on_launch = false
  tags                    = { Name = "${local.prefix}-${each.key}" }
}
resource "aws_route_table" "host" {
  for_each = local.hosts
  vpc_id   = aws_vpc.this.id
  tags     = { Name = "${local.prefix}-${each.key}" }
}
resource "aws_route_table_association" "host" {
  for_each       = local.hosts
  subnet_id      = aws_subnet.host[each.key].id
  route_table_id = aws_route_table.host[each.key].id
}
resource "aws_route" "internet" {
  route_table_id         = aws_route_table.host["gateway"].id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}
resource "aws_route" "private" {
  for_each               = toset(["monitoring", "soar"])
  route_table_id         = aws_route_table.host[each.key].id
  destination_cidr_block = "0.0.0.0/0"
  network_interface_id   = aws_instance.host["gateway"].primary_network_interface_id
}
resource "aws_route" "vpn" {
  for_each               = toset(["monitoring", "soar"])
  route_table_id         = aws_route_table.host[each.key].id
  destination_cidr_block = local.wg
  network_interface_id   = aws_instance.host["gateway"].primary_network_interface_id
}
resource "aws_security_group" "host" {
  for_each    = local.hosts
  name        = "${local.prefix}-${each.key}"
  description = "CS2 ${each.key} traffic"
  vpc_id      = aws_vpc.this.id
}
resource "aws_vpc_security_group_ingress_rule" "host" {
  for_each          = local.ingress
  security_group_id = aws_security_group.host[each.value.host].id
  cidr_ipv4         = each.value.cidr
  ip_protocol       = each.value.proto
  from_port         = each.value.port
  to_port           = each.value.port
}

# The NAT instance must also admit forwarded traffic from private subnets.
resource "aws_vpc_security_group_ingress_rule" "nat" {
  for_each          = toset(["10.72.10.0/24", "10.72.20.0/24"])
  security_group_id = aws_security_group.host["gateway"].id
  cidr_ipv4         = each.key
  ip_protocol       = "-1"
}
resource "aws_vpc_security_group_egress_rule" "gateway" {
  security_group_id = aws_security_group.host["gateway"].id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}
locals {
  private_egress = {
    for pair in setproduct(["monitoring", "soar"], [80, 443, 3001, 3100, 9090, 9080, 587, 465]) :
    "${pair[0]}-${pair[1]}" => { host = pair[0], port = pair[1], cidr = contains([3001, 3100, 9090, 9080], pair[1]) ? local.vpc : "0.0.0.0/0" }
  }
}
resource "aws_vpc_security_group_egress_rule" "private" {
  for_each          = local.private_egress
  security_group_id = aws_security_group.host[each.value.host].id
  cidr_ipv4         = each.value.cidr
  ip_protocol       = "tcp"
  from_port         = each.value.port
  to_port           = each.value.port
}
resource "aws_key_pair" "this" {
  key_name   = "${local.prefix}-ssh"
  public_key = var.ssh_key
}
# The subnet disables launch-time public IPs. The provider reports a Gateway EIP
# as a public IP on refresh, so let it compute associate_public_ip_address for the Gateway.
resource "aws_instance" "host" {
  for_each                    = local.hosts
  ami                         = data.aws_ssm_parameter.ubuntu.value
  instance_type               = each.value.size
  subnet_id                   = aws_subnet.host[each.key].id
  private_ip                  = each.value.ip
  associate_public_ip_address = each.key == "gateway" ? null : false
  source_dest_check           = each.key != "gateway"
  vpc_security_group_ids      = [aws_security_group.host[each.key].id]
  key_name                    = aws_key_pair.this.key_name
  iam_instance_profile        = each.key == "soar" ? aws_iam_instance_profile.soar.name : null
  user_data                   = each.key == "gateway" ? file("${path.module}/gateway-bootstrap.sh") : null
  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    encrypted   = true
    volume_type = "gp3"
    volume_size = each.value.disk
  }
  lifecycle {
    ignore_changes = [ami]
  }
  tags = { Name = "${local.prefix}-${each.key}" }
}
resource "aws_eip" "gateway" {
  domain     = "vpc"
  instance   = aws_instance.host["gateway"].id
  tags       = { Name = "${local.prefix}-gateway" }
  depends_on = [aws_route.internet, aws_route_table_association.host]
}
output "gateway_public_ip" {
  value = aws_eip.gateway.public_ip
}
output "private_ipv4" {
  value = { for name, host in aws_instance.host : name => host.private_ip }
}
output "instance_ids" {
  value = { for name, host in aws_instance.host : name => host.id }
}
