mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_region" {
    defaults = { region = "eu-central-1" }
  }
  mock_data "aws_ssm_parameter" {
    defaults = { value = "ami-00000000000000001" }
  }
}
variables {
  aws_region            = "eu-central-1"
  aws_account_id        = "123456789012"
  availability_zone     = "eu-central-1a"
  admin_ipv4_cidr       = "192.0.2.10/32"
  vpn_client_ipv4_cidrs = ["192.0.2.11/32"]
  ssh_public_key        = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC343hc2MW3diweVHM2xJF1RHE9sbvZCrUf4vqXLpXd1 cs2-test"
}
run "plan_cs2" {
  command = plan

  assert {
    condition     = tomap(output.private_ipv4) == tomap({ gateway = "10.72.0.10", monitoring = "10.72.10.10", soar = "10.72.20.10" })
    error_message = "Only the three expected CS2 instances may be planned."
  }
  assert {
    condition     = output.a1_identifiers.ip_set_name == "innovatech-cs2-blocked-ipv4" && output.a1_identifiers.bus == "innovatech-cs2-security" && output.a1_identifiers.log_group == "aws-waf-logs-innovatech-cs2"
    error_message = "A1 resource names must remain in the CS2 namespace."
  }
}
run "reject_open_admin" {
  command = plan
  variables {
    admin_ipv4_cidr = "0.0.0.0/0"
  }
  expect_failures = [var.admin_ipv4_cidr]
}

run "gateway_eip_keeps_the_existing_interface" {
  command = plan

  module {
    source = "../../modules/network"
  }

  variables {
    az                        = "eu-central-1a"
    admin_cidr                = "192.0.2.10/32"
    vpn_sources               = ["192.0.2.11/32"]
    ssh_key                   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC343hc2MW3diweVHM2xJF1RHE9sbvZCrUf4vqXLpXd1 cs2-test"
    notification_boundary_arn = "arn:aws:iam::123456789012:policy/innovatech-cs2-soar-sns-boundary"
  }

  override_resource {
    target          = aws_instance.host["gateway"]
    override_during = plan
    values = {
      id                           = "i-00000000000000001"
      associate_public_ip_address  = true
      primary_network_interface_id = "eni-00000000000000001"
    }
  }

  override_resource {
    target          = aws_eip.gateway
    override_during = plan
    values = {
      public_ip = "192.0.2.20"
    }
  }

  assert {
    condition = (
      aws_instance.host["gateway"].associate_public_ip_address &&
      !aws_subnet.host["gateway"].map_public_ip_on_launch &&
      !aws_instance.host["monitoring"].associate_public_ip_address &&
      !aws_instance.host["soar"].associate_public_ip_address
    )
    error_message = "The Gateway must accept the observed EIP without enabling public IP assignment at launch."
  }

  assert {
    condition = (
      aws_eip.gateway.instance == "i-00000000000000001" &&
      output.gateway_public_ip == "192.0.2.20" &&
      alltrue([for host in ["monitoring", "soar"] :
        aws_route.private[host].network_interface_id == "eni-00000000000000001" &&
        aws_route.vpn[host].network_interface_id == "eni-00000000000000001"
      ])
    )
    error_message = "The EIP and the four NAT and VPN routes must continue to use the Gateway and its existing interface."
  }

  assert {
    condition = (
      aws_instance.host["soar"].iam_instance_profile == "innovatech-cs2-soar-sns" &&
      aws_sns_topic_subscription.soar.endpoint == "dashnotcrash@gmail.com" &&
      aws_sns_topic_subscription.soar.protocol == "email" &&
      jsondecode(aws_iam_role.soar.assume_role_policy).Statement[0].Principal.Service == "ec2.amazonaws.com"
    )
    error_message = "SOAR must use the EC2 SNS profile and the approved email endpoint."
  }
}
