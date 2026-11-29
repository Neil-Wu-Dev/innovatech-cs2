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
