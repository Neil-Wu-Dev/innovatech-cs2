terraform {
  required_version = ">= 1.10, < 2.0"
  backend "local" {
    # Deployment must provide an absolute, persistent backend path.
    path = "innovatech-cs2.tfstate"
  }
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.21.0"
    }
  }
}

provider "aws" {
  region              = var.aws_region
  allowed_account_ids = [var.aws_account_id]
  default_tags {
    tags = {
      Project   = "innovatech-cs2"
      ManagedBy = "Terraform"
    }
  }
}

module "network" {
  source                    = "../../modules/network"
  admin_cidr                = var.admin_ipv4_cidr
  vpn_sources               = var.vpn_client_ipv4_cidrs
  ssh_key                   = var.ssh_public_key
  az                        = var.availability_zone
  notification_boundary_arn = "arn:aws:iam::${var.aws_account_id}:policy/innovatech-cs2-soar-sns-boundary"
}

module "a1" {
  source                    = "../../modules/a1"
  lambda_dir                = abspath("${path.root}/../../../lambda")
  archive_dir               = abspath("${path.root}/.terraform/cs2-lambda")
  unchanged_lambda_packages = var.unchanged_lambda_packages
}

output "gateway_public_ip" {
  value = module.network.gateway_public_ip
}
output "private_ipv4" {
  value = module.network.private_ipv4
}
output "instance_ids" {
  value = module.network.instance_ids
}
output "notification_topic_arn" {
  value = module.network.notification_topic_arn
}
output "test_api_url" {
  value = module.a1.api_url
}
output "a1_identifiers" {
  value = module.a1.identifiers
}
