variable "aws_region" {
  type        = string
  description = "Region selected for the CS2 Sandbox."
}
variable "aws_account_id" {
  type        = string
  description = "Exact Sandbox AWS account ID accepted by the provider."
  validation {
    condition     = can(regex("^[0-9]{12}$", var.aws_account_id))
    error_message = "Use the 12-digit Sandbox AWS account ID."
  }
}
variable "availability_zone" {
  type        = string
  description = "Availability zone in the selected region for this single-AZ lab."
}
variable "admin_ipv4_cidr" {
  type        = string
  description = "Specific trusted public IPv4 /32 allowed to bootstrap the gateway over SSH."
  validation {
    condition     = can(cidrnetmask(var.admin_ipv4_cidr)) && endswith(var.admin_ipv4_cidr, "/32")
    error_message = "Use one trusted IPv4 /32."
  }
}
variable "vpn_client_ipv4_cidrs" {
  type        = set(string)
  description = "Trusted public IPv4 egress CIDRs allowed to reach UDP 51820."
  validation {
    condition     = length(var.vpn_client_ipv4_cidrs) > 0 && alltrue([for cidr in var.vpn_client_ipv4_cidrs : can(cidrnetmask(cidr)) && try(tonumber(split("/", cidr)[1]) >= 24, false)])
    error_message = "Provide at least one trusted IPv4 CIDR using a /24 through /32 prefix."
  }
}
variable "ssh_public_key" {
  type        = string
  description = "OpenSSH public key dedicated to CS2 EC2 administration."
}

variable "unchanged_lambda_packages" {
  type = map(object({
    filename         = string
    source_code_hash = string
    code_sha256      = string
  }))
  default     = {}
  description = "Existing Lambda package inputs retained after verifying equivalent deployed handler sources."
}
