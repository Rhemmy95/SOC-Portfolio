variable "name" {
  type        = string
  description = "Unique prefix for this dedicated teaching environment."
  default     = "covain-training"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,30}$", var.name))
    error_message = "Choose 3 to 31 lowercase letters, digits or hyphens, beginning with a letter."
  }
}

variable "launch_hosts" {
  type        = bool
  description = "Enable EC2, EIPs, role bindings and daily schedules. Setting false later destroys those resources."
  default     = false
}

variable "ami_id" {
  type        = string
  description = "Pinned Ubuntu 22.04 x86_64 AMI in eu-north-1. Resolve via the Canonical public SSM parameter and review before enabling compute."
  default     = null
  validation {
    condition     = var.ami_id == null || can(regex("^ami-[0-9a-f]{17}$", var.ami_id))
    error_message = "Supply a valid regional AMI ID."
  }
}

variable "az" {
  type        = string
  description = "One enabled Stockholm availability zone."
  default     = "eu-north-1a"
  validation {
    condition     = can(regex("^eu-north-1[a-z]$", var.az))
    error_message = "Select a zone in Stockholm."
  }
}

locals {
  hosts = {
    iris    = { instance = "t3.medium", disk = 50, desk = "G1" }
    openvas = { instance = "t3.large", disk = 100, desk = "G2" }
    wazuh   = { instance = "t3.large", disk = 100, desk = "G3" }
  }
  active = var.launch_hosts ? local.hosts : {}
  flows = {
    iris_agent    = { from = "iris", to = "wazuh", first = 1514, last = 1515 }
    openvas_agent = { from = "openvas", to = "wazuh", first = 1514, last = 1515 }
    iris_auth     = { from = "iris", to = "wazuh", first = 9445, last = 9446 }
    openvas_auth  = { from = "openvas", to = "wazuh", first = 9445, last = 9446 }
    jobs_openvas  = { from = "iris", to = "openvas", first = 9448, last = 9448 }
    jobs_wazuh    = { from = "iris", to = "wazuh", first = 9448, last = 9448 }
    wazuh_alerts  = { from = "wazuh", to = "iris", first = 443, last = 443 }
    report_alerts = { from = "openvas", to = "iris", first = 443, last = 443 }
  }
}
