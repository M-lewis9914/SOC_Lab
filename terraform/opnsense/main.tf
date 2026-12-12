terraform {
  required_providers {
    opnsense = {
      source = "browningluke/opnsense"
    }
  }
}

variable "opnsense_uri" {
  type = string
}

variable "opnsense_api_key" {
  type      = string
  sensitive = true
}

variable "opnsense_api_secret" {
  type      = string
  sensitive = true
}

variable "attack_interface" {
  type    = string
  default = "opt2"
}

provider "opnsense" {
  uri            = var.opnsense_uri
  api_key        = var.opnsense_api_key
  api_secret     = var.opnsense_api_secret
  allow_insecure = true
}

resource "opnsense_firewall_alias" "soc_blocklist" {
  name        = "soc_blocklist"
  type        = "external"
  description = "Managed by the SOC control plane after human approval"
}

resource "opnsense_firewall_filter" "block_soc_blocklist" {
  interface   = [var.attack_interface]
  action      = "block"
  direction   = "in"
  protocol    = "any"
  description = "SOC approved blocks (soc_blocklist)"
  sequence    = 1

  source = {
    net = opnsense_firewall_alias.soc_blocklist.name
  }

  destination = {
    net = "any"
  }
}
