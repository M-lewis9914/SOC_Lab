variable "grafana_url" {
  type    = string
  default = "http://localhost:3000"
}

variable "grafana_auth" {
  description = "admin:password or a service-account token"
  type        = string
  sensitive   = true
}

variable "datasource_uid" {
  description = "UID of the Postgres datasource provisioned by docker compose (grafana/provisioning/datasources)"
  type        = string
  default     = "soc-pg"
}
