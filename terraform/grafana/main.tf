provider "grafana" {
  url  = var.grafana_url
  auth = var.grafana_auth
}

locals {
  dashboard_dir   = "${path.module}/../../grafana/dashboards"
  dashboard_files = fileset(local.dashboard_dir, "*.json")
}

resource "grafana_folder" "soc" {
  title = "SOC (managed by Terraform)"
  uid   = "soc"
}

resource "grafana_dashboard" "soc" {
  for_each    = local.dashboard_files
  folder      = grafana_folder.soc.uid
  config_json = file("${local.dashboard_dir}/${each.value}")
  overwrite   = true
}

output "dashboards" {
  value = { for k, d in grafana_dashboard.soc : k => d.url }
}
