terraform {
  backend "s3" {
    key          = "incidentai/terraform.tfstate"
    encrypt      = false #lab
    use_lockfile = true
  }
}
