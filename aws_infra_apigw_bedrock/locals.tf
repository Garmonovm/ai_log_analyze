locals {
  name       = "incident-ai"
  account_id = data.aws_caller_identity.current.account_id
  model_base = trimprefix(var.model_id, "eu.")
}
