# AI-based version (Amazon Bedrock)

Sends a log to an AI model and writes a short incident report. The main solution, which runs offline, is described in
the [main README](../README.md), together with the AI usage notes.

No hosted endpoint is running. To use this version, first deploy your own (see [Infrastructure](#infrastructure-terraform)).

## Run

Requires Python 3.8+, the deployed API and its token. Starting from the repository root:

```bash
cd analyze_via_bedrock_script
export API_URL=$(terraform -chdir=../aws_infra_apigw_bedrock output -raw url)
export API_TOKEN=<token>
python3 analyze_bedrock.py                       # it_task_log.log -> report_bedrock.md
python3 analyze_bedrock.py other.log -o out.md   # another log / output file
python3 analyze_bedrock.py --json                # also saves report_bedrock.json
```

A sample result is included: [report_bedrock.md](report_bedrock.md). A run takes about 30 seconds.
Limits: 150 KB per log, 20 requests per day, 1 request per second.

## How it works

```
analyze_bedrock.py → API Gateway → Lambda authorizer (token check)
                                 → Lambda analyzer → Amazon Bedrock (Claude Sonnet) → Markdown report
```

## Infrastructure (Terraform)

The code is in [`aws_infra_apigw_bedrock/`](../aws_infra_apigw_bedrock/).

| File | Contents |
|---|---|
| `versions.tf` | Terraform and provider versions |
| `backend.tf` | S3 state backend |
| `providers.tf` | AWS provider and default tags |
| `locals.tf`, `data.tf` | Local values and lookups of existing AWS resources |
| `variables.tf`, `outputs.tf` | Inputs and outputs |
| `lambda.tf` | Both Lambda functions, IAM roles, log groups |
| `apigw.tf` | API, authorizer, usage plan, custom domain |
| `lambda/` | Python code of the two functions |

Required in AWS before deploying:

- An S3 bucket for the Terraform state, a Route53 hosted zone and an issued ACM certificate in the same region.
- A Secrets Manager secret named `incident-ai` with a `token` key. Choose a long random value.
- Access to the Claude model in Amazon Bedrock.
- Service quota "Maximum integration timeout in milliseconds" raised from 29000 to at least 60000.

Starting from the repository root, with Terraform 1.11 or later:

```bash
cd aws_infra_apigw_bedrock
terraform init -backend-config="bucket=<state bucket>" -backend-config="region=eu-central-1"
terraform apply -var="domain_name=incident-ai.example.com" -var="hosted_zone_name=example.com"
```

If the ACM certificate is a wildcard, also pass `-var="certificate_domain=*.example.com"`.

Changes to the Lambda code are deployed by the next `terraform apply`.

## Security

- No secrets or account settings are stored in the repository. A local `terraform.tfvars` file is git-ignored.
- The token is checked on every request and expires 72 hours after the secret was last updated. Updating the secret
  replaces it immediately; an empty value blocks all access.
- Each function has its own IAM role with only the permissions it needs. Oversized requests are rejected by API Gateway,
  and the default `execute-api` endpoint is disabled.
