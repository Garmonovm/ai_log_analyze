"""API Gateway TOKEN authorizer.

Valid token = key "token" of the Secrets Manager secret, and the secret version must be
younger than TOKEN_TTL_HOURS. Nothing is cached (authorizer TTL 0, no in-memory cache), so
updating the secret replaces/renews the token on the next request.
Returning usageIdentifierKey ties every valid call to one hidden API key, so the
usage plan (daily quota + rate limit) applies.
"""
import hmac
import json
import os
import time

import boto3

sm = boto3.client("secretsmanager")
SECRET_ID = os.environ["SECRET_ID"]
API_KEY = os.environ["USAGE_API_KEY"]
TTL_SECONDS = float(os.environ.get("TOKEN_TTL_HOURS", "72")) * 3600


def _policy(arn):
    return {
        "principalId": "api-client",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": "Allow", "Resource": arn}],
        },
        "usageIdentifierKey": API_KEY,
    }


def handler(event, context):
    scheme, _, supplied = event.get("authorizationToken", "").partition(" ")
    supplied = supplied.strip()
    if scheme.lower() != "bearer" or not supplied:
        raise Exception("Unauthorized")

    secret = sm.get_secret_value(SecretId=SECRET_ID)
    stored = json.loads(secret["SecretString"]).get("token", "")
    if not stored or not hmac.compare_digest(supplied.encode(), stored.encode()):
        raise Exception("Unauthorized")
    if time.time() - secret["CreatedDate"].timestamp() >= TTL_SECONDS:
        raise Exception("Unauthorized")  # expired
    return _policy(event["methodArn"])
