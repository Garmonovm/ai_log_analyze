"""Incident log analyzer Lambda: log text -> Bedrock (Claude) -> structured JSON report."""
import json
import os
import re
from collections import Counter

MAX_LOG_BYTES = int(os.environ.get("MAX_LOG_BYTES", 150 * 1024))
MODEL_ID = os.environ.get("MODEL_ID", "eu.anthropic.claude-sonnet-4-6")
MAX_TOKENS = int(os.environ.get("MAX_TOKENS", 3500))

SYSTEM_PROMPT = """You are a senior SRE doing post-incident triage from a noisy production log.
Rules:
- Work only from the log. Never invent facts. Quote evidence verbatim (shorten long lines with ...).
- Separate CAUSE from SYMPTOMS: the first/earliest anomaly in the chain is a cause candidate; downstream errors, retries and timeouts are symptoms.
- Ignore healthy noise (INFO, successful requests, routine probes).
- Pay special attention to database signals: connection pool/saturation, waiting clients, latency, locks, deadlocks, timeouts, replication, failovers, slow queries.
- Be calibrated: say "likely"/"candidate", rank hypotheses, state what logs cannot prove.
- Be brief. No filler.
LANGUAGE: the readers are not native English speakers. Use simple, plain English: short sentences (max ~20 words each), common words, active voice, no idioms, no slang. Keep ALL technical details (service names, exact numbers, times, error names) but state them clearly; explain a rare technical term in a few words the first time.
- Summary: exactly 3 short sentences. Sentence 1: what happened and when. Sentence 2: what went wrong in the database. Sentence 3: how this caused the other failures and how it ended. Probable cause: max 4 short sentences explaining the database problem step by step in simple words (no long lists of numbers).
- Summary and probable cause must clearly say: (1) what happened and when, (2) what went wrong in the database, (3) how that caused the other problems.
- For a finding of kind "cause", list in "services" ONLY the service where the problem originates; services that merely suffer from it belong in separate "symptom" findings.
- Compute durations from the timestamps and use the same figure everywhere in the report.
- Data integrity (REQUIRED, do not leave "transactions_to_recheck" empty if any error exists): scan the log for requests, orders and payments that hit ERROR/WARN, timeouts, retries, 5xx responses, "failed to persist", or a payment authorized/approved without a later "confirmed" order. List each one (or small group with the same state) with its IDs from the log (request_id, order_id, payment_id, job_id). Say what the log shows and what to verify (order exists? payment captured, voided or refunded? customer charged twice? invoice created?). Only use IDs that appear in the log; never invent IDs.
- "evidence" stays verbatim log lines, nothing else.
Call the report tool exactly once. Keep every field SHORT (max ~20 words per string; "evidence" max 2 lines per finding); the whole report must be readable in under 2 minutes."""

STR = {"type": "string"}
LST = {"type": "array", "items": STR}
SEV = {"type": "string", "enum": ["critical", "high", "medium", "low"]}
REPORT_SCHEMA = {
    "type": "object",
    "required": ["summary", "severity", "probable_cause", "key_findings", "timeline", "impact", "uncertainty", "next_steps", "transactions_to_recheck"],
    "properties": {
        "summary": {"type": "string", "description": "2-3 simple sentences: what happened, when, what failed in the database, how it spread, fixed or ongoing"},
        "severity": SEV,
        "probable_cause": {
            "type": "object",
            "required": ["most_likely", "confidence", "alternatives"],
            "properties": {
                "most_likely": STR,
                "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
                "alternatives": {**LST, "maxItems": 2},
            },
        },
        "key_findings": {
            "type": "array", "maxItems": 4,
            "description": "ordered by importance; group related symptoms into one finding",
            "items": {
                "type": "object",
                "required": ["title", "kind", "what_happened", "services", "severity", "evidence"],
                "properties": {
                    "title": STR,
                    "kind": {"type": "string", "enum": ["cause", "symptom"]},
                    "what_happened": STR,
                    "services": LST,
                    "severity": SEV,
                    "evidence": {**LST, "maxItems": 2, "description": "verbatim log lines with timestamp"},
                },
            },
        },
        "timeline": {**LST, "maxItems": 5, "description": "'HH:MM:SS event'"},
        "impact": {
            "type": "object",
            "required": ["affected_services", "propagation"],
            "properties": {"affected_services": LST, "propagation": STR},
        },
        "uncertainty": {**LST, "maxItems": 3, "description": "what logs cannot determine"},
        "transactions_to_recheck": {
            "type": "array", "maxItems": 8,
            "description": "failed/unclear requests, orders or payments that should be verified; max 8, most important first; group similar items (one row for several IDs in the same state)",
            "items": {
                "type": "object",
                "required": ["ids", "state_in_log", "check"],
                "properties": {
                    "ids": {**LST, "description": "IDs from the log, e.g. request_id, order_id, payment_id"},
                    "state_in_log": {"type": "string", "description": "what the log shows, e.g. payment authorized, order not confirmed"},
                    "check": {"type": "string", "description": "what to verify, e.g. was the payment captured or refunded, does the order exist"},
                },
            },
        },
        "next_steps": {**LST, "maxItems": 4, "description": "concrete infrastructure checks, most important first"},
    },
}

LEVEL_RE = re.compile(r"\b(INFO|WARN|WARNING|ERROR|FATAL|CRITICAL|DEBUG)\b")
TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T[\d:.]+Z")


def build_stats(log_text):
    lines = [l for l in log_text.splitlines() if l.strip()]
    levels = Counter()
    for line in lines:
        m = LEVEL_RE.search(line)
        levels[m.group(1) if m else "OTHER"] += 1
    ts = TS_RE.findall(log_text)
    span = f"{ts[0]} .. {ts[-1]}" if ts else "unknown"
    return f"lines={len(lines)} levels={dict(levels)} time_range={span}"


def invoke_model(log_text):
    import boto3  # available in the Lambda runtime

    client = boto3.client("bedrock-runtime")
    user = f"Log stats: {build_stats(log_text)}\n\n<log>\n{log_text}\n</log>"
    resp = client.converse(
        modelId=MODEL_ID,
        system=[{"text": SYSTEM_PROMPT}],
        messages=[{"role": "user", "content": [{"text": user}]}],
        toolConfig={
            "tools": [{"toolSpec": {"name": "report", "description": "Submit the incident report", "inputSchema": {"json": REPORT_SCHEMA}}}],
            "toolChoice": {"tool": {"name": "report"}},
        },
        inferenceConfig={"maxTokens": MAX_TOKENS, "temperature": 0},
    )
    for block in resp["output"]["message"]["content"]:
        if "toolUse" in block:
            return block["toolUse"]["input"], resp.get("usage", {})
    raise RuntimeError("model returned no report")


def analyze(log_text):
    if len(log_text.encode("utf-8")) > MAX_LOG_BYTES:
        raise ValueError(f"log too large (max {MAX_LOG_BYTES // 1024} KB)")
    if not log_text.strip():
        raise ValueError("empty log")
    report, usage = invoke_model(log_text)
    report["_meta"] = {"model": MODEL_ID, "tokens": usage}
    return report


def _resp(code, body):
    return {
        "statusCode": code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body),
    }


def handler(event, context):
    try:
        body = json.loads(event.get("body") or "{}")
        log_text = body.get("log", "")
        if not isinstance(log_text, str):
            return _resp(400, {"error": "'log' must be a string"})
        return _resp(200, analyze(log_text))
    except ValueError as e:
        code = 413 if "too large" in str(e) else 400
        return _resp(code, {"error": str(e)})
    except Exception as e:  # do not leak internals to the caller
        print("ERROR", repr(e))
        return _resp(502, {"error": "analysis failed, try again"})
