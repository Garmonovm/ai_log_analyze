# Incident log analyzer

Analyzes a production log and writes a structured incident report: what happened, why it likely happened, and which
database-related signals support that. It runs offline: no AI, network or token is needed.

## Run
Requires Python 3.8 or later. There is nothing to install.

```bash
python3 local_analyze.py                          # it_task_log.log -> report_local.md, report_local.json
python3 local_analyze.py other.log -o out.md      # another log -> out.md, out.json
python3 local_analyze.py app.log db.log.gz        # several logs, merged by time
```

A sample result is included: [report_local.md](report_local.md). `--help` lists all options.

## Report contents

| Section | What it shows |
|---|---|
| Incident Summary | What likely happened, per incident episode |
| Key Findings | What happened, affected services, severity, cause or symptom, log lines as evidence |
| Probable Cause | Most likely explanation and alternatives, with evidence for and against |
| Impact | Affected services, how the problem spread, requests to re-check |
| Timeline | Key moments in order |
| Ruled Out and Noise | Signals that were set aside |
| Uncertainty | What cannot be determined from the logs |
| Next Steps | What to check in the infrastructure |


## How it works

1. Parses the log: plain text, JSON lines, logfmt, syslog, PostgreSQL, MySQL and nginx formats.
2. Extracts signals: errors, retries, timeouts, connection and lock problems, crashes, disk errors, backlog.
3. Groups signals into incident episodes and compares metrics with their values before the incident.
4. Separates cause from symptoms:

   | Signal | Reported as |
   |---|---|
   | Failure on the database itself (connections, crash, locks, storage) | Probable cause |
   | Application errors when using the database | Symptom: direct database client |
   | Gateway errors and slow upstream calls | Symptom: user-facing |
   | Retries, queues and lag | Symptom: downstream |

5. Ranks probable causes and lists what the log cannot show.

## AI usage

| Tool | Where it was used |
|---|---|
| Claude Code (Claude Sonnet 5.5) | Writing and testing the local analyzer |

### What worked

- Turning the analysis into explicit rules made the report reproducible, with each finding backed by log lines.
- Test logs in other formats exposed assumptions that the sample log did not.

### What did not work, and what was changed

| Problem | Change |
|---|---|
| The first local draft missed `ord-51108`: payment authorized, order never confirmed | Added a check for requests that are missing their normal final step |
| The first local draft listed client lock errors as a cause | Reported as symptoms when the database logged the lock |
| Unexpected values in a log could crash the local draft | Added input checks and tests with malformed lines |

### How the AI output was checked

- Findings were compared with the raw log lines.
- `python3 local_analyze.py --selftest` runs the built-in checks on sample logs in several formats.

## Supported logs and known limitations

The analyzer is not tied to the sample log or its service names, but it does not handle every log.

**Works:** one record per line, such as `timestamp LEVEL service message`, JSON lines, logfmt, syslog, PostgreSQL,
MySQL and nginx formats. Stack traces are attached to their record.

**Does not work:**

| Input | Result |
|---|---|
| CSV | Misread: services can be wrong, with no clear warning |
| Multi-line (pretty-printed) JSON | Rejected |
| Kubernetes (klog), Ruby/Rails and Apache error logs, day-first dates (`02/05/2026`) | Not recognised; rejected if the file has nothing else |

**Limitations:**

- Detection relies on known English message patterns. Other wording is reported as "Other errors and slowness".
- Causes are hypotheses based on patterns and timing, not proof.
- If only the application reports "too many connections", the probable cause does not name the connection limit.
- A single "ready for connections" line can be reported as a database crash or restart.
- Comparing a metric with normal behaviour needs at least three values from outside the incidents.
- At most six episodes are described in detail.
- Timestamps without a time zone are read as UTC.
- Only common password and token formats are masked. Review a report before sharing it.

## Files

| Path | Contents |
|---|---|
| `local_analyze.py` | Local analyzer |
| `it_task_log.log` | Sample log |
| `report_local.md`, `report_local.json` | Sample result |
