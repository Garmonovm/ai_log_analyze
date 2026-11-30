#!/usr/bin/env python3
"""Local incident analyzer for production logs: what happened, why it likely happened, and which
database-related signals support that.

    python3 local_analyze.py                          # analyzes it_task_log.log
    python3 local_analyze.py app.log db.log.gz        # one or more logs, merged by time
    python3 local_analyze.py app.log -o out.md        # writes out.md and out.json
    python3 local_analyze.py --selftest               # built-in checks

Python 3.8+, standard library only. No network, no token, no AI at runtime: the same input always gives
the same report, and every conclusion is traceable to code in this file and to quoted log lines.
AI usage is described in README.md.

Pipeline (one section each below):
    parse -> classify signals -> cluster into episodes -> compare metrics with their own baseline
    -> findings (cause vs symptom) -> hypotheses -> impact / data risk -> uncertainty / next steps -> render
"""
import argparse
import gzip
import json
import os
import re
import statistics
import sys
import tempfile
from collections import Counter, OrderedDict, defaultdict
from datetime import datetime, timedelta

# ============================================================================ knowledge base
# Everything that encodes "what logs usually look like" is here. Algorithms below never name a service.

# Ordered: the first matching pattern wins.
SIGNALS = [(name, re.compile(rx, re.I)) for name, rx in [
    ("corruption", r"corrupt|checksum (?:mismatch|failure|verification failed)|invalid page|could not read block"),
    ("disk", r"no space left|disk (?:is )?full|enospc|could not (?:write|extend|fsync)|disk quota exceeded|"
             r"read-only file system|i/o error on (?:device|disk)|errno:? ?28\b"),
    ("kill_oom", r"oom[-_ ]?kill|out of memory|outofmemory|cannot allocate memory|killed process|sigkill|code=killed|"
                 r"status=9/kill|signal 9\b|exit code:? 137"),
    ("crash", r"crash of another server process|server processes terminated|reinitializ|segmentation fault|segfault|"
              r"signal 11\b|core dumped|terminated abnormally|terminated by signal|\bpanic\b|mysqld got signal|assertion fail"),
    ("lock", r"deadlock|lock wait timeout|lock (?:timeout|contention)|could not obtain lock|waiting for \w*lock|"
             r"still waiting for|due to lock|blocked by (?:process|pid|transaction)|metadata lock"),
    ("conn_limit", r"too many (?:database )?(?:connections|clients)|remaining connection slots|max_user_connections|"
                   r"max_connections (?:reached|exceeded)|connection limit (?:reached|exceeded)"),
    ("client_drop", r"could not (?:receive|send) data (?:from|to) client|unexpected eof on client connection|"
                    r"connection to client lost|aborted connection \d+|reading communication packets"),
    ("pool", r"acquir\w*\s+(?:a\s+)?(?:db\s+|database\s+)?connection|connection acquire|connection is not available|"
             r"pool.{0,30}(?:exhaust|\bfull\b|timed? ?out|timeout)|(?:exhausted|timeout).{0,20}\bpool\b|queuepool limit|"
             r"(?:unable|failed) to (?:get|obtain|acquire) .{0,20}connection"),
    ("replication", r"replication (?:lag|slot|connection)|replica\w* .{0,20}(?:behind|lag|delay)|\bstandby\b|wal receiver|"
                    r"failover|stepdown|stepping down|\belection\b|not (?:primary|master)\b|seconds_behind"),
    ("retry", r"\bretry(?:ing)?\b|\bretried\b|after retry|\bbackoff\b"),
    ("gateway", r"upstream|bad gateway|gateway time-?out|service unavailable|status\W{0,3}50[234]\b"),
    ("backlog", r"backlog|queue (?:depth|drain|lag|is full|full)|queue_age|\blag\b|delayed|deferred|stale|suppressed|"
                r"skipped|\bpending\b|state unknown|unknown state|caught up|consumer lag"),
    ("conn_fail", r"connection (?:reset|refused|closed|lost|terminated|timed ?out|has been closed|aborted|error)|"
                  r"broken pipe|server closed the connection|connect(?:ion)? failed|failed to connect|could ?n[o']t connect|"
                  r"can't connect|lost connection|communications link failure|shut down incorrectly|dial tcp|"
                  r"econn(?:refused|reset)|no route to host|name resolution|(?:database|\bdb\b).{0,20}(?:unavailable|"
                  r"starting up|shutting down)|mongonetworkerror|server selection|while sending to the backend"),
    ("slow_query", r"slow query|query latency|slow statement|long[- ]running (?:query|transaction)|statement timeout|"
                   r"duration: \d+(?:\.\d+)? ms +(?:statement|execute)|query_time|idle in transaction"),
    ("resource", r"too many open files|cpu throttl|memory pressure|high (?:memory|cpu)|gc (?:pause|overhead)|\bevict|"
                 r"throttl|quota exceeded|rate limit"),
    ("auth", r"authentication failed|access denied|permission denied|certificate (?:has )?expired|unauthorized|"
             r"invalid credentials"),
    ("restart", r"scheduled restart|restart counter|back-?off restarting|crashloopbackoff|restarting (?:container|service|server)|"
                r"database system (?:is starting up|was interrupted|is ready|is shut down|is shutting down)|redo (?:starts|done)|"
                r"ready to accept connections|ready for connections|(?:smart|fast|immediate) shutdown|"
                r"start(?:ing|ed) \S+(?: \d+)? database server|shutdown (?:request|complete)"),
    ("timeout", r"timed? ?out|timeout|deadline exceeded"),
    ("slow", r"latency|\bslow\b|degraded"),
]]
STRICT_RESTART = re.compile(r"scheduled restart|restart counter|restarting|crashloopbackoff", re.I)
# Signals that matter even when the line is logged at INFO/LOG level.
ALWAYS_ANOMALY = {"corruption", "disk", "kill_oom", "crash", "lock", "conn_limit", "client_drop", "restart"}
HARD = {"corruption", "disk", "kill_oom", "crash"}

GROUP_OF = {"corruption": "storage", "disk": "storage", "kill_oom": "crash", "crash": "crash", "restart": "crash",
            "lock": "lock", "conn_limit": "saturation", "replication": "replication", "client_drop": "client_drop",
            "pool": "db_access", "slow_query": "db_access", "gateway": "edge", "retry": "backlog", "backlog": "backlog",
            "resource": "resource", "auth": "auth"}
# Groups that can by themselves point at the failing component, in order of precedence.
ORIGIN_GROUPS = ["storage", "crash", "lock", "saturation", "replication", "resource", "auth"]
GROUP_ORDER = ORIGIN_GROUPS + ["client_drop", "db_access", "edge", "backlog", "connectivity", "other"]

DATASTORE_NAME = re.compile(r"postgres|(?:^|[-_.])pg(?:$|[-_.])|mysql|mariadb|mongo|cassandra|oracle|mssql|sqlserver|redis|"
                            r"database|(?:^|[-_.])db(?:$|[-_.\d])|etcd|cockroach|clickhouse|elasticsearch|memcache", re.I)
EDGE_NAME = re.compile(r"gateway|ingress|nginx|haproxy|envoy|proxy|(?:^|[-_])(?:lb|edge|web)(?:$|[-_])|http-access", re.I)
DB_MENTION = re.compile(r"\bdb\b|db_|database|\bpq:|jdbc|\bsql|psql|hikari|postgres|mysql|mongo|sqlalchemy|connection pool|"
                        r"pool_in_use|query|:5432\b|:3306\b|:27017\b|server closed the connection unexpectedly|"
                        r"acquir\w* connection", re.I)
ENGINES = [("PostgreSQL", r"postgres|\bpq:|psql"), ("MySQL", r"mysql|mariadb|innodb"), ("MongoDB", r"mongo"),
           ("Oracle", r"\bora-\d"), ("SQL Server", r"sqlserver|mssql"), ("Redis", r"redis")]
SUCCESS = re.compile(r"(?:state|status)[=:]\s*\"?(?:confirmed|completed|complete|success|succeeded|sent|committed|ok)\b|"
                     r"\bsucceeded\b|\bauthorized\b|\bcompleted successfully\b|\"status\":\s*2\d\d", re.I)
RECOVERED_AFTER_RETRY = re.compile(r"succeeded after retry|success after retry|after \d+ retr", re.I)
FAILURE_HINT = re.compile(r"fail|unknown|suppressed|skipped|interrupted|aborted|rolled back|not persisted", re.I)
READY = re.compile(r"ready to accept connections|ready for connections|database system is ready|waiting for connections|"
                   r"\bis ready\b|started \S+(?: \d+)? database server", re.I)
LOWER_IS_WORSE = re.compile(r"per_s|rps$|tps$|qps$|throughput|success_rate|hit_rate|idle|free|available", re.I)
ZERO_BASE_OK = re.compile(r"waiting|queue|pending|error|retr|lag|blocked|backlog", re.I)
METRIC_SKIP = re.compile(r"(?:^|[_.])(?:id|pid|port|status|code|attempts?|items|qty|amount\w*|total\w*|sampled\w*|expired\w*|"
                         r"restart\w*|version|line|thread|routes|upstreams|timeout_ms|backoff_ms|retry_in_ms|max\w*|limit\w*|"
                         r"year|bytes|uid|gid)$|^(?:max|limit)_", re.I)
CORRELATION_KEYS = ["request_id", "req_id", "requestid", "trace_id", "traceid", "correlation_id", "x_request_id"]
ENTITY_SKIP = re.compile(r"^(?:user|span|parent|trace|request|req|correlation|thread|process|container|session|x_request)_?id$|pid$", re.I)
MAX_EPISODES = 6
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}

# ============================================================================ parsing

LEVELS = {"TRACE": "DEBUG", "DEBUG": "DEBUG", "DBG": "DEBUG", "INFO": "INFO", "INF": "INFO", "LOG": "INFO", "NOTICE": "INFO",
          "NOTE": "INFO", "SYSTEM": "INFO", "WARN": "WARN", "WARNING": "WARN", "WRN": "WARN", "ERROR": "ERROR", "ERR": "ERROR",
          "SEVERE": "ERROR", "FATAL": "FATAL", "CRITICAL": "FATAL", "CRIT": "FATAL", "PANIC": "FATAL", "ALERT": "FATAL",
          "EMERG": "FATAL"}
NOT_A_SERVICE = {"a", "an", "the", "connection", "connections", "error", "errors", "failed", "failure", "timeout", "query",
                 "request", "retrying", "retry", "database", "could", "cannot", "unable", "user", "server", "client", "pq",
                 "java", "org", "com", "at", "caused", "by", "detail", "statement", "hint", "context", "starting", "started",
                 "upstream", "slow", "deadlock", "out", "no", "too", "unexpected", "all", "terminating", "received", "ready",
                 "checkpoint", "redo", "invalid", "queue", "job", "worker", "process", "service", "http", "https"}
BIG_LINE = 20000
KV_RE = re.compile(r'(?<![\w.])([A-Za-z_@][\w.\-]*)=("(?:[^"\\]|\\.)*"|\S+)')
TS_FULL = re.compile(r"(\d{4})[-/](\d\d)[-/](\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,](\d+))?(?:\s?(Z\b|UTC\b|GMT\b|[+-]\d\d:?\d\d))?")
TS_SYSLOG = re.compile(r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)(?:\.\d+)?")
TS_EPOCH = re.compile(r"(1\d{9}(?:\.\d+)?|1\d{12})(?=\s)")
ACCESS_RE = re.compile(r'^(\S+) \S+ \S+ \[(\d\d)/(\w{3})/(\d{4}):(\d\d):(\d\d):(\d\d)(?: ([+-]\d{4}))?\] '
                       r'"([A-Z]+) (\S+)[^"]*" (\d{3}) (\S+)(.*)$')
CONTINUATION = re.compile(r"^(?:\s+\S|(?:at\s+[\w.$<>/]+\(|Caused by:|Traceback \(|\.\.\. \d+ more|DETAIL:|STATEMENT:|HINT:|"
                          r"CONTEXT:|[\w.]*(?:Error|Exception)\b))")
FRAME = re.compile(r"^\s*(?:at\s+[\w.$<>/]+\(.*\)|Caused by:.*|\.\.\. \d+ more)\s*$")
SECRET_RE = re.compile(r"""((?:password|passwd|pwd|secret|token|api_?key|access_?key)["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&"'}]+)""", re.I)
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


class Rec:
    __slots__ = ("line", "source", "ts", "level", "service", "head", "detail", "kv", "raw", "extra", "cat", "noise", "episode")

    def __init__(self, line, source, ts, level, service, head, detail, kv, raw):
        self.line, self.source, self.ts, self.level, self.service = line, source, ts, level, service
        self.head, self.detail, self.kv, self.raw = head, detail, kv, raw
        self.extra, self.cat, self.noise, self.episode = [], None, False, None

    @property
    def text(self):
        return " ".join([self.head, self.detail, self.raw] + self.extra)


def redact(line):
    """Reports get shared, so credentials are masked before anything is stored or quoted."""
    quoted = line.lstrip().startswith("{")

    def mask(m):
        v = m.group(2)
        return m.group(1) + (v[0] + "***" + v[0] if v[:1] in "\"'" else ('"***"' if quoted else "***"))
    line = SECRET_RE.sub(mask, line)
    line = re.sub(r"(Bearer\s+)[A-Za-z0-9._~+/=\-]{8,}", r"\1***", line)
    return re.sub(r"(://)[^/\s:@\"]+:[^/\s@\"]+@", r"\1***@", line)


def _offset(tz):
    if not tz or tz[0] not in "+-":
        return timedelta(0)
    digits = tz[1:].replace(":", "")
    delta = timedelta(hours=int(digits[:2]), minutes=int(digits[2:] or 0))
    return delta if tz[0] == "+" else -delta


def match_ts(s):
    """Return (naive UTC datetime, end offset, kind) for a timestamp at the start of s, else None."""
    pos = 1 if s.startswith("[") else 0
    try:
        m = TS_FULL.match(s, pos)
        if m:
            y, mo, d, h, mi, se = (int(x) for x in m.groups()[:6])
            us = int((m.group(7) or "0")[:6].ljust(6, "0"))
            ts, kind = datetime(y, mo, d, h, mi, se, us) - _offset(m.group(8)), "iso"
        else:
            m = TS_SYSLOG.match(s, pos)
            if m:  # syslog has no year; a fixed leap year keeps the output deterministic
                ts = datetime(2000, MONTHS[m.group(1)], int(m.group(2)), *(int(x) for x in m.groups()[2:5]))
                kind = "syslog"
            else:
                m = TS_EPOCH.match(s, pos)
                if not m:
                    return None
                v = float(m.group(1))
                ts, kind = datetime(1970, 1, 1) + timedelta(seconds=v / 1000 if v > 1e11 else v), "epoch"
    except (ValueError, OverflowError):
        return None
    end = m.end()
    if pos and s[end:end + 1] == "]":
        end += 1
    return ts, end, kind


def value_ts(v):
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        if not 0 < v < 1e14:  # also rejects NaN and infinity
            return None
        v = "%.3f " % v if v < 1e11 else "%d " % v
    m = match_ts(str(v)) if v is not None else None
    return m[0] if m else None


def parse_kv(s):
    out = {}
    for k, v in KV_RE.findall(s):
        out[k] = v[1:-1] if len(v) > 1 and v[0] == v[-1] == '"' else v.rstrip(",;")
    return out


def infer_level(text, kv):
    if re.match(r"5\d\d$", str(kv.get("status", ""))):
        return "ERROR"
    if re.search(r"\b(?:fatal|panic)\b", text, re.I):
        return "FATAL"
    if re.search(r"\b(?:error|failed|failure|refused|exception|killed|segfault|crash)\w*", text, re.I):
        return "ERROR"
    if re.search(r"\b(?:warn\w*|timed? ?out|timeout|slow|retry\w*|deadlock|exceeded|unavailable)\b", text, re.I):
        return "WARN"
    return "INFO"


def service_token(tok):
    m = re.match(r"^\[?([A-Za-z][\w.\-/]{1,60}?)\]?(\[\d+\])?(:?)$", tok)
    if not m or m.group(1).lower() in NOT_A_SERVICE or m.group(1).upper() in LEVELS:
        return None
    name = m.group(1)
    marked = tok.startswith("[") or m.group(2) or m.group(3) or re.search(r"[-_./]", name)
    return name if marked or name.islower() else None


def parse_body(body, kind):
    """Split the text after a timestamp into level, service and message."""
    level = service = None
    pid_seen = False
    rest = body.strip()
    for _ in range(6):
        m = re.match(r"(\S+)\s*", rest)
        if not m or "=" in m.group(1):
            break
        tok = m.group(1)
        core = tok.strip("[]():<>|").upper()
        if level is None and core in LEVELS and (tok.isupper() or tok[0] in "[<" or tok.endswith(":")):
            level = LEVELS[core]
        elif re.match(r"^(?:\[\d+(?:-\d+)?\]:?|\d+|\d+#\d+:|\*\d+|\S+@\S+|-+|\||stdout|stderr|[FP])$", tok):
            pid_seen = pid_seen or tok.startswith("[") or "#" in tok
            if "#" in tok:
                service = service or "nginx"
        elif tok.startswith("[") and rest[m.end():].split(" ", 1)[0] in LEVELS:
            pass  # "[thread] LEVEL message"
        elif (re.match(r"[\w$]+(?:\.[\w$]+){2,}\s+-\s", rest) or
              (tok.startswith("[") and re.match(r"[\w$]+(?:\.[\w$]+){2,}\s+-\s", rest[m.end():]))):
            break  # "[thread] com.example.Class - message": neither token names a service
        elif service is None and service_token(tok):
            service = service_token(tok)
        elif kind == "syslog" and re.match(r"^[\w.\-/]+(?:\[\d+\])?:$", tok):
            service = re.sub(r"(?:\[\d+\])?:$", "", tok)  # "host process[pid]:" -> process
        else:
            break
        rest = rest[m.end():]
    if re.search(r"\[MY-\d+\]", body):
        service = "mysql"
    elif service is None and pid_seen and level:
        service = "postgresql"
    return level, service, rest


def first_key(d, names):
    for n in names:
        if n in d and d[n] not in (None, ""):
            return n
    return None


def flatten(obj, prefix="", out=None, depth=0):
    out = OrderedDict() if out is None else out
    for k, v in obj.items():
        key = prefix + str(k)
        if isinstance(v, dict) and depth < 3:
            flatten(v, key + ".", out, depth + 1)
        else:
            out[key] = v if isinstance(v, (str, int, float, bool)) or v is None else json.dumps(v)
    return out


def parse_json_line(n, source, line, default_service):
    try:
        obj = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    d = flatten(obj)
    tk = first_key(d, ["ts", "time", "timestamp", "@timestamp", "t.$date", "datetime", "eventTime", "date", "asctime", "t"])
    lk = first_key(d, ["level", "severity", "log.level", "levelname", "lvl", "loglevel", "s"])
    sk = first_key(d, ["service", "service.name", "svc", "app", "application", "component", "kubernetes.container_name",
                       "container_name", "container", "logger", "source", "name", "host", "hostname"])
    mk = first_key(d, ["msg", "message", "log", "event", "body", "text"])
    mongo = "t.$date" in d and "s" in d
    msg = str(d[mk]).strip() if mk else ""
    ts = value_ts(d[tk]) if tk else None
    if mk == "log" and match_ts(msg):  # container runtime wrapper around a normal text line
        inner = parse_line(n, source, msg, str(d[sk]) if sk else default_service)
        if inner:
            return inner
    service = "mongodb" if mongo else (str(d[sk]) if sk else default_service)
    kv = OrderedDict()
    for k, v in d.items():
        if k not in (tk, lk, sk, mk) and v is not None:
            sv = str(v).lower() if isinstance(v, bool) else str(v)
            kv[k] = sv
            kv.setdefault(k.rsplit(".", 1)[-1], sv)
    level = None
    if lk:
        raw = str(d[lk]).upper()
        level = LEVELS.get(raw) or {"I": "INFO", "W": "WARN", "E": "ERROR", "F": "FATAL"}.get(raw)
        if level is None and raw.isdigit() and len(raw) <= 4:  # bunyan / pino numeric levels
            num = int(raw)
            level = "FATAL" if num >= 60 else "ERROR" if num >= 50 else "WARN" if num >= 40 else "INFO"
    detail = " ".join(str(kv[k]) for k in ("error", "reason", "err", "exception", "error.message") if k in kv)
    level = level or infer_level(msg + " " + detail, kv)
    return Rec(n, source, ts, level, service, msg, detail, kv, line)


def parse_line(n, source, line, default_service):
    """Parse one line into a Rec, or None when it is not a recognisable record."""
    s = line.strip()
    if not s:
        return None
    if s.startswith("{"):
        return parse_json_line(n, source, s, default_service)
    prefix = re.match(r"^([\w.\-]+)\s+\|\s+(.*)$", s)  # docker compose "service | line"
    if prefix:
        inner = parse_line(n, source, prefix.group(2), prefix.group(1))
        if inner:
            inner.raw = s
        return inner
    a = ACCESS_RE.match(s)
    if a:
        client, d, mon, y, h, mi, se, tz, method, path, status, size, tail = a.groups()
        try:
            ts = datetime(int(y), MONTHS[mon], int(d), int(h), int(mi), int(se)) - _offset(tz)
        except (KeyError, ValueError):
            return None
        kv = parse_kv(tail)
        kv.update(client=client, method=method, path=path, status=status)
        level = "ERROR" if status >= "500" else "INFO"
        head = "upstream error" if status in ("502", "503", "504") else "request"
        return Rec(n, source, ts, level, default_service, head, "", kv, s)
    t = match_ts(s)
    if t:
        ts, end, kind = t
        body = s[end:].lstrip(" \t-|:,")
        level, service, rest = parse_body(body, kind)
    else:
        kv = parse_kv(s)
        tk = first_key(kv, ["ts", "time", "timestamp", "t"])
        lk = first_key(kv, ["level", "lvl", "severity"])
        if tk and value_ts(kv[tk]):
            ts, rest, level, service = value_ts(kv[tk]), s, None, None
        elif lk and kv[lk].upper() in LEVELS:
            ts, rest, level, service = None, s, None, None
        else:
            level, service, rest = parse_body(s, "none")
            if level is None:
                return None
            ts = None
    kv = parse_kv(rest)
    lk = first_key(kv, ["level", "lvl", "severity"])
    if level is None and lk:
        level = LEVELS.get(kv[lk].upper())
    sk = first_key(kv, ["service", "svc", "app", "component"])
    if sk and (service is None or re.match(r"^\s*(?:ts|time|timestamp|level)=", rest)):
        service = kv[sk]
    mk = first_key(kv, ["msg", "message"])
    head = kv[mk] if mk else " ".join(KV_RE.sub(" ", rest).split())
    detail = " ".join(kv[k] for k in ("error", "reason", "err", "exception") if k in kv)
    return Rec(n, source, ts, level or infer_level(rest, kv), service or default_service, head, detail, kv, s)


def read_lines(path):
    if not os.path.exists(path):
        raise ValueError("log file not found: %s" % path)
    if os.path.isdir(path):
        raise ValueError("expected a log file, got a directory: %s" % path)
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rb") as fh:
            if b"\x00" in fh.read(4096):
                raise ValueError("%s looks like a binary or UTF-16 file; provide a UTF-8 text log" % path)
            fh.seek(0)
            for raw in fh:
                yield raw.decode("utf-8-sig", errors="replace").rstrip("\r\n")[:BIG_LINE]
    except (OSError, EOFError) as e:
        raise ValueError("cannot read %s: %s" % (path, e))


def parse_sources(sources):
    """sources: list of (name, iterable of lines). Returns (records sorted by time, parse statistics)."""
    records, bad, total, cont = [], [], 0, 0
    kinds = Counter()
    for name, lines in sources:
        default = re.sub(r"(?:\.(?:log|txt|json|jsonl|gz|out|err))+$", "", os.path.basename(name), flags=re.I) or "unknown"
        mine, last, last_by_service = [], None, {}
        for n, line in enumerate(lines, 1):
            total += 1
            if not line.strip():
                continue
            line = redact(line)
            rec = parse_line(n, name, line, default)
            if rec is not None and FRAME.match(rec.head):  # timestamped stack frame
                parent = last_by_service.get(rec.service)
                if parent:
                    parent.extra.append(rec.head)
                    cont += 1
                    continue
            if rec is None:
                if last is not None and CONTINUATION.match(line):
                    if len(last.extra) < 60:
                        last.extra.append(line.strip())
                    cont += 1
                else:
                    bad.append("%s:%d" % (os.path.basename(name), n))
                continue
            last = last_by_service[rec.service] = rec
            if "syslog" in kinds or TS_SYSLOG.match(line):
                kinds["syslog"] += 1
            mine.append(rec)
        previous = next((r.ts for r in mine if r.ts), None)
        for r in mine:  # lines without their own time inherit the previous one
            if r.ts is None:
                r.ts = previous
            previous = r.ts
        records.extend(mine)
    if not records:
        raise ValueError("no log records recognised (%d lines read). Supported: JSON lines, logfmt, "
                         "'timestamp LEVEL service message', syslog, PostgreSQL/MySQL/nginx formats" % total)
    synthetic = all(r.ts is None for r in records)
    untimed = [r for r in records if r.ts is None]
    start = min((r.ts for r in records if r.ts), default=datetime(2000, 1, 1))
    for i, r in enumerate(untimed):
        r.ts = start + timedelta(seconds=i) if synthetic else start
    disorder = sum(1 for a, b in zip(records, records[1:]) if a.source == b.source and b.ts < a.ts)
    records.sort(key=lambda r: r.ts)  # stable: file order is kept for equal timestamps
    return records, {"lines": total, "records": len(records), "continuation_lines": cont, "unparsed": len(bad),
                     "unparsed_examples": bad[:5], "out_of_order": disorder, "synthetic_time": synthetic,
                     "no_year": bool(kinds.get("syslog"))}


# ============================================================================ small helpers

def number(v):
    m = re.match(r"^-?\d+(?:\.\d+)?(?=(?:ms|s|%|MB|GB)?$)", str(v))
    return float(m.group(0)) if m and len(m.group(0)) <= 18 else None


def num(rec, key):
    return number(rec.kv.get(key, ""))


def g(x):
    if abs(x - round(x)) < 1e-9 or abs(x) >= 100:
        return "%.0f" % x
    return ("%.1f" if abs(x) >= 10 else "%.2f") % x


def uniq(items):
    return list(OrderedDict.fromkeys(items))


def join(items, limit=6):
    items = list(items)
    if len(items) > limit:
        items = items[:limit] + ["%d more" % (len(items) - limit)]
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1] if items else "none"


def plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def dur(seconds):
    seconds = int(round(seconds))
    if seconds < 120:
        return "%ds" % seconds
    if seconds < 7200:
        return "%dm%02ds" % divmod(seconds, 60)
    return "%dh%02dm" % (seconds // 3600, seconds % 3600 // 60)


def is_error(r):
    return r.level in ("ERROR", "FATAL")


def status_5xx(r):
    v = num(r, "status")
    return v is not None and 500 <= v < 600


def shorten(msg, width):
    return msg if len(msg) <= width else msg[:width - 1] + "…"


def summarize(r, width=110):
    """Short human description of one record; metric-only lines show their telling values."""
    msg = r.head
    if len(msg.split()) < 2:
        keys = [k for k in r.kv if re.search(r"latency|lag|wait|delay|age_|queue|connections|per_s|status$", k) and "." not in k]
        keys = keys or ([] if msg else list(r.kv)[:3])
        msg = " ".join([msg] * bool(msg) + ["%s=%s" % (k, r.kv[k]) for k in keys[:3]])
    elif msg.endswith((",", ":")):
        msg += " " + " ".join("%s=%s" % kv for kv in list(r.kv.items())[:3])
    if r.detail:
        msg += " (%s)" % r.detail
    return shorten(msg, width)


def template(r, width=90):
    """summarize() with numbers masked, so that repeats of the same message group together."""
    return shorten(re.sub(r"\b[0-9a-f]{8,}\b|\d+", "N", summarize(r, 400)), width)


def top_messages(recs, k=3):
    return "; ".join('%d× "%s"' % (n, m) for m, n in Counter(template(r) for r in recs).most_common(k))


# ============================================================================ analysis

class Analysis:
    def __init__(self, records, stats, sources, gap=120.0):
        self.R, self.stats, self.sources, self.gap = records, stats, sources, gap
        self.services = uniq(r.service for r in records)
        self.multi_day = records[0].ts.date() != records[-1].ts.date()
        self.datastores = {s for s in self.services if DATASTORE_NAME.search(s)}
        server_side = re.compile(r"database system is|ready to accept connections|client connection|data (?:from|to) client", re.I)
        self.datastores |= {r.service for r in records if server_side.search(r.head)}
        self.edges = {s for s in self.services if EDGE_NAME.search(s)} - self.datastores
        self.limits = self._limits()
        self._classify()
        self._mark_noise()
        self.server_locks = any(r.cat == "lock" and r.service in self.datastores for r in records)
        self.omitted = 0
        self._baselines = {}
        self.episodes = self._episodes()
        self.series = self._series()
        self.requests = self._requests()
        self.engine = self._engine()

    # ---------------------------------------------------------------- formatting
    def t(self, ts):
        if self.stats["synthetic_time"]:
            return "record %d" % (int((ts - datetime(2000, 1, 1)).total_seconds()) + 1)
        return ts.strftime("%m-%d %H:%M:%S" if self.multi_day else "%H:%M:%S")

    def quote(self, r, width=230):
        raw = r.raw if len(r.raw) <= width else r.raw[:width - 1] + "…"
        src = os.path.basename(r.source) + ":" if len(self.sources) > 1 else "L"
        return "%s%d %s" % (src, r.line, raw.replace("```", "'''").replace("\t", " "))

    def evidence(self, recs, must=(), k=3):
        """Representative lines: the required ones, the first, the first error per service, the last."""
        picked = [r for r in must if r is not None]
        if recs:
            picked.append(recs[0])
            seen = {r.service for r in picked}
            for r in sorted(recs, key=lambda r: (not is_error(r), r.ts)):
                if r.service not in seen:
                    picked.append(r)
                    seen.add(r.service)
            picked.append(next((r for r in recs if is_error(r)), recs[-1]))
            picked.append(recs[-1])
        picked = uniq(picked)[:k]
        return [self.quote(r) for r in sorted(picked, key=lambda r: r.ts)]

    # ---------------------------------------------------------------- classification
    def _limits(self):
        limits = {}
        for r in self.R:
            for k in r.kv:
                m = re.match(r"^(?:max|limit)_(\w+)$|^(\w+?)_(?:max|limit|capacity)$", k)
                v = num(r, k)
                if m and v:
                    limits[(r.service, m.group(1) or m.group(2))] = v
        return limits

    def capacity(self, r):
        """(ratio, used, limit, label) of the fullest resource visible on this line, or None."""
        found = []
        for (svc, noun), lim in self.limits.items():
            if svc != r.service:
                continue
            for key in ("active_" + noun, "used_" + noun, noun + "_in_use", noun + "_used", "current_" + noun):
                v = num(r, key)
                if v is not None:
                    found.append((v / lim, v, lim, noun))
        for key in r.kv:
            if key.endswith("_in_use"):
                used, idle = num(r, key), num(r, key[:-7] + "_idle")
                if used is not None and idle is not None and used + idle:
                    found.append((used / (used + idle), used, used + idle, key[:-7]))
            elif re.search(r"(?:cpu|mem|memory|disk|heap|storage)\w*(?:pct|percent|usage|used_pct)$", key, re.I):
                v = num(r, key)
                if v is not None and 0 <= v <= 100:
                    found.append((v / 100, v, 100.0, key))
        m = re.search(r"\b(\d+)\s*/\s*(\d+)\s+(connections|clients|slots|threads|workers)", r.head, re.I)
        if m and int(m.group(2)):
            found.append((int(m.group(1)) / int(m.group(2)), float(m.group(1)), float(m.group(2)), m.group(3)))
        return max(found) if found else None

    def signal(self, r):
        is_ds = r.service in self.datastores
        problem = r.level in ("WARN", "ERROR", "FATAL") or status_5xx(r)
        for text in (r.head, " ".join([r.detail, r.raw] + r.extra)):
            for name, rx in SIGNALS:
                if not problem and name not in ALWAYS_ANOMALY:
                    continue
                if name == "restart" and not is_ds and not STRICT_RESTART.search(text):
                    continue
                if rx.search(text):
                    return name
        waiting = max([num(r, k) or 0 for k in r.kv if "waiting" in k] or [0])
        cap = self.capacity(r)
        if is_ds and (waiting > 0 or (cap and cap[0] >= 0.9 and re.search("conn|client", cap[3]))):
            return "conn_limit"
        if not problem:
            return None
        if is_ds and any("connections" in k for k in r.kv):
            return "conn_limit"
        if status_5xx(r):
            return "gateway"
        keys = " ".join(r.kv)
        if re.search(r"db_\w*(?:latency|wait)|query\w*_(?:ms|time)|durationMillis", keys):
            return "slow_query"
        if re.search(r"lag|queue|backlog|pending", keys):
            return "backlog"
        if re.search(r"latency|wait|duration", keys):
            return "slow"
        return "error" if is_error(r) else "warning"

    def _classify(self):
        for r in self.R:
            if r.level != "DEBUG":
                r.cat = self.signal(r)

    def group(self, r):
        if r.cat == "lock" and r.service not in self.datastores and self.server_locks and DB_MENTION.search(r.text):
            return "db_access"
        if r.cat == "conn_limit":
            return "saturation" if r.service in self.datastores else "db_access"
        if r.cat in GROUP_OF:
            return GROUP_OF[r.cat]
        if DB_MENTION.search(r.text):
            return "db_access"
        if r.cat == "slow":
            return "edge" if r.service in self.edges else "backlog"
        return "connectivity" if r.cat == "conn_fail" else "other"

    def _mark_noise(self):
        """A one-off failure of a non-database dependency that the same service recovered from."""
        by_service = defaultdict(list)
        for r in self.R:
            by_service[r.service].append(r)
        for rs in by_service.values():
            counts = Counter(r.cat for r in rs if r.cat)
            for i, r in enumerate(rs):
                if r.cat not in ("conn_fail", "timeout", "error", "warning", "auth") or counts[r.cat] > 2:
                    continue
                if r.service in self.datastores or DB_MENTION.search(r.text) or status_5xx(r):
                    continue
                target = {k: v for k, v in r.kv.items() if k in ("provider", "target", "host", "dependency", "peer")}
                for later in rs[i + 1:i + 6]:
                    if (later.ts - r.ts).total_seconds() > 60:
                        break
                    if (later.level == "INFO" and re.search(r"succeeded|recovered|success", later.head, re.I)
                            and all(later.kv.get(k) == v for k, v in target.items())):
                        r.noise = True
                        break

    # ---------------------------------------------------------------- episodes
    def _episodes(self):
        clusters = []
        for r in self.R:
            if not r.cat or r.noise:
                continue
            if clusters and (r.ts - clusters[-1][-1].ts).total_seconds() <= self.gap:
                clusters[-1].append(r)
            else:
                clusters.append([r])
        episodes = []
        for c in clusters:
            active = [r for r in c if r.cat != "restart"]
            if any(r.cat in HARD for r in c) or (len(active) >= 3 and (len(active) >= 5 or any(map(is_error, c)))):
                episodes.append({"recs": c, "start": c[0].ts, "end": c[-1].ts})
        weight = lambda e: (any(r.cat in HARD for r in e["recs"]), sum(map(is_error, e["recs"])), len(e["recs"]))
        keep = {id(e) for e in sorted(episodes, key=weight, reverse=True)[:MAX_EPISODES]}
        for e in episodes:
            if id(e) not in keep:
                for r in e["recs"]:
                    r.episode = -1  # excluded from baselines, not reported individually
        self.omitted = len(episodes) - len(keep)
        episodes = [e for e in episodes if id(e) in keep]
        for i, e in enumerate(episodes):
            e["n"] = i + 1
            for r in e["recs"]:
                r.episode = i
        for ep in episodes:
            groups = OrderedDict((name, []) for name in GROUP_ORDER)
            for r in ep["recs"]:
                groups[self.group(r)].append(r)
            ep["groups"] = OrderedDict((k, v) for k, v in groups.items() if v)
            self._origin(ep)
        return episodes

    def _origin(self, ep):
        """Pick the group and service most likely to be where the failure started."""
        found = [x for x in ORIGIN_GROUPS if x in ep["groups"]]
        on_ds = [x for x in found if any(r.service in self.datastores for r in ep["groups"][x])]
        # a lone warning-level signal must not outrank a hard failure elsewhere
        chosen = (on_ds or [x for x in found if any(map(is_error, ep["groups"][x]))] or found or [None])[0]
        if chosen:
            recs = ep["groups"][chosen]
            preferred = [r for r in recs if r.service in self.datastores] or recs
            ep["origin_group"], ep["origin"] = chosen, preferred[0].service
        elif "db_access" in ep["groups"]:
            ep["origin_group"], ep["origin"] = "db_unobserved", None
        else:
            first = next((r for r in ep["recs"] if is_error(r)), ep["recs"][0])
            ep["origin_group"], ep["origin"] = self.group(first), first.service

    def episode_of_gap(self, i):
        """Records strictly between episode i and i+1."""
        a, b = self.episodes[i]["end"], self.episodes[i + 1]["start"]
        return [r for r in self.R if a < r.ts < b]

    # ---------------------------------------------------------------- metrics
    def _series(self):
        series = OrderedDict()
        for r in self.R:
            for k in r.kv:
                if METRIC_SKIP.search(k) or "." in k:
                    continue
                v = num(r, k)
                if v is not None:
                    series.setdefault((r.service, k), []).append((r, v))
        return series

    def baseline(self, key):
        """Median and spread before the first episode; falls back to everything outside episodes."""
        if key not in self._baselines:
            self._baselines[key] = self._baseline(key)
        return self._baselines[key]

    def _baseline(self, key):
        data = self.series[key]
        first = self.episodes[0]["start"] if self.episodes else None
        vals = [v for r, v in data if r.episode is None and (first is None or r.ts < first)]
        if len(vals) < 3:
            vals = [v for r, v in data if r.episode is None]
        if len(vals) < 3:
            return None
        med = statistics.median(vals)
        return med, statistics.median([abs(v - med) for v in vals])

    def deviates(self, key, value, base, factor_up=2.0):
        med, mad = base
        if re.search(r"pct|percent", key, re.I) and not LOWER_IS_WORSE.search(key) and value >= 90 > med + 10:
            return True
        if LOWER_IS_WORSE.search(key):
            return med > 0 and value <= 0.7 * med and med - value > 3 * mad
        if med == 0:
            return bool(ZERO_BASE_OK.search(key)) and value >= 1
        return value >= factor_up * med and value - med >= max(3 * mad, 1)

    def deviations(self, ep, services=None, k=4):
        """Metrics whose worst value inside the episode departs from their own baseline."""
        out = []
        for (svc, key) in self.series:
            if services is not None and svc not in services:
                continue
            base = self.baseline((svc, key))
            inside = [(v, r) for r, v in self.series[(svc, key)] if ep["start"] <= r.ts <= ep["end"]]
            if not base or not inside:
                continue
            low = bool(LOWER_IS_WORSE.search(key))
            worst, rec = (min if low else max)(inside, key=lambda p: p[0])
            if self.deviates(key, worst, base):
                med = base[0]
                score = (med - worst) / med * 10 if low else worst / max(med, 1.0)
                out.append({"service": svc, "metric": key, "baseline": med, "worst": worst, "rec": rec, "score": score})
        rank = lambda d: (d["service"] not in self.datastores,
                          not re.search("connection|waiting|per_s|queue|pool|lag|wait", d["metric"]), -d["score"])
        return sorted(out, key=rank)[:k]

    def dev_text(self, devs):
        return "; ".join("%s %s %s → %s" % (d["service"], d["metric"], g(d["baseline"]), g(d["worst"])) for d in devs)

    # ---------------------------------------------------------------- requests and context
    def _requests(self):
        req = OrderedDict()
        for r in self.R:
            k = first_key(r.kv, CORRELATION_KEYS)
            if k:
                req.setdefault(r.kv[k], []).append(r)
        return req

    def _engine(self):
        text = Counter()
        for r in self.R:
            if r.cat or r.service in self.datastores:
                for name, rx in ENGINES:
                    if re.search(rx, r.service + " " + r.text, re.I):
                        # the engine that is actually failing outweighs a healthy cache next to it
                        text[name] += 10 if r.cat else 1
        return text.most_common(1)[0][0] if text else None

    def entry_rate(self, start, end):
        """Incoming requests per minute at the entry point inside [start, end)."""
        n = sum(1 for r in self.R if start <= r.ts < end and "method" in r.kv and r.service in self.edges)
        minutes = (end - start).total_seconds() / 60
        return n / minutes if minutes >= 0.5 else None

    def is_database(self, svc):
        return svc in self.datastores

    # ============================================================ findings
    def finding(self, ep, group, title, kind, severity, recs, what, must=(), evidence=None, services=None):
        return {"episode": ep["n"] if ep else None, "group": group, "title": title, "kind": kind, "severity": severity,
                "services": services if services is not None else uniq(r.service for r in recs), "what_happened": what,
                "evidence": evidence if evidence is not None else self.evidence(recs, must),
                "occurrences": len(recs), "first_seen": self.t(recs[0].ts) if recs else None,
                "last_seen": self.t(recs[-1].ts) if recs else None}

    def findings(self):
        out = []
        for ep in self.episodes:
            user_facing = any(status_5xx(r) for r in ep["recs"])
            for group, recs in ep["groups"].items():
                out.append(self.describe(ep, group, recs, user_facing))
        for i in range(len(self.episodes) - 1):
            f = self.residual(i)
            if f:
                out.append(f)
        if not self.episodes:  # still surface errors that did not form an incident
            errors = [r for r in self.R if r.cat and is_error(r) and not r.noise]
            if errors:
                out.append(self.finding(None, "isolated", "Isolated errors (no incident cluster)", "unclear", "low",
                                        errors, "%s, too sparse to form an incident: %s." % (plural(len(errors), "error"), top_messages(errors))))
        data = self.data_risk()
        if data["unconfirmed"] or data["retried_successes"]:
            recs = data.pop("_recs")
            n_unconfirmed = len(data["unconfirmed"])
            what = "%s (requests or jobs) %s never confirmed" % (
                plural(n_unconfirmed, "item"), "failed or was" if n_unconfirmed == 1 else "failed or were")
            if data["retried_successes"]:
                what += "; %d succeeded only after a retry (check for duplicate side effects)" % len(data["retried_successes"])
            what += ". The logs cannot show whether the database transaction or an external side effect completed."
            examples = [data["unconfirmed"][i]["label"] for i in range(min(3, len(data["unconfirmed"])))]
            if examples:
                what += " Examples: %s (full list under Impact)." % join(examples)
            sev = "high" if data["unconfirmed"] else "medium"
            out.append(self.finding(None, "data_risk", "Possible data inconsistency from interrupted work", "risk", sev, recs, what))
        else:
            data.pop("_recs")
        order = {"probable cause (proximate)": 0, "probable origin": 0, "risk": 1, "contributing / unclear": 2}
        out.sort(key=lambda f: (SEV_RANK[f["severity"]], order.get(f["kind"], 3), f["episode"] or 99))
        for i, f in enumerate(out, 1):
            f["id"] = i
        return out, data

    def describe(self, ep, group, recs, user_facing):
        services = uniq(r.service for r in recs)
        errors = [r for r in recs if is_error(r)]
        origin = ep["origin"]
        is_origin = group == ep["origin_group"]
        db = join([s for s in services if self.is_database(s)] or services, 3)
        sev = "high" if errors else "medium"
        kind = "contributing / unclear"
        must = ()
        span = "between %s and %s" % (self.t(recs[0].ts), self.t(recs[-1].ts))

        if group == "saturation":
            title = "Database connection saturation"
            parts = []
            caps = [(c, r) for r in ep["recs"] if r.service in services for c in [self.capacity(r)] if c]
            if caps:
                (ratio, used, lim, noun), peak = max(caps, key=lambda p: p[0][0])
                parts.append("%s reached %s/%s %s at %s" % (peak.service, g(used), g(lim), noun, self.t(peak.ts)))
                must = (peak,)
                sev = "critical" if ratio >= 0.95 or user_facing else "high"
            else:
                parts.append("%s reported connection-limit pressure %d times %s" % (db, len(recs), span))
                sev = "critical" if user_facing and errors else "high"
            waits = [(num(r, k), r) for r in ep["recs"] for k in r.kv if "waiting" in k and num(r, k)]
            if waits:
                parts.append("up to %s clients were waiting" % g(max(w for w, _ in waits)))
            devs = self.deviations(ep, set(services))
            if devs:
                parts.append("against baseline: " + self.dev_text(devs))
            what = "; ".join(parts) + ". Pressure was visible %s (%s)." % (span, dur((recs[-1].ts - recs[0].ts).total_seconds()))
            if self.throughput_drop(ep):
                what += " Connections rose while throughput fell, which suggests they were held longer rather than doing more work."
            cleared = self.queue_cleared(ep)
            if cleared:
                what += " Waiting clients were back to 0 at %s%s." % (
                    self.t(cleared.ts), "" if "crash" in ep["groups"] else " with no database restart logged")
        elif group == "crash":
            title = "%s crash / forced restart" % db
            hard = [r for r in recs if r.cat in ("crash", "kill_oom")]
            kill = next((r for r in recs if r.cat == "kill_oom"), None)
            crash = next((r for r in recs if r.cat == "crash"), None)
            first = (hard or recs)[0]
            ready = next((r for r in self.R if r.ts >= first.ts and r.service == first.service and READY.search(r.text)), None)
            what = "%s failed at %s: %s." % (first.service, self.t(first.ts), '"%s"' % summarize(first))
            if kill and crash and kill.ts > crash.ts:
                what += ' %s later (%s) a kill/OOM line followed: "%s".' % (
                    dur((kill.ts - crash.ts).total_seconds()), self.t(kill.ts), summarize(kill))
            elif kill and kill is not first:
                what += " Kill/OOM reported at %s." % self.t(kill.ts)
            if ready:
                what += " It was ready again at %s (about %s of disruption)." % (self.t(ready.ts), dur((ready.ts - first.ts).total_seconds()))
            else:
                what += " No ready/recovery message follows in this log."
            gauge = self.last_gauge(first)
            if gauge:
                what += " Last metrics line before the failure (%s): %s." % (
                    self.t(gauge.ts), ", ".join("%s=%s" % (k, v) for k, v in gauge.kv.items() if number(v) is not None))
            must = (first, kill, ready)
            sev = "critical" if hard and (self.is_database(first.service) or user_facing) else "high"
        elif group == "storage":
            title = "Storage failure / corruption on %s" % db
            what = "%s reported storage errors %d times %s: %s." % (db, len(recs), span, top_messages(recs))
            sev = "critical"
        elif group == "lock":
            title = "Lock contention / deadlocks"
            what = "%d lock-related messages from %s %s: %s." % (len(recs), join(services), span, top_messages(recs))
            sev = "critical" if user_facing else "high"
        elif group == "replication":
            title = "Replication lag / failover activity"
            what = "%s: %d replication messages %s: %s." % (join(services), len(recs), span, top_messages(recs))
        elif group == "client_drop":
            title = "Database saw clients disconnect abnormally"
            hosts = uniq(r.kv.get("client") for r in recs if r.kv.get("client"))
            mid = [r for r in recs if re.search(r"open transaction|in transaction", r.text, re.I)]
            what = "%d server-side connection errors on %s %s%s: %s." % (
                len(recs), db, span, " from %s (%s)" % (plural(len(hosts), "client host"), join(hosts)) if hosts else "", top_messages(recs, 4))
            if mid:
                what += " %d dropped a client with a transaction still open, which can keep locks and backends busy." % len(mid)
            what += " Logs do not show whether these started the trouble or are clients giving up."
            must = tuple(mid[:1])
            sev = "high" if mid else "medium"
        elif group == "db_access":
            title = "Applications could not use the database (pool waits, timeouts, failed queries)"
            per = Counter(r.service for r in recs)
            what = "%s from %s %s (%s). Main messages: %s." % (
                plural(len(recs), "database-access warning/error"), join(services), span,
                ", ".join("%s %d" % p for p in per.most_common(6)), top_messages(recs))
            devs = self.deviations(ep, set(services) - self.datastores, 3)
            if devs:
                what += " Against baseline: %s." % self.dev_text(devs)
            kind = "symptom (direct DB client)"
        elif group == "edge":
            bad = [r for r in recs if status_5xx(r)]
            title = "Failed or slow requests at the entry/upstream layer"
            codes = Counter(g(num(r, "status")) for r in bad)
            targets = Counter(r.kv["upstream"] for r in bad if "upstream" in r.kv)
            what = "%d upstream warnings/errors from %s %s" % (len(recs), join(services), span)
            if bad:
                what += "; %s (%s)" % (plural(len(bad), "5xx response"), ", ".join("HTTP %s ×%d" % c for c in sorted(codes.items())))
            if targets:
                what += "; failing upstreams: %s" % ", ".join("%s ×%d" % t for t in targets.most_common())
            what += "."
            kind = "symptom (user-facing)"
        elif group == "backlog":
            retries = [r for r in recs if r.cat == "retry"]
            title = "Retries, backlog, lag and slowness downstream" if retries else "Backlog, lag and slowness downstream"
            what = "%d retries and %s %s from %s: %s." % (
                len(retries), plural(len(recs) - len(retries), "backlog/lag/latency message"), span, join(services), top_messages(recs))
            devs = self.deviations(ep, set(services), 4)
            if devs:
                what += " Against baseline: %s." % self.dev_text(devs)
            reasons = Counter(r.kv["reason"] for r in retries if "reason" in r.kv)
            if reasons:
                what += " Stated retry reasons: %s." % ", ".join('"%s" ×%d' % x for x in reasons.most_common(4))
            sev, kind = "medium", "symptom (downstream)"
        else:
            title = {"resource": "Resource pressure", "auth": "Authentication / permission failures",
                     "connectivity": "Network or dependency connection failures"}.get(group, "Other errors and slowness")
            what = "%s from %s %s: %s." % (plural(len(recs), "message"), join(services), span, top_messages(recs))
            kind = "unclear" if group in ("other", "connectivity") else kind
            sev = sev if errors else "low" if len(recs) < 3 else "medium"

        if is_origin and group in ("storage", "lock", "replication", "resource", "auth"):
            devs = self.deviations(ep, {r.service for r in ep["recs"] if r.service in self.datastores} | set(services))
            if devs:
                what += " Metrics against baseline in this episode: %s." % self.dev_text(devs)
                must = (devs[0]["rec"],)
        if is_origin:
            if group in ORIGIN_GROUPS and any(self.is_database(s) for s in services):
                kind = "probable cause (proximate)"
            elif origin in services:
                kind = "probable origin"
        return self.finding(ep, group, title, kind, sev, recs, what, must)

    def queue_cleared(self, ep):
        """First database metrics line after the pressure on which nobody is waiting any more."""
        last = None
        for r in ep["recs"]:
            if r.service in self.datastores and any("waiting" in k and num(r, k) for k in r.kv):
                last = r
        if last is None:
            return None
        return next((r for r in self.R if r.ts > last.ts and r.service == last.service
                     and any("waiting" in k and num(r, k) == 0 for k in r.kv)), None)

    def throughput_drop(self, ep):
        """(baseline, worst) of a database throughput metric that fell during the episode."""
        for d in self.deviations(ep, self.datastores, 10):
            if re.search(r"per_s|rps|tps|qps|throughput", d["metric"]):
                return d["baseline"], d["worst"]
        return None

    def last_gauge(self, rec):
        before = [r for r in self.R if r.service == rec.service and r.ts < rec.ts and not r.cat
                  and sum(1 for k in r.kv if re.search("connections|clients|per_s|memory|usage", k)) >= 2]
        return before[-1] if before else None

    def residual_metrics(self, i):
        """Metrics still away from baseline in the quiet period after episode i."""
        window = {id(r) for r in self.episode_of_gap(i)}
        out = []
        for key, data in self.series.items():
            base = self.baseline(key)
            vals = [v for r, v in data if id(r) in window]
            if not base or len(vals) < 3 or LOWER_IS_WORSE.search(key[1]):
                continue
            med = statistics.median(vals)
            if self.deviates(key[1], med, base, 1.5):
                out.append({"service": key[0], "metric": key[1], "baseline": base[0], "worst": med,
                            "rec": next(r for r, _ in data if id(r) in window), "score": med / max(base[0], 1.0)})
        return sorted(out, key=lambda d: (d["service"] not in self.datastores, -d["score"]))

    def residual(self, i):
        devs = self.residual_metrics(i)
        db_related = [d for d in devs if d["service"] in self.datastores or re.search("db|connection|pool|query", d["metric"])]
        if not db_related:
            return None
        a, b = self.episodes[i], self.episodes[i + 1]
        window = self.episode_of_gap(i)
        warn = [r for r in window if r.cat and not r.noise]
        shown = uniq([d["service"] + "/" + d["metric"] for d in db_related + devs])[:5]
        devs = [d for d in db_related + devs if d["service"] + "/" + d["metric"] in shown]
        devs = list(OrderedDict((d["service"] + "/" + d["metric"], d) for d in devs).values())
        what = ("Between episode %d and %d (%s) the system did not return to its starting level. Typical values then vs "
                "baseline: %s. %s occurred in that window." % (
                    a["n"], b["n"], dur((b["start"] - a["end"]).total_seconds()), self.dev_text(devs), plural(len(warn), "isolated warning")))
        recs = sorted(uniq([d["rec"] for d in devs] + warn), key=lambda r: r.ts)
        f = self.finding(None, "residual", "Degradation persisted between episodes", "contributing / unclear", "medium",
                         recs, what, tuple(d["rec"] for d in devs[:2]))
        f["episode"] = None
        return f

    # ============================================================ data risk
    def final_step(self, r):
        v = r.kv.get("state", "")
        if r.service not in self.edges and re.match(r"(?:confirmed|completed?|committed|success|succeeded|done|paid)$", v, re.I):
            return r.service, v
        return None

    def expected_steps(self):
        """(service, state) pairs that nearly every healthy request logs before the first episode."""
        if not self.episodes:
            return {}
        normal = [rs for rs in self.requests.values()
                  if rs[-1].ts < self.episodes[0]["start"] and not any(r.cat for r in rs)]
        seen = Counter(s for rs in normal for s in uniq(filter(None, map(self.final_step, rs))))
        involved = Counter(s for rs in normal for s in {r.service for r in rs})
        return {s: n / involved[s[0]] for s, n in seen.items() if involved[s[0]] >= 5 and n >= 0.9 * involved[s[0]]}

    def data_risk(self):
        unconfirmed, retried, evid = [], [], []

        def label(recs):
            ids = OrderedDict()
            for r in recs:
                for k, v in r.kv.items():
                    if (k.lower().endswith("_id") and not ENTITY_SKIP.match(k) and "." not in k) and v not in ids.get(k, []):
                        ids.setdefault(k, []).append(v)
            return ids

        expected = self.expected_steps()
        for rid, recs in self.requests.items():
            for r in recs:
                if RECOVERED_AFTER_RETRY.search(r.text):
                    retried.append({"label": self.entity_label(label(recs), rid), "time": self.t(r.ts), "line": self.quote(r, 160)})
                    break
            failed = [r for r in recs if r.episode is not None and (is_error(r) or status_5xx(r) or
                      (r.cat and FAILURE_HINT.search(r.head)))]
            if not failed:
                hit = [r for r in recs if r.episode is not None and r.cat]
                done = {self.final_step(r) for r in recs}
                for step, share in expected.items():
                    if (hit and step not in done and any(r.service == step[0] for r in recs)
                            and (self.R[-1].ts - recs[-1].ts).total_seconds() > 30):
                        ids = label(recs)
                        unconfirmed.append({
                            "request": rid, "ids": ids, "label": self.entity_label(ids, rid), "time": self.t(hit[0].ts),
                            "last_state": "no error, but %s never logged state=%s (%.0f%% of normal requests do); last line: %s: %s" % (
                                step[0], step[1], 100 * share, recs[-1].service, summarize(recs[-1], 60))})
                        evid.append(hit[0])
                        break
                continue
            last = failed[-1]
            if any(r.ts > failed[0].ts and r.service not in self.edges and SUCCESS.search(r.raw) and not r.cat for r in recs):
                continue
            ids = label(recs)
            unconfirmed.append({"request": rid, "ids": ids, "label": self.entity_label(ids, rid),
                                "last_state": "%s: %s" % (last.service, summarize(last, 90)), "time": self.t(failed[0].ts)})
            evid.append(failed[0])
        jobs = OrderedDict()
        for r in self.R:
            k = first_key(r.kv, ["job_id", "task_id", "message_id", "event_id"])
            if k and not first_key(r.kv, CORRELATION_KEYS):
                jobs.setdefault(r.kv[k], []).append(r)
        for jid, recs in jobs.items():
            tries = [r for r in recs if r.cat == "retry" or (r.cat and is_error(r))]
            if tries and not any(r.ts >= tries[-1].ts and r is not tries[-1] and SUCCESS.search(r.raw) and not r.cat for r in recs):
                unconfirmed.append({"request": jid, "ids": label(recs), "label": jid,
                                    "last_state": "%s: %s" % (tries[-1].service, summarize(tries[-1], 90)), "time": self.t(tries[0].ts)})
                evid.append(tries[-1])
        for r in self.R:  # retried successes logged without a request id
            if RECOVERED_AFTER_RETRY.search(r.text) and not first_key(r.kv, CORRELATION_KEYS):
                retried.append({"label": self.entity_label(label([r]), "line %d" % r.line), "time": self.t(r.ts), "line": self.quote(r, 160)})
        if retried:
            evid += [r for r in self.R if RECOVERED_AFTER_RETRY.search(r.text)][:1]
        return {"unconfirmed": unconfirmed, "retried_successes": retried, "_recs": sorted(evid, key=lambda r: r.ts)}

    @staticmethod
    def entity_label(ids, rid):
        vals = [v for vs in ids.values() for v in vs if v != rid]
        return "%s (%s)" % (rid, ", ".join(vals[:4])) if vals else str(rid)

    # ============================================================ hypotheses
    def hypotheses(self):
        out = []
        for i, ep in enumerate(self.episodes):
            for h in self.hypotheses_for(i, ep):
                h["episode"] = ep["n"]
                out.append(h)
        first = [next(h for h in out if h["episode"] == e["n"]) for e in self.episodes]
        for n, h in enumerate(first + [h for h in out if h not in first], 1):
            h["id"] = n
        return out

    def hypotheses_for(self, i, ep):
        groups, og = ep["groups"], ep["origin_group"]
        db = ep["origin"] or "the database tier"

        def H(likelihood, statement, plus, minus, verify):
            return {"likelihood": likelihood, "statement": statement, "evidence_for": [x for x in plus if x],
                    "evidence_against_or_missing": [x for x in minus if x], "how_to_verify": verify}

        retries = [r for r in ep["recs"] if r.cat == "retry"]
        drops = groups.get("client_drop", [])
        locks = [r for r in ep["recs"] if r.cat == "lock"]
        slow_server = [r for r in ep["recs"] if r.cat == "slow_query" and r.service in self.datastores]
        first_ds = next((r for r in ep["recs"] if r.service in self.datastores), None)
        first_client = next((r for r in ep["recs"] if r.service not in self.datastores and r.service != ep["origin"]), None)
        out = []

        if og == "saturation":
            drop = self.throughput_drop(ep)
            mid = [r for r in drops if re.search("open transaction|in transaction", r.text, re.I)]
            out.append(H("likely" if drop or slow_server else "possible",
                         "Connections on %s were held longer than normal (slow statements, blocking or long/idle transactions) "
                         "until the connection limit was reached and clients queued." % db,
                         [self.headline(ep),
                          drop and "database throughput fell from %s to %s while connections were high" % (g(drop[0]), g(drop[1])),
                          mid and "%d clients disconnected with a transaction still open" % len(mid),
                          slow_server and "%d slow-statement messages on the server" % len(slow_server)],
                         [not locks and "no lock or deadlock messages", not slow_server and "no server-side slow-statement lines"],
                         "pg_stat_activity / processlist history, lock waits and transaction age for the window."
                         ))
            before = self.entry_rate(ep["start"] - timedelta(seconds=max(60, (ep["start"] - self.R[0].ts).total_seconds())), ep["start"])
            during = self.entry_rate(ep["start"], ep["end"])
            surge = before and during and during >= 1.5 * before
            first_retry = retries[0] if retries else None
            out.append(H("possible" if surge else "unlikely",
                         "Demand exceeded connection capacity (traffic surge, retry storm or oversized client pools).",
                         [surge and "entry request rate rose from %.1f to %.1f per minute" % (before, during),
                          retries and "%d retries added load during the episode" % len(retries)],
                         [before and during and not surge and "entry request rate did not rise (%.1f → %.1f per minute)" % (before, during),
                          drop and "throughput fell instead of rising",
                          first_retry and first_ds and first_retry.ts > first_ds.ts and "retries began after the database was already under pressure (amplifier, not trigger)"],
                         "Compare request rate, deploys and pool-size settings across all application instances."))
            if drops or any(r.cat == "conn_fail" for r in ep["recs"]):
                out.append(H("possible", "Network instability between application hosts and the database stalled sessions.",
                             [drops and "%d resets/timeouts/broken pipes seen by the database" % len(drops)],
                             [first_client and drops and first_client.ts < drops[0].ts and "client pool warnings started before the first disconnect",
                              "no network-layer logs in the input"],
                             "TCP retransmits, conntrack/NAT limits and load-balancer idle timeouts on the path."))
        elif og == "crash":
            kill = next((r for r in ep["recs"] if r.cat == "kill_oom"), None)
            crash = next((r for r in ep["recs"] if r.cat == "crash"), None)
            oom = any(re.search(r"out of memory|oom", r.text, re.I) for r in ep["recs"])
            after = kill and crash and kill.ts > crash.ts
            out.append(H("likely", "%s stopped abruptly (process crash or forced kill); every open session was lost and clients "
                         "failed until it came back." % db,
                         [crash and "crash message at %s" % self.t(crash.ts), kill and "kill/OOM message at %s" % self.t(kill.ts),
                          "client errors follow in the same episode"],
                         ["the line that explains why the process died is not present"],
                         "OS journal and database log with full severity for the minutes before the failure."))
            out.append(H("likely" if oom else "possible",
                         "Trigger A: external kill by the kernel OOM killer, a cgroup memory limit, a watchdog or an operator.",
                         [oom and "out-of-memory text in the log", kill and "SIGKILL / signal reported"],
                         [after and "the kill was logged after the first crash message, so it may be part of the shutdown rather than its start",
                          not oom and "no kernel or OOM-killer output"],
                         "dmesg / journalctl -k, container OOMKilled status, host and cgroup memory graphs, audit log."))
            if crash and not oom:
                out.append(H("possible", "Trigger B: an internal server fault (backend segfault, extension bug, assertion) forced a reinitialisation.",
                             ["the server reported that a server process crashed"],
                             ["no 'terminated by signal' line naming the failing process or query", not locks and None],
                             "Core dumps, extension versions, the query that the failed process was running."))
            prior = [j for j, e in enumerate(self.episodes[:i]) if any(r.service == ep["origin"] for r in e["recs"])]
            if prior:
                j = prior[-1]
                gap = dur((ep["start"] - self.episodes[j]["end"]).total_seconds())
                rest = self.residual_metrics(i - 1)
                gauge = self.last_gauge(ep["recs"][0])
                out.append(H("possible" if rest else "unlikely",
                             "Carry-over: pressure left over from episode %d (memory, stuck sessions) contributed to this failure." % self.episodes[j]["n"],
                             [rest and "metrics had not returned to baseline: " + self.dev_text(rest[:3])],
                             ["%s of calm separates the episodes" % gap, gauge and not gauge.cat and "last metrics line before the failure raised no warning"],
                             "Memory and session trends across the whole interval between the episodes."))
        elif og in ("lock", "storage", "replication", "resource", "auth"):
            text = {
                "lock": ("Transactions blocked each other (lock contention or deadlock, often from a long transaction or inconsistent update order).",
                         "pg_locks / SHOW ENGINE INNODB STATUS, the blocking query and recent migrations or batch jobs."),
                "storage": ("The database storage layer failed (volume full, I/O fault or corrupted blocks).",
                            "Disk and inode usage, WAL/binlog retention, volume health and kernel I/O errors."),
                "replication": ("A replication lag or failover event interrupted database access.",
                                "Replica lag graphs, failover controller logs and network between nodes."),
                "resource": ("Resource pressure (CPU, memory, file descriptors or throttling) degraded the service.",
                             "Host and container resource graphs and limits."),
                "auth": ("A credential, certificate or permission change caused requests to be rejected.",
                         "Recent secret rotation, certificate expiry and permission changes."),
            }[og]
            recs = groups[og]
            out.append(H("likely" if any(map(is_error, recs)) else "possible", "%s: %s" % (db, text[0]),
                         ["%d matching messages starting %s" % (len(recs), self.t(recs[0].ts)),
                          first_client and first_client.ts >= recs[0].ts and "client-side failures follow"],
                         ["the logs do not show what triggered it"], text[1]))
            if og == "lock":
                out.append(H("possible", "Slow queries or missing indexes made transactions hold locks longer.",
                             [slow_server and "%d slow-statement messages" % len(slow_server)],
                             [not slow_server and "no slow-statement lines"], "Query plans and statement durations."))
        elif og == "db_unobserved":
            recs = groups["db_access"]
            who = uniq(r.service for r in recs)
            out.append(H("possible", "The database or the network path to it was degraded; only client-side evidence is present.",
                         ["database errors in %s" % join(who), len(who) > 1 and "several independent clients affected at once"],
                         ["no database server messages in this episode"], "Database server logs and metrics for the window."))
            out.append(H("possible", "Client-side connection pool exhaustion or leak (pool too small, connections not returned).",
                         [any(r.cat == "pool" for r in recs) and "pool acquire failures"],
                         [len(who) > 1 and "more than one service is affected"], "Pool metrics, recent deploys and code paths holding connections."))
        else:
            first = next((r for r in ep["recs"] if is_error(r)), ep["recs"][0])
            out.append(H("possible", "The failure started in %s (first error in the episode)." % first.service,
                         ['first error: "%s" at %s' % (summarize(first, 70), self.t(first.ts))],
                         ["no database or infrastructure signal explains it", "the real origin may be a component that does not log here"],
                         "Logs and metrics of %s and its dependencies." % first.service))
        if og != "lock" and locks:
            out.append(H("possible", "Lock contention contributed.", ["%d lock messages" % len(locks)], [],
                         "Lock-wait graphs and the blocking query."))
        rank = {"likely": 0, "possible": 1, "unlikely": 2}
        return sorted(out, key=lambda h: rank[h["likelihood"]])

    # ============================================================ impact, timeline, noise
    def role(self, svc):
        origins = [e["n"] for e in self.episodes if e["origin"] == svc and e["origin_group"] in ORIGIN_GROUPS]
        groups = {self.group(r) for r in self.R if r.service == svc and r.episode is not None}
        if origins:
            return "origin (episode %s)" % ", ".join(map(str, origins))
        if svc in self.datastores:
            return "database tier"
        if "db_access" in groups:
            return "symptom: direct DB client"
        if svc in self.edges:
            return "symptom: entry / user-facing"
        if any(e["origin"] == svc for e in self.episodes):
            return "possible origin"
        return "symptom: downstream"

    def impact(self):
        rows = []
        for svc in self.services:
            rs = [r for r in self.R if r.service == svc and r.cat and not r.noise]
            if not rs or (not any(r.episode is not None for r in rs) and not any(map(is_error, rs))):
                continue
            rows.append({"service": svc, "role": self.role(svc), "first_anomaly": self.t(rs[0].ts),
                         "errors": sum(map(is_error, rs)), "warnings": sum(1 for r in rs if r.level == "WARN"),
                         "signals": [c for c, _ in Counter(r.cat for r in rs).most_common(3)], "_ts": rs[0].ts})
        rows.sort(key=lambda x: (not x["role"].startswith("origin"), x.pop("_ts")))
        chains = []
        for ep in self.episodes:
            onset = OrderedDict()
            for r in ep["recs"]:
                onset.setdefault(r.service, r.ts)
            layers = OrderedDict((k, []) for k in ["database", "direct DB clients", "entry / user-facing", "downstream"])
            for svc, ts in onset.items():
                own = {self.group(r) for r in ep["recs"] if r.service == svc}
                layer = ("database" if svc in self.datastores else "entry / user-facing" if svc in self.edges else
                         "direct DB clients" if "db_access" in own else "downstream")
                layers[layer].append("%s (%s)" % (svc, self.t(ts)))
            chain = " → ".join("%s: %s" % (k, ", ".join(v)) for k, v in layers.items() if v)
            if ep["origin"] and ep["origin"] not in self.datastores:
                chain = "first failing component %s; then %s" % (ep["origin"], chain)
            note = ""
            first = ep["recs"][0]
            if ep["origin"] in onset and first.service != ep["origin"] and onset[ep["origin"]] > first.ts:
                note = (" The first visible symptom (%s, %s) precedes the first %s warning; periodic metrics sampling can "
                        "explain that, so time order alone does not prove direction." % (first.service, self.t(first.ts), ep["origin"]))
            chains.append({"episode": ep["n"], "chain": chain + "." + note, "example_request": self.trace(ep)})
        failed = [r for r in self.R if status_5xx(r)]
        codes = Counter(g(num(r, "status")) for r in failed)
        user = ("%s logged (%s)." % (plural(len(failed), "HTTP 5xx response"), ", ".join("%s ×%d" % c for c in sorted(codes.items())))
                if failed else "No HTTP 5xx responses are logged; user-facing impact cannot be quantified.")
        return {"services": rows, "propagation": chains, "user_facing": user}

    def trace(self, ep):
        best = []
        for rid, recs in self.requests.items():
            hit = [r for r in recs if r.episode == ep["n"] - 1]
            score = (len({r.service for r in hit}), any(map(is_error, hit)))
            if hit and (not best or score > best[0]):
                best = [score, rid, hit]
        if not best or best[0][0] < 2:
            return None
        return {"request": best[1], "steps": ["%s %s: %s" % (self.t(r.ts), r.service, summarize(r, 90)) for r in best[2][:8]]}

    def timeline(self):
        events = {}

        def add(r, what):
            if r is not None:
                events.setdefault(id(r), (r.ts, "%s — %s: %s" % (self.t(r.ts), r.service, what)))
        for ep in self.episodes:
            add(ep["recs"][0], "episode %d starts: %s" % (ep["n"], summarize(ep["recs"][0])))
            seen = set()
            for r in ep["recs"]:
                if r.cat in ("crash", "kill_oom", "disk", "corruption", "lock") and r.cat not in seen:
                    seen.add(r.cat)
                    add(r, summarize(r))
            ds_first = next((r for r in ep["recs"] if r.service in self.datastores), None)
            add(ds_first, "first database-side signal: %s" % (ds_first and summarize(ds_first)))
            caps = [(self.capacity(r), r) for r in ep["recs"] if r.service in self.datastores and self.capacity(r)]
            if caps:
                c, r = max(caps, key=lambda p: p[0][0])
                if c[0] >= 0.9:
                    add(r, "peak %s %s/%s" % (c[3], g(c[1]), g(c[2])))
            add(next((r for r in ep["recs"] if status_5xx(r)), None), "first 5xx returned to callers")
            if ep["origin_group"] == "crash":
                add(next((r for r in self.R if r.ts > ep["start"] and r.service == ep["origin"] and READY.search(r.text)), None),
                    "ready again")
            if ep["origin_group"] == "saturation":
                add(self.queue_cleared(ep), "no clients waiting any more")
            add(ep["recs"][-1], "last anomaly of episode %d: %s" % (ep["n"], summarize(ep["recs"][-1])))
        return [text for _, text in sorted(events.values(), key=lambda e: e[0])]

    def ruled_out(self):
        out = []
        for r in self.R:
            if r.noise:
                out.append("Noise excluded: %s \"%s\" at %s — a non-database dependency, recovered on retry (%s)." % (
                    r.service, summarize(r, 70), self.t(r.ts), self.quote(r, 120)))
        for svc in self.services:
            rs = [r for r in self.R if r.service == svc]
            if any(r.cat for r in rs):
                continue
            notes = []
            for key, label in (("restart_count", "max restart_count"), ("evictions", "max evictions")):
                vals = [num(r, key) for r in rs if num(r, key) is not None]
                if vals:
                    notes.append("%s %s" % (label, g(max(vals))))
            out.append("%s: %d lines, no warnings or errors%s." % (svc, len(rs), " (%s)" % ", ".join(notes) if notes else ""))
        stray = [r for r in self.R if r.cat and r.episode is None and not r.noise]
        if stray:
            out.append("%s outside any episode (background or residual): %s." % (plural(len(stray), "anomaly"), top_messages(stray))
                       if len(stray) == 1 else "%d anomalies outside any episode (background or residual): %s." % (len(stray), top_messages(stray)))
        return out

    # ============================================================ uncertainty and next steps
    def uncertainty(self):
        text = " \n".join(r.text for r in self.R)
        out = []
        if self.episodes:
            out.append("The logs do not state a root cause. Causes above are hypotheses ranked from correlation in time.")
        for ep in self.episodes:
            if ep["origin_group"] == "saturation":
                out.append("Episode %d: what made connections pile up (query, lock, transaction, traffic or network) is not logged." % ep["n"])
            if ep["origin_group"] == "crash":
                out.append("Episode %d: which process failed first, why, and who sent any kill signal cannot be determined." % ep["n"])
            if ep["end"] >= self.R[-1].ts - timedelta(seconds=5):
                out.append("Episode %d is still active at the end of the log, so recovery is not confirmed." % ep["n"])
            if ep["start"] <= self.R[0].ts + timedelta(seconds=5):
                out.append("Episode %d is already active at the start of the log; the onset and a clean baseline are missing." % ep["n"])
        if len(self.episodes) > 1:
            out.append("Whether the %d episodes share one underlying cause cannot be proven either way." % len(self.episodes))
        missing = [name for name, rx in (
            ("lock/deadlock messages", r"deadlock|lock (?:wait|timeout)|waiting for \w*lock"),
            ("per-statement durations / slow-query log", r"duration: \d+|slow query|query_time"),
            ("kernel or OOM-killer output", r"\boom\b|out of memory|killed process"),
            ("disk and I/O metrics", r"disk|iops|no space"),
            ("database CPU/memory metrics", r"cpu|(?<!used_)memory")) if not re.search(rx, text, re.I)]
        if missing:
            out.append("Absent from the input (absence is not proof it did not happen): %s." % ", ".join(missing))
        if not self.datastores:
            out.append("No database server logs are present; database-side conclusions rest on client messages only.")
        for svc in sorted(self.datastores):
            times = [r.ts for r in self.R if r.service == svc and sum(1 for k in r.kv if re.search("connections|per_s", k)) >= 1]
            if len(times) >= 3:
                step = statistics.median([(b - a).total_seconds() for a, b in zip(times, times[1:])])
                if step >= 10:
                    out.append("%s metrics are sampled about every %s; shorter spikes and exact onset are invisible." % (svc, dur(step)))
        gaps = [((b.ts - a.ts).total_seconds(), a, b) for a, b in zip(self.R, self.R[1:])]
        if gaps and not self.stats["synthetic_time"]:
            typical = statistics.median([x[0] for x in gaps])
            big, a, b = max(gaps, key=lambda x: x[0])
            if big >= max(60, 10 * typical):
                out.append("Longest silence: %s between %s and %s (sampled, filtered or idle — unknown)." % (dur(big), self.t(a.ts), self.t(b.ts)))
            spacing = defaultdict(list)
            for a, b in zip(self.R, self.R[1:]):
                spacing[b.episode is None and bool(self.episodes) and b.ts > self.episodes[0]["end"]].append((b.ts - a.ts).total_seconds())
            if spacing[True] and spacing[False] and statistics.median(spacing[True]) >= 2 * statistics.median(spacing[False]):
                out.append("Log density drops after the first episode, so quiet periods may under-report problems.")
        if self.stats["synthetic_time"]:
            out.append("No timestamps were found: line order is used as time, so durations and gaps are meaningless.")
        if self.stats["no_year"]:
            out.append("Syslog timestamps carry no year or time zone.")
        if self.stats["out_of_order"]:
            out.append("%d records were out of time order and were re-sorted." % self.stats["out_of_order"])
        if self.stats["unparsed"]:
            out.append("%d lines could not be parsed and were ignored (e.g. %s)." % (self.stats["unparsed"], ", ".join(self.stats["unparsed_examples"])))
        out.append("Clock skew between components is unknown.")
        return out

    def next_steps(self, data):
        pg = self.engine == "PostgreSQL"
        my = self.engine == "MySQL"
        groups = {g_ for e in self.episodes for g_ in e["groups"]}
        when = ", ".join("%s–%s" % (self.t(e["start"]), self.t(e["end"])) for e in self.episodes[:4])
        steps = []
        if data["unconfirmed"] or data["retried_successes"]:
            steps.append("Reconcile first (possible money/data impact): check the %d unconfirmed and %d retried items under Impact against "
                         "the database and any external provider; verify idempotency before replaying." % (
                             len(data["unconfirmed"]), len(data["retried_successes"])))
        if when:
            database = self.datastores or groups & {"db_access", "saturation", "client_drop", "lock"}
            steps.append("Pull %sinfrastructure metrics for %s: CPU, memory, disk I/O and latency, connections, network errors." % (
                "database and " if database else "", when))
        if "crash" in groups:
            steps.append("Find why the process died: `journalctl -k`, `dmesg -T`, `journalctl -u <db-unit>`, container OOMKilled/exit code, "
                         "core dumps" + (", PostgreSQL log lines containing 'terminated by signal'." if pg else "."))
        if "storage" in groups:
            steps.append("Check disk and inode usage (`df -h`, `df -i`), WAL/binlog growth, volume health, and verify backups before any repair.")
        if groups & {"saturation", "client_drop", "db_access", "lock"}:
            if pg:
                steps.append("PostgreSQL: pg_stat_activity (state, wait_event, xact_start), pg_locks blocking chains, pg_stat_statements; enable "
                             "log_min_duration_statement, log_lock_waits and idle_in_transaction_session_timeout.")
            elif my:
                steps.append("MySQL: SHOW FULL PROCESSLIST, SHOW ENGINE INNODB STATUS, performance_schema lock waits; enable the slow query log.")
            else:
                steps.append("Database: capture active sessions, blocking/lock waits, transaction age and slow operations; enable slow-query logging.")
            steps.append("Add up client pool sizes across all instances against the server connection limit; review acquire timeouts, "
                         "leaks and a connection pooler (e.g. PgBouncer)." if pg else
                         "Add up client pool sizes across all instances against the server connection limit; review acquire timeouts and leaks.")
        if "client_drop" in groups or "connectivity" in groups:
            steps.append("Check the network path: TCP retransmits, conntrack/NAT exhaustion, firewall and load-balancer idle timeouts.")
        if "replication" in groups:
            steps.append("Review replica lag, failover controller decisions and which node clients were writing to.")
        if "backlog" in groups:
            steps.append("Confirm queues drained completely; make retries use exponential backoff with jitter and a cap or circuit breaker.")
        if "auth" in groups:
            steps.append("Check recent secret rotations, certificate expiry dates and permission changes.")
        steps.append("Correlate with deploys, migrations, batch jobs, cron and configuration changes just before the first anomaly." if when else
                     "No incident detected: if users reported problems, widen the time window and include database server logs.")
        if self.episodes:
            steps.append("Alert on early signals seen here (connection usage above 80%, waiting clients, pool-acquire latency, queue age, 5xx rate).")
        return steps

    # ============================================================ assembly
    def headline(self, ep):
        og, db = ep["origin_group"], ep["origin"]
        if og == "saturation":
            caps = [self.capacity(r) for r in ep["recs"] if r.service == db]
            caps = [c for c in caps if c]
            waits = [num(r, k) for r in ep["recs"] for k in r.kv if "waiting" in k and num(r, k)]
            drop = self.throughput_drop(ep)
            bits = [caps and "peak %s/%s %s" % (g(max(caps)[1]), g(max(caps)[2]), max(caps)[3]), waits and "%s clients waiting" % g(max(waits)),
                    drop and "throughput down %.0f%%" % (100 * (1 - drop[1] / drop[0]))]
            bits = [b for b in bits if b]
            return "%s ran short of connections%s" % (db, " (%s)" % ", ".join(bits) if bits else "")
        if og == "crash":
            first = next((r for r in ep["recs"] if r.cat in ("crash", "kill_oom")), ep["recs"][0])
            ready = next((r for r in self.R if r.ts >= first.ts and r.service == db and READY.search(r.text)), None)
            return "%s crashed or was killed%s" % (db, " and was back after about %s" % dur((ready.ts - first.ts).total_seconds()) if ready else "")
        if og == "db_unobserved":
            return "applications failed to use the database (no server-side evidence)"
        names = {"storage": "storage failure or corruption", "lock": "lock contention or deadlocks", "replication": "replication/failover trouble",
                 "resource": "resource pressure", "auth": "authentication failures", "edge": "failing upstream requests",
                 "backlog": "backlog and retries", "connectivity": "connection failures", "client_drop": "abnormal client disconnects",
                 "db_access": "database access errors", "other": "errors"}
        return "%s: %s" % (db, names[og])

    def summary(self, causes):
        if not self.episodes:
            stray = sum(1 for r in self.R if r.cat and not r.noise)
            return ["No incident detected: %d records from %s, %s that never form a cluster of related failures." % (
                len(self.R), plural(len(self.services), "service"), plural(stray, "isolated warning/error"))]
        n = len(self.episodes)
        out = ["%s between %s and %s." % ("One degradation episode" if n == 1 else "%d separate degradation episodes" % n,
                                          self.t(self.episodes[0]["start"]), self.t(self.episodes[-1]["end"]))]
        for ep in self.episodes:
            others = [s for s in uniq(r.service for r in ep["recs"]) if s != ep["origin"]]
            bad = sum(1 for r in ep["recs"] if status_5xx(r))
            line = "Episode %d (%s–%s): %s" % (ep["n"], self.t(ep["start"]), self.t(ep["end"]), self.headline(ep))
            if others:
                line += "; %s showed knock-on effects" % join(others)
            if bad:
                line += ", with %s" % plural(bad, "5xx response")
            best = next((h for h in causes if h["episode"] == ep["n"]), None)
            out.append(line + "." + (" Best explanation (%s, not confirmed): %s" % (best["likelihood"], best["statement"]) if best else ""))
        if any(self.residual(i) for i in range(n - 1)):
            out.append("The database side did not return to its baseline between episodes, so a link between them is possible but unproven.")
        if self.omitted:
            out.append("%s not detailed here (only the %d most severe are analysed)." % (plural(self.omitted, "smaller episode"), MAX_EPISODES))
        return out

    def run(self):
        findings, data = self.findings()
        causes = self.hypotheses()
        severity = min((f["severity"] for f in findings), key=SEV_RANK.get, default="low")
        episodes = [{"episode": e["n"], "start": self.t(e["start"]), "end": self.t(e["end"]), "origin": e["origin"],
                     "headline": self.headline(e), "anomalies": len(e["recs"])} for e in self.episodes]
        best, alternatives = [], []
        for ep in self.episodes:
            mine = [h for h in causes if h["episode"] == ep["n"]]
            best += mine[:1]
            alternatives += mine[1:]
        return OrderedDict([
            ("meta", OrderedDict([("sources", [os.path.basename(s) for s in self.sources]),
                                  ("window", [r.ts.isoformat(timespec="milliseconds") + "Z" for r in (self.R[0], self.R[-1])]),
                                  ("services", self.services), ("database_engine", self.engine), ("parsing", self.stats)])),
            ("severity", severity),
            ("incident_summary", self.summary(causes)),
            ("episodes", episodes),
            ("key_findings", findings),
            ("probable_cause", {"most_likely": best, "alternatives": alternatives}),
            ("impact", self.impact()),
            ("data_to_recheck", data),
            ("timeline", self.timeline()),
            ("ruled_out", self.ruled_out()),
            ("uncertainty", self.uncertainty()),
            ("next_steps", self.next_steps(data)),
        ])


def analyze(sources, gap=120.0):
    records, stats = parse_sources(sources)
    return Analysis(records, stats, [name for name, _ in sources], gap).run()


# ============================================================================ rendering

def cell(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def table(header, rows):
    return ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)] + ["| " + " | ".join(cell(c) for c in r) + " |" for r in rows]


def render(rep):
    m, p = rep["meta"], rep["meta"]["parsing"]
    sev = rep["severity"]
    out = ["# Incident report: %s" % ", ".join(m["sources"]), "",
           "**Window:** %s → %s | **Records:** %d from %d lines (%d stack-trace lines folded, %d unparsed) | **Database:** %s | "
           "**Severity:** %s %s" % (m["window"][0], m["window"][1], p["records"], p["lines"], p["continuation_lines"], p["unparsed"], m["database_engine"] or "not identified",
               SEV_ICON[sev], sev.upper()),
           "", "## Incident Summary", ""]
    s = rep["incident_summary"]
    out += [s[0], ""] + ["- " + x for x in s[1:]]

    out += ["", "## Key Findings", ""]
    if not rep["key_findings"]:
        out.append("No findings: no anomaly cluster or error was detected.")
    else:
        out += table(["#", "Severity", "Cause or symptom", "Episode", "Finding", "Affected services"],
                     [[f["id"], "%s %s" % (SEV_ICON[f["severity"]], f["severity"]), f["kind"], f["episode"] or "—", f["title"],
                       ", ".join(f["services"])] for f in rep["key_findings"]])
        for f in rep["key_findings"]:
            when = " (episode %d)" % f["episode"] if f["episode"] else ""
            out += ["", "### %s. %s %s%s" % (f["id"], SEV_ICON[f["severity"]], f["title"], when), "",
                    "- **Severity:** %s | **Type:** %s" % (f["severity"], f["kind"]),
                    "- **Affected services:** %s" % ", ".join(f["services"]),
                    "- **What happened:** %s" % f["what_happened"],
                    "- **Supporting evidence:**", "", "```text"] + f["evidence"] + ["```"]

    out += ["", "## Probable Cause", ""]
    pc = rep["probable_cause"]
    if not pc["most_likely"]:
        out.append("No cause proposed: there is no incident to explain.")
    else:
        out += ["### Most likely"]
        for h in pc["most_likely"]:
            out += ["", "**%d. Episode %d (%s):** %s" % (h["id"], h["episode"], h["likelihood"], h["statement"]), "",
                    "- For: %s" % ("; ".join(h["evidence_for"]) or "—"),
                    "- Against / missing: %s" % ("; ".join(h["evidence_against_or_missing"]) or "—"),
                    "- Verify with: %s" % h["how_to_verify"]]
        if pc["alternatives"]:
            out += ["", "### Alternative hypotheses", ""]
            out += table(["#", "Episode", "Likelihood", "Hypothesis", "For", "Against / missing"],
                         [[h["id"], h["episode"], h["likelihood"], h["statement"], "; ".join(h["evidence_for"]) or "—",
                           "; ".join(h["evidence_against_or_missing"]) or "—"] for h in pc["alternatives"]])

    imp, data = rep["impact"], rep["data_to_recheck"]
    out += ["", "## Impact", "", "### Affected services", ""]
    if imp["services"]:
        out += table(["Service", "Role", "First anomaly", "Errors", "Warnings", "Main signals"],
                     [[s["service"], s["role"], s["first_anomaly"], s["errors"], s["warnings"], ", ".join(s["signals"])]
                      for s in imp["services"]])
    else:
        out.append("No service shows incident-level impact.")
    out += ["", "**User-facing:** " + imp["user_facing"]]
    if imp["propagation"]:
        out += ["", "### How the issue propagated", ""]
        for c in imp["propagation"]:
            out.append("- **Episode %d:** %s" % (c["episode"], c["chain"]))
            tr = c["example_request"]
            if tr:
                out.append("  - Traced request `%s`: %s" % (tr["request"], " → ".join(tr["steps"])))
    if data["unconfirmed"] or data["retried_successes"]:
        out += ["", "### Data to re-check", ""]
        if data["unconfirmed"]:
            out += table(["Item", "First problem", "Last failure or missing step"],
                         [[d["label"], d["time"], d["last_state"]] for d in data["unconfirmed"][:30]])
            if len(data["unconfirmed"]) > 30:
                out.append("\n%d more in the JSON report." % (len(data["unconfirmed"]) - 30))
        if data["retried_successes"]:
            out += ["", "Succeeded only after retry (verify no duplicate effect): %s." % ", ".join(
                "%s at %s" % (d["label"], d["time"]) for d in data["retried_successes"][:20])]

    if rep["timeline"]:
        out += ["", "## Timeline", ""] + ["- " + x for x in rep["timeline"][:30]]
    if rep["ruled_out"]:
        out += ["", "## Ruled Out and Noise", ""] + ["- " + x for x in rep["ruled_out"]]
    out += ["", "## Uncertainty", "", "What cannot be determined from these logs:", ""] + ["- " + x for x in rep["uncertainty"]]
    out += ["", "## Next Steps", ""] + ["%d. %s" % (i, x) for i, x in enumerate(rep["next_steps"], 1)]
    return "\n".join(out) + "\n"


# ============================================================================ command line

def write_atomic(path, text):
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def build_parser():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="*", help="log files, plain or .gz; '-' reads stdin (default: it_task_log.log)")
    ap.add_argument("-o", "--output", default="report_local.md", help="Markdown report (default: %(default)s)")
    ap.add_argument("--no-json", action="store_true", help="do not write the JSON report next to the Markdown one")
    ap.add_argument("--gap", type=float, default=120.0, help="seconds of calm that separate two episodes (default: %(default)s)")
    ap.add_argument("--selftest", action="store_true", help="run the built-in checks and exit")
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.selftest:
        return selftest()
    logs = args.logs
    if not logs:
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "it_task_log.log")
        logs = ["it_task_log.log" if os.path.exists("it_task_log.log") else here]
    json_path = os.path.splitext(args.output)[0] + ".json"
    try:
        if args.gap <= 0:
            raise ValueError("--gap must be positive")
        outputs = [args.output] + ([] if args.no_json else [json_path])
        if len(set(map(os.path.abspath, outputs))) != len(outputs):
            raise ValueError("the Markdown output must not end in .json (it would collide with the JSON report)")
        for o in outputs:
            if any(log != "-" and os.path.exists(o) and os.path.exists(log) and os.path.samefile(o, log) for log in logs):
                raise ValueError("refusing to overwrite the input log: %s" % o)
        sources = [("stdin", (x.rstrip("\r\n")[:BIG_LINE] for x in sys.stdin)) if p == "-" else (p, read_lines(p)) for p in logs]
        report = analyze(sources, args.gap)
        write_atomic(args.output, render(report))
        if not args.no_json:
            write_atomic(json_path, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    except (ValueError, OSError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    print("[%s] %s" % (report["severity"].upper(), " ".join(report["incident_summary"])))
    print("\nReport: %s" % os.path.abspath(args.output))
    if not args.no_json:
        print("JSON:   %s" % os.path.abspath(json_path))
    return 0


# ============================================================================ built-in checks

HEADINGS = ["Incident Summary", "Key Findings", "Probable Cause", "Impact", "Uncertainty", "Next Steps"]

SAMPLES = {
    # mixed plain + JSON application format
    "saturation.log": """\
2026-01-01T10:00:00Z INFO postgres-primary active_connections=10 waiting_clients=0 txn_per_s=100
2026-01-01T10:00:20Z INFO postgres-primary active_connections=11 waiting_clients=0 txn_per_s=101
2026-01-01T10:00:40Z INFO postgres-primary active_connections=10 waiting_clients=0 txn_per_s=99
2026-01-01T10:01:00Z INFO order-service request_id=r1 order_id=o1 state=confirmed
2026-01-01T10:02:00Z WARN postgres-primary max_connections=50 active_connections=50 waiting_clients=9 txn_per_s=20
2026-01-01T10:02:05Z ERROR order-service request_id=r2 order_id=o2 failed to persist order error="timeout acquiring connection from pool"
{"ts":"2026-01-01T10:02:10Z","level":"ERROR","service":"api-gateway","request_id":"r2","msg":"upstream timeout","upstream":"order-service","status":504}
2026-01-01T10:02:12Z WARN billing-worker job_id=j1 attempt=1 retrying reason="upstream timeout" queue_depth=7
2026-01-01T10:03:00Z INFO postgres-primary active_connections=12 waiting_clients=0 txn_per_s=95
this line is not a log record
""",
    # native PostgreSQL server log
    "postgresql.log": """\
2026-02-01 09:00:00.000 UTC [100] LOG:  checkpoint complete: wrote 10 buffers
2026-02-01 09:05:00.000 UTC [101] ERROR:  deadlock detected
2026-02-01 09:05:00.000 UTC [101] DETAIL:  Process 101 waits for ShareLock on transaction 5; blocked by process 102.
2026-02-01 09:05:10.000 UTC [102] LOG:  process 102 still waiting for ShareLock on transaction 6 after 1000.123 ms
2026-02-01 09:05:20.000 UTC [103] ERROR:  canceling statement due to lock timeout
""",
    # JSON with different key names, a different database and an OOM kill
    "mongo.jsonl": """\
{"@timestamp":"2026-03-01T08:00:00+02:00","severity":"info","app":"catalog-api","message":"request ok"}
{"@timestamp":"2026-03-01T08:10:00+02:00","severity":"critical","app":"mongodb","message":"Out of memory: Killed process 4242 (mongod)"}
{"@timestamp":"2026-03-01T08:10:02+02:00","severity":"error","app":"catalog-api","message":"MongoNetworkError: connection refused","password":"fake-value"}
{"@timestamp":"2026-03-01T08:10:04+02:00","severity":"error","app":"catalog-api","message":"database query failed","error":"server selection timeout"}
{"@timestamp":"2026-03-01T08:10:40+02:00","severity":"info","app":"mongodb","message":"Waiting for connections"}
""",
    # MySQL error log plus a syslog-style application
    "mysql.log": """\
2026-04-01T12:00:00.000000Z 8 [Warning] [MY-000000] [Server] Too many connections
2026-04-01T12:00:05.000000Z 9 [ERROR] [MY-000000] [Server] Aborted connection 9 to db: 'shop' (Got an error reading communication packets)
2026-04-01T12:00:09.000000Z 9 [ERROR] [MY-000000] [InnoDB] No space left on device
""",
    "syslog.log": """\
Apr  1 12:00:02 web01 cart[77]: ERROR could not connect to mysql: Too many connections
Apr  1 12:00:06 web01 cart[77]: ERROR database query failed: Lost connection to MySQL server
Apr  1 12:00:08 web01 cart[77]: WARN retrying request
""",
    "nginx.log": """\
10.0.0.1 - - [01/May/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 12
10.0.0.1 - - [01/May/2026:10:00:01 +0000] "GET /a HTTP/1.1" 502 12
10.0.0.2 - - [01/May/2026:10:00:02 +0000] "GET /a HTTP/1.1" 504 12
10.0.0.3 - - [01/May/2026:10:00:03 +0000] "GET /a HTTP/1.1" 503 12
""",
    "healthy.log": """\
ts=2026-06-01T00:00:00Z level=info service=web msg="request ok" latency_ms=12
ts=2026-06-01T00:00:10Z level=info service=web msg="request ok" latency_ms=11
ts=2026-06-01T00:05:00Z level=warn service=web msg="cache miss" latency_ms=30
""",
    "untimed.log": """\
ERROR payments database connection refused
ERROR payments database connection refused
ERROR orders db timeout acquiring connection
""",
}


def selftest():
    import contextlib
    import io
    import unittest

    def run(*names):
        return analyze([(n, SAMPLES[n].splitlines()) for n in names])

    def groups(rep):
        return {f["group"] for f in rep["key_findings"]}

    class Checks(unittest.TestCase):
        def test_every_dialect_produces_all_sections(self):
            for name in SAMPLES:
                with self.subTest(name):
                    rep = run(name)
                    md = render(rep)
                    for h in HEADINGS:
                        self.assertIn("\n## %s\n" % h, md)
                    json.dumps(rep)
                    self.assertTrue(rep["uncertainty"] and rep["next_steps"])
                    for f in rep["key_findings"]:
                        self.assertTrue(f["services"] and f["evidence"] and f["what_happened"] and f["severity"] in SEV_RANK)

        def test_cause_is_separated_from_symptoms(self):
            rep = run("saturation.log")
            kinds = {f["group"]: f["kind"] for f in rep["key_findings"]}
            self.assertTrue(kinds["saturation"].startswith("probable cause"))
            for g_ in ("db_access", "edge", "backlog"):
                self.assertTrue(kinds[g_].startswith("symptom"), g_)
            self.assertEqual(rep["episodes"][0]["origin"], "postgres-primary")
            self.assertGreaterEqual(len(rep["probable_cause"]["alternatives"]), 1)
            self.assertIn("50/50", rep["incident_summary"][1])
            self.assertEqual(rep["meta"]["parsing"]["unparsed"], 1)
            self.assertIn("r2", [d["request"] for d in rep["data_to_recheck"]["unconfirmed"]])

        def test_deadlock_in_native_postgres_log(self):
            rep = run("postgresql.log")
            self.assertIn("lock", groups(rep))
            self.assertEqual(rep["meta"]["database_engine"], "PostgreSQL")
            self.assertEqual(rep["meta"]["parsing"]["continuation_lines"] + rep["meta"]["parsing"]["records"], 5)

        def test_oom_kill_with_other_json_keys(self):
            rep = run("mongo.jsonl")
            self.assertEqual(rep["severity"], "critical")
            self.assertEqual(rep["episodes"][0]["origin"], "mongodb")
            self.assertTrue(rep["meta"]["window"][0].startswith("2026-03-01T06:00:00"))
            self.assertNotIn("fake-value", json.dumps(rep) + render(rep))

        def test_multiple_files_and_syslog(self):
            self.assertIn("storage", groups(run("mysql.log")))
            rep = run("syslog.log")
            self.assertEqual(rep["meta"]["services"], ["cart"])
            self.assertEqual(rep["episodes"][0]["origin"], None)

        def test_access_log(self):
            self.assertIn("3 HTTP 5xx", run("nginx.log")["impact"]["user_facing"])

        def test_healthy_log_reports_no_incident(self):
            rep = run("healthy.log")
            self.assertEqual(rep["episodes"], [])
            self.assertTrue(rep["incident_summary"][0].startswith("No incident detected"))
            self.assertEqual(rep["probable_cause"]["most_likely"], [])

        def test_untimed_log(self):
            self.assertTrue(run("untimed.log")["meta"]["parsing"]["synthetic_time"])

        def test_garbage_json_does_not_crash(self):
            junk = ['{"broken', "[1,2]", '{"ts": 99999999999999999999, "msg": null}', '{"a":{"b":{"c":{"d":{"e":1}}}}}',
                    "2026-13-45T99:99:99Z ERROR x boom", "\ufeff", "k=v", "x" * 50000]
            render(analyze([("junk.log", junk + SAMPLES["saturation.log"].splitlines())]))

        def test_many_clusters_stay_concise(self):
            lines = ["2026-01-%02dT00:00:%02dZ ERROR api database connection refused" % (d, s) for d in range(1, 13) for s in range(4)]
            rep = analyze([("many.log", lines)])
            self.assertEqual(len(rep["episodes"]), MAX_EPISODES)
            self.assertTrue(any("smaller episode" in x for x in rep["incident_summary"]))

        def test_common_framework_formats(self):
            lines = ["2026-01-01 10:00:00,123 ERROR [main] com.example.Repo - Connection timed out",
                     "2026-01-01 10:00:00,500 [pool-1-thread-2] ERROR com.example.db.Repo - Connection refused",
                     "2026-01-01 10:00:01,123 - billing - ERROR - database connection refused",
                     "2026-01-01T10:00:02.123456789Z stderr F ERROR database connection reset"]
            rep = analyze([("app.log", lines)])
            self.assertEqual(rep["meta"]["services"], ["app", "billing"])

        def test_hostile_values_do_not_crash(self):
            for bad in ('{"ts":1e999,"level":"error","msg":"x"}', '{"ts":NaN,"level":"error","msg":"x"}',
                        "2026-01-01T00:00:00Z WARN db max_x=1 used_x=%s status=%s" % ("9" * 400, "5" * 5000)):
                render(analyze([("x.log", [bad] * 6 + SAMPLES["healthy.log"].splitlines())]))

        def test_client_lock_errors_are_symptoms(self):
            lines = []
            for i in range(4):
                lines.append("2026-01-01T00:00:%02dZ ERROR mysql Lock wait timeout exceeded" % (i * 5))
                lines.append('2026-01-01T00:00:%02dZ ERROR checkout failed error="mysql: Lock wait timeout exceeded"' % (i * 5 + 1))
            kinds = {f["group"]: f for f in analyze([("l.log", lines)])["key_findings"]}
            self.assertEqual(kinds["lock"]["services"], ["mysql"])
            self.assertTrue(kinds["db_access"]["kind"].startswith("symptom"))

        def test_deterministic(self):
            self.assertEqual(render(run("saturation.log")), render(run("saturation.log")))

        def test_cli_errors_are_clean(self):
            with tempfile.TemporaryDirectory() as d:
                def path(name, content):
                    p = os.path.join(d, name)
                    with open(p, "wb") as fh:
                        fh.write(content)
                    return p
                good = path("in.log", SAMPLES["saturation.log"].encode())
                out = os.path.join(d, "o", "r.md")
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main([good, "-o", out]), 0)
                    for bad in ([os.path.join(d, "none.log")], [d], [path("empty.log", b"")], [path("bin.log", b"\x00\x01")],
                                [path("text.log", b"hello\nworld\n")], [path("bad.gz", b"not gzip")], [good, "-o", good],
                                [good, "-o", os.path.join(d, "r.json")], [good, "--gap", "0"]):
                        self.assertEqual(main(bad + ([] if "-o" in bad else ["-o", out])), 2, bad)
                self.assertTrue(os.path.exists(out) and os.path.exists(out[:-3] + ".json"))
                with open(good, encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), SAMPLES["saturation.log"])

        def test_task_log(self):
            log = os.path.join(os.path.dirname(os.path.abspath(__file__)), "it_task_log.log")
            if not os.path.exists(log):
                self.skipTest("it_task_log.log not present")
            rep = analyze([(log, read_lines(log))])
            text = json.dumps(rep, ensure_ascii=False)
            self.assertEqual(len(rep["episodes"]), 2)
            self.assertEqual([e["origin"] for e in rep["episodes"]], ["postgres-primary"] * 2)
            for fact in ("100/100", "14:29:23", "14:30:17", "ord-51143", "pay-7843", "ord-51108", "job-6124"):
                self.assertIn(fact, text)
            self.assertIn("residual", groups(rep))
            self.assertEqual(rep["severity"], "critical")
            self.assertEqual(rep["meta"]["parsing"]["unparsed"], 0)
            self.assertTrue(any("smtp" in x for x in rep["ruled_out"]))

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Checks)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
