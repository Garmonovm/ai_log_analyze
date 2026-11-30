# Incident report: it_task_log.log

**Window:** 2026-03-27T14:00:02.968Z → 2026-03-27T14:31:24.936Z | **Records:** 510 from 521 lines (11 stack-trace lines folded, 0 unparsed) | **Database:** PostgreSQL | **Severity:** 🔴 CRITICAL

## Incident Summary

2 separate degradation episodes between 14:04:42 and 14:30:31.

- Episode 1 (14:04:42–14:11:41): postgres-primary ran short of connections (peak 100/100 connections, 31 clients waiting, throughput down 53%); order-service, payment-service, inventory-service, billing-worker, api-gateway and notification-service showed knock-on effects, with 6 5xx responses. Best explanation (likely, not confirmed): Connections on postgres-primary were held longer than normal (slow statements, blocking or long/idle transactions) until the connection limit was reached and clients queued.
- Episode 2 (14:29:23–14:30:31): postgres-primary crashed or was killed and was back after about 54s; payment-service, order-service, api-gateway, inventory-service, notification-service and billing-worker showed knock-on effects, with 3 5xx responses. Best explanation (likely, not confirmed): postgres-primary stopped abruptly (process crash or forced kill); every open session was lost and clients failed until it came back.
- The database side did not return to its baseline between episodes, so a link between them is possible but unproven.

## Key Findings

| # | Severity | Cause or symptom | Episode | Finding | Affected services |
|---|---|---|---|---|---|
| 1 | 🔴 critical | probable cause (proximate) | 1 | Database connection saturation | postgres-primary |
| 2 | 🔴 critical | probable cause (proximate) | 2 | postgres-primary crash / forced restart | postgres-primary |
| 3 | 🟠 high | risk | — | Possible data inconsistency from interrupted work | api-gateway, order-service, payment-service, billing-worker |
| 4 | 🟠 high | contributing / unclear | 1 | Database saw clients disconnect abnormally | postgres-primary |
| 5 | 🟠 high | symptom (direct DB client) | 1 | Applications could not use the database (pool waits, timeouts, failed queries) | order-service, payment-service |
| 6 | 🟠 high | symptom (user-facing) | 1 | Failed or slow requests at the entry/upstream layer | api-gateway |
| 7 | 🟠 high | symptom (direct DB client) | 2 | Applications could not use the database (pool waits, timeouts, failed queries) | payment-service, order-service |
| 8 | 🟠 high | symptom (user-facing) | 2 | Failed or slow requests at the entry/upstream layer | api-gateway |
| 9 | 🟡 medium | contributing / unclear | — | Degradation persisted between episodes | order-service, postgres-primary, api-gateway, inventory-service, payment-service |
| 10 | 🟡 medium | symptom (downstream) | 1 | Retries, backlog, lag and slowness downstream | inventory-service, billing-worker, notification-service, payment-service |
| 11 | 🟡 medium | symptom (downstream) | 2 | Retries, backlog, lag and slowness downstream | inventory-service, notification-service, billing-worker, payment-service |

### 1. 🔴 Database connection saturation (episode 1)

- **Severity:** critical | **Type:** probable cause (proximate)
- **Affected services:** postgres-primary
- **What happened:** postgres-primary reached 100/100 connections at 14:08:22; up to 31 clients were waiting; against baseline: postgres-primary waiting_clients 0 → 31; postgres-primary idle_connections 48.5 → 0; postgres-primary txn_per_s 108 → 51; postgres-primary active_connections 30 → 100. Pressure was visible between 14:05:02 and 14:10:59 (5m57s). Connections rose while throughput fell, which suggests they were held longer rather than doing more work. Waiting clients were back to 0 at 14:12:11 with no database restart logged.
- **Supporting evidence:**

```text
L152 2026-03-27T14:05:02.164Z WARN postgres-primary db_cluster=orders-payments active_connections=44 idle_connections=28 waiting_clients=3 txn_per_s=101
L290 2026-03-27T14:08:22.018Z WARN postgres-primary db_cluster=orders-payments active_connections=100 idle_connections=0 waiting_clients=31 txn_per_s=51
L392 2026-03-27T14:10:59.104Z INFO postgres-primary db_cluster=orders-payments active_connections=63 idle_connections=18 waiting_clients=1 txn_per_s=91
```

### 2. 🔴 postgres-primary crash / forced restart (episode 2)

- **Severity:** critical | **Type:** probable cause (proximate)
- **Affected services:** postgres-primary
- **What happened:** postgres-primary failed at 14:29:23: "terminating connection because of crash of another server process". 15s later (14:29:38) a kill/OOM line followed: "systemd[1]: postgresql.service: Main process exited, code=killed status=9/KILL". It was ready again at 14:30:17 (about 54s of disruption). Last metrics line before the failure (14:28:27): active_connections=53, idle_connections=29, waiting_clients=0, txn_per_s=81.
- **Supporting evidence:**

```text
L467 2026-03-27T14:29:23.936Z ERROR postgres-primary terminating connection because of crash of another server process
L475 2026-03-27T14:29:38.936Z WARN postgres-primary systemd[1]: postgresql.service: Main process exited, code=killed, status=9/KILL
L498 2026-03-27T14:30:17.936Z INFO postgres-primary database system is ready to accept connections
```

### 3. 🟠 Possible data inconsistency from interrupted work

- **Severity:** high | **Type:** risk
- **Affected services:** api-gateway, order-service, payment-service, billing-worker
- **What happened:** 12 items (requests or jobs) failed or were never confirmed; 4 succeeded only after a retry (check for duplicate side effects). The logs cannot show whether the database transaction or an external side effect completed. Examples: req-84084 (ord-51108, pay-7718), req-84172 (ord-51121) and req-84175 (ord-51122) (full list under Impact).
- **Supporting evidence:**

```text
L157 {"ts":"2026-03-27T14:05:11.316Z","level":"WARN","service":"api-gateway","request_id":"req-84084","method":"POST","path":"/v1/orders","msg":"slow upstream response","upstream":"payment-service","latency_ms":1855,"status":202}
L173 2026-03-27T14:05:42.391Z ERROR order-service request_id=req-84175 order_id=ord-51122 failed to persist order error="pq: connection reset by peer"
L188 2026-03-27T14:06:08.476Z ERROR payment-service request_id=req-84183 order_id=ord-51123 java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available, request timed out after 3000ms.
```

### 4. 🟠 Database saw clients disconnect abnormally (episode 1)

- **Severity:** high | **Type:** contributing / unclear
- **Affected services:** postgres-primary
- **What happened:** 11 server-side connection errors on postgres-primary between 14:05:04 and 14:08:23 from 3 client hosts (10.42.5.14, 10.42.7.18 and 10.42.7.22): 3× "could not receive data from client: Connection timed out"; 3× "unexpected EOF on client connection with an open transaction"; 3× "could not send data to client: Broken pipe"; 2× "could not receive data from client: Connection reset by peer". 3 dropped a client with a transaction still open, which can keep locks and backends busy. Logs do not show whether these started the trouble or are clients giving up.
- **Supporting evidence:**

```text
L153 2026-03-27T14:05:04.970Z WARN postgres-primary client=10.42.5.14 db=payments pid=48211 could not receive data from client: Connection timed out
L178 2026-03-27T14:05:52.235Z ERROR postgres-primary client=10.42.7.18 db=orders pid=48289 could not receive data from client: Connection reset by peer
L179 2026-03-27T14:05:54.311Z ERROR postgres-primary client=10.42.5.14 db=payments pid=48291 unexpected EOF on client connection with an open transaction
```

### 5. 🟠 Applications could not use the database (pool waits, timeouts, failed queries) (episode 1)

- **Severity:** high | **Type:** symptom (direct DB client)
- **Affected services:** order-service, payment-service
- **What happened:** 21 database-access warning/errors from order-service and payment-service between 14:04:42 and 14:10:43 (order-service 12, payment-service 9). Main messages: 11× "db acquire connection slow"; 3× "db timeout acquiring connection"; 2× "db_latency_ms=N". Against baseline: order-service db_latency_ms 11 → 293; order-service latency_ms 66 → 1311; payment-service latency_ms 146 → 1189.
- **Supporting evidence:**

```text
L143 2026-03-27T14:04:42.803Z WARN order-service db acquire connection slow wait_ms=418 pool_in_use=29 pool_idle=1
L173 2026-03-27T14:05:42.391Z ERROR order-service request_id=req-84175 order_id=ord-51122 failed to persist order error="pq: connection reset by peer"
L188 2026-03-27T14:06:08.476Z ERROR payment-service request_id=req-84183 order_id=ord-51123 java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available, request timed out after 3000ms.
```

### 6. 🟠 Failed or slow requests at the entry/upstream layer (episode 1)

- **Severity:** high | **Type:** symptom (user-facing)
- **Affected services:** api-gateway
- **What happened:** 7 upstream warnings/errors from api-gateway between 14:05:11 and 14:07:11; 6 5xx responses (HTTP 502 ×2, HTTP 504 ×4); failing upstreams: payment-service ×3, order-service ×3.
- **Supporting evidence:**

```text
L157 {"ts":"2026-03-27T14:05:11.316Z","level":"WARN","service":"api-gateway","request_id":"req-84084","method":"POST","path":"/v1/orders","msg":"slow upstream response","upstream":"payment-service","latency_ms":1855,"status":202}
L167 {"ts":"2026-03-27T14:05:31.514Z","level":"ERROR","service":"api-gateway","request_id":"req-84172","method":"POST","path":"/v1/orders","msg":"upstream timeout","upstream":"payment-service","timeout_ms":3000,"status":504}
L239 {"ts":"2026-03-27T14:07:11.188Z","level":"ERROR","service":"api-gateway","request_id":"req-84201","method":"POST","path":"/v1/orders","msg":"upstream timeout","upstream":"order-service","timeout_ms":3000,"status":504}
```

### 7. 🟠 Applications could not use the database (pool waits, timeouts, failed queries) (episode 2)

- **Severity:** high | **Type:** symptom (direct DB client)
- **Affected services:** payment-service, order-service
- **What happened:** 6 database-access warning/errors from payment-service and order-service between 14:29:26 and 14:30:23 (order-service 4, payment-service 2). Main messages: 1× "charge write failed (server closed the connection unexpectedly)"; 1× "finalize failed (pq: server closed the connection unexpectedly)"; 1× "db connect failed (dial tcp N.N.N.N:N: connect: connection refused)". Against baseline: order-service db_latency_ms 11 → 611; order-service latency_ms 66 → 2144.
- **Supporting evidence:**

```text
L469 2026-03-27T14:29:26.936Z ERROR payment-service request_id=req-84311 order_id=ord-51143 charge write failed error="server closed the connection unexpectedly"
L470 2026-03-27T14:29:28.936Z ERROR order-service request_id=req-84311 order_id=ord-51143 finalize failed error="pq: server closed the connection unexpectedly"
L501 2026-03-27T14:30:23.936Z WARN order-service request_id=req-84318 order_id=ord-51146 stage=validate items=1 db_latency_ms=611 cache_hit=false
```

### 8. 🟠 Failed or slow requests at the entry/upstream layer (episode 2)

- **Severity:** high | **Type:** symptom (user-facing)
- **Affected services:** api-gateway
- **What happened:** 3 upstream warnings/errors from api-gateway between 14:29:30 and 14:30:01; 3 5xx responses (HTTP 502 ×2, HTTP 504 ×1); failing upstreams: order-service ×2, payment-service ×1.
- **Supporting evidence:**

```text
L471 {"ts":"2026-03-27T14:29:30.936Z","level":"ERROR","service":"api-gateway","request_id":"req-84311","method":"POST","path":"/v1/orders","msg":"upstream error","upstream":"order-service","status":502,"error":"connection terminated"}
L488 {"ts":"2026-03-27T14:30:01.936Z","level":"ERROR","service":"api-gateway","request_id":"req-84315","method":"POST","path":"/v1/orders","msg":"upstream error","upstream":"payment-service","status":502,"error":"database unavailable"}
```

### 9. 🟡 Degradation persisted between episodes

- **Severity:** medium | **Type:** contributing / unclear
- **Affected services:** order-service, postgres-primary, api-gateway, inventory-service, payment-service
- **What happened:** Between episode 1 and 2 (17m42s) the system did not return to its starting level. Typical values then vs baseline: postgres-primary active_connections 30 → 57.5; order-service db_latency_ms 11 → 61; inventory-service lag_ms 25.5 → 739; order-service latency_ms 66 → 979; api-gateway latency_ms 56 → 579. 5 isolated warnings occurred in that window.
- **Supporting evidence:**

```text
L399 2026-03-27T14:11:47.936Z INFO order-service request_id=req-84253 order_id=ord-51135 state=confirmed total_cents=2699 latency_ms=1379
L401 2026-03-27T14:12:11.936Z INFO postgres-primary db_cluster=orders-payments active_connections=58 idle_connections=24 waiting_clients=0 txn_per_s=89
L407 2026-03-27T14:14:06.936Z WARN order-service request_id=req-84258 order_id=ord-51136 stage=validate items=1 db_latency_ms=189 cache_hit=false
```

### 10. 🟡 Retries, backlog, lag and slowness downstream (episode 1)

- **Severity:** medium | **Type:** symptom (downstream)
- **Affected services:** inventory-service, billing-worker, notification-service, payment-service
- **What happened:** 26 retries and 50 backlog/lag/latency messages between 14:04:54 and 14:11:41 from inventory-service, billing-worker, notification-service and payment-service: 9× "queue depth updated"; 8× "backlog growing"; 5× "retrying queue_depth=N (payment-service timeout)". Against baseline: inventory-service lag_ms 25.5 → 1467; billing-worker queue_depth 1 → 45; notification-service latency_ms 84 → 1422; billing-worker duration_ms 194 → 2440. Stated retry reasons: "payment-service timeout" ×5, "downstream timeout" ×5, "db timeout acquiring connection" ×4, "upstream timeout" ×3.
- **Supporting evidence:**

```text
L148 2026-03-27T14:04:54.851Z WARN inventory-service request_id=req-84079 order_id=ord-51107 reservation write latency high sku=sku-22 lag_ms=412
L156 2026-03-27T14:05:09.633Z WARN billing-worker job_id=job-6111 invoice_id=inv-9111 attempt=1 retrying reason="payment-service latency high" backoff_ms=500 queue_depth=2
L169 2026-03-27T14:05:34.857Z WARN notification-service request_id=req-84172 order_id=ord-51121 delivery deferred reason="order state pending" queue_delay_ms=2210
```

### 11. 🟡 Retries, backlog, lag and slowness downstream (episode 2)

- **Severity:** medium | **Type:** symptom (downstream)
- **Affected services:** inventory-service, notification-service, billing-worker, payment-service
- **What happened:** 4 retries and 6 backlog/lag/latency messages between 14:29:32 and 14:30:31 from inventory-service, notification-service, billing-worker and payment-service: 1× "reservation state unknown (order finalization interrupted)"; 1× "delivery deferred (order finalization interrupted)"; 1× "retrying queue_depth=N (database connection lost)". Against baseline: inventory-service lag_ms 25.5 → 1633; billing-worker queue_depth 1 → 7; notification-service latency_ms 84 → 988. Stated retry reasons: "database connection lost" ×1, "connection refused" ×1, "database system is starting up" ×1.
- **Supporting evidence:**

```text
L472 2026-03-27T14:29:32.936Z WARN inventory-service request_id=req-84311 order_id=ord-51143 reservation state unknown sku=sku-44 reason="order finalization interrupted"
L473 2026-03-27T14:29:34.936Z WARN notification-service request_id=req-84311 order_id=ord-51143 delivery deferred reason="order finalization interrupted" queue_delay_ms=912
L474 2026-03-27T14:29:36.936Z WARN billing-worker job_id=job-6148 invoice_id=inv-9148 attempt=1 retrying reason="database connection lost" backoff_ms=1000 queue_depth=3
```

## Probable Cause

### Most likely

**1. Episode 1 (likely):** Connections on postgres-primary were held longer than normal (slow statements, blocking or long/idle transactions) until the connection limit was reached and clients queued.

- For: postgres-primary ran short of connections (peak 100/100 connections, 31 clients waiting, throughput down 53%); database throughput fell from 108 to 51 while connections were high; 3 clients disconnected with a transaction still open
- Against / missing: no lock or deadlock messages; no server-side slow-statement lines
- Verify with: pg_stat_activity / processlist history, lock waits and transaction age for the window.

**2. Episode 2 (likely):** postgres-primary stopped abruptly (process crash or forced kill); every open session was lost and clients failed until it came back.

- For: crash message at 14:29:23; kill/OOM message at 14:29:38; client errors follow in the same episode
- Against / missing: the line that explains why the process died is not present
- Verify with: OS journal and database log with full severity for the minutes before the failure.

### Alternative hypotheses

| # | Episode | Likelihood | Hypothesis | For | Against / missing |
|---|---|---|---|---|---|
| 3 | 1 | possible | Network instability between application hosts and the database stalled sessions. | 11 resets/timeouts/broken pipes seen by the database | client pool warnings started before the first disconnect; no network-layer logs in the input |
| 4 | 1 | unlikely | Demand exceeded connection capacity (traffic surge, retry storm or oversized client pools). | 26 retries added load during the episode | entry request rate did not rise (3.4 → 3.3 per minute); throughput fell instead of rising; retries began after the database was already under pressure (amplifier, not trigger) |
| 5 | 2 | possible | Trigger A: external kill by the kernel OOM killer, a cgroup memory limit, a watchdog or an operator. | SIGKILL / signal reported | the kill was logged after the first crash message, so it may be part of the shutdown rather than its start; no kernel or OOM-killer output |
| 6 | 2 | possible | Trigger B: an internal server fault (backend segfault, extension bug, assertion) forced a reinitialisation. | the server reported that a server process crashed | no 'terminated by signal' line naming the failing process or query |
| 7 | 2 | possible | Carry-over: pressure left over from episode 1 (memory, stuck sessions) contributed to this failure. | metrics had not returned to baseline: postgres-primary active_connections 30 → 57.5; inventory-service lag_ms 25.5 → 739; order-service latency_ms 66 → 979 | 17m42s of calm separates the episodes; last metrics line before the failure raised no warning |

## Impact

### Affected services

| Service | Role | First anomaly | Errors | Warnings | Main signals |
|---|---|---|---|---|---|
| postgres-primary | origin (episode 1, 2) | 14:05:02 | 12 | 9 | conn_limit, client_drop, restart |
| order-service | symptom: direct DB client | 14:04:42 | 6 | 12 | pool, conn_fail, slow |
| payment-service | symptom: direct DB client | 14:04:46 | 3 | 12 | pool, retry, conn_fail |
| inventory-service | symptom: downstream | 14:04:54 | 0 | 22 | backlog, slow |
| billing-worker | symptom: downstream | 14:05:09 | 0 | 47 | retry, backlog |
| api-gateway | symptom: entry / user-facing | 14:05:11 | 9 | 1 | gateway |
| notification-service | symptom: downstream | 14:05:34 | 0 | 16 | backlog, slow |

**User-facing:** 9 HTTP 5xx responses logged (502 ×4, 504 ×5).

### How the issue propagated

- **Episode 1:** database: postgres-primary (14:05:02) → direct DB clients: order-service (14:04:42), payment-service (14:04:46) → entry / user-facing: api-gateway (14:05:11) → downstream: inventory-service (14:04:54), billing-worker (14:05:09), notification-service (14:05:34). The first visible symptom (order-service, 14:04:42) precedes the first postgres-primary warning; periodic metrics sampling can explain that, so time order alone does not prove direction.
  - Traced request `req-84172`: 14:05:27 order-service: db acquire connection slow → 14:05:29 payment-service: db timeout acquiring connection → 14:05:31 api-gateway: upstream timeout → 14:05:33 inventory-service: reservation update delayed awaiting order finalization → 14:05:34 notification-service: delivery deferred (order state pending) → 14:08:05 inventory-service: stale reservation state detected → 14:08:06 notification-service: delivery queue lag detected
- **Episode 2:** database: postgres-primary (14:29:23) → direct DB clients: payment-service (14:29:26), order-service (14:29:28) → entry / user-facing: api-gateway (14:29:30) → downstream: inventory-service (14:29:32), notification-service (14:29:34), billing-worker (14:29:36).
  - Traced request `req-84311`: 14:29:26 payment-service: charge write failed (server closed the connection unexpectedly) → 14:29:28 order-service: finalize failed (pq: server closed the connection unexpectedly) → 14:29:30 api-gateway: upstream error (connection terminated) → 14:29:32 inventory-service: reservation state unknown (order finalization interrupted) → 14:29:34 notification-service: delivery deferred (order finalization interrupted)

### Data to re-check

| Item | First problem | Last failure or missing step |
|---|---|---|
| req-84084 (ord-51108, pay-7718) | 14:05:11 | no error, but order-service never logged state=confirmed (100% of normal requests do); last line: notification-service: status=sent latency_ms=211 |
| req-84172 (ord-51121) | 14:05:31 | api-gateway: upstream timeout |
| req-84175 (ord-51122) | 14:05:42 | notification-service: suppressed (order state unknown) |
| req-84183 (ord-51123) | 14:06:08 | api-gateway: upstream timeout |
| req-84188 (ord-51124) | 14:06:18 | notification-service: suppressed (order create failed) |
| req-84194 (ord-51125) | 14:07:02 | api-gateway: upstream timeout |
| req-84201 (ord-51126) | 14:07:09 | notification-service: suppressed (order not finalized) |
| req-84311 (ord-51143, pay-7843) | 14:29:26 | inventory-service: reservation state unknown (order finalization interrupted) |
| req-84313 (ord-51144) | 14:29:45 | api-gateway: upstream timeout |
| req-84315 (ord-51145) | 14:29:58 | notification-service: suppressed (order not finalized) |
| job-6124 | 14:07:05 | billing-worker: retrying queue_depth=24 (downstream timeout) |
| job-6121 | 14:07:15 | billing-worker: retrying queue_depth=23 (downstream timeout) |

Succeeded only after retry (verify no duplicate effect): req-84214 (ord-51128) at 14:08:51, req-84264 (ord-51137) at 14:16:54, req-84281 (ord-51140) at 14:25:15, req-84318 (ord-51146) at 14:30:25.

## Timeline

- 14:04:42 — order-service: episode 1 starts: db acquire connection slow
- 14:05:02 — postgres-primary: first database-side signal: active_connections=44 idle_connections=28 waiting_clients=3
- 14:05:31 — api-gateway: first 5xx returned to callers
- 14:08:22 — postgres-primary: peak connections 100/100
- 14:11:41 — inventory-service: last anomaly of episode 1: reserved lag_ms=739
- 14:12:11 — postgres-primary: no clients waiting any more
- 14:29:23 — postgres-primary: episode 2 starts: terminating connection because of crash of another server process
- 14:29:30 — api-gateway: first 5xx returned to callers
- 14:29:38 — postgres-primary: systemd[1]: postgresql.service: Main process exited, code=killed status=9/KILL
- 14:30:17 — postgres-primary: ready again
- 14:30:31 — notification-service: last anomaly of episode 2: status=sent latency_ms=988 queue_delay_ms=1774

## Ruled Out and Noise

- Noise excluded: notification-service "delivery attempt failed (connection reset by peer)" at 14:10:21 — a non-database dependency, recovered on retry (L367 2026-03-27T14:10:21.361Z WARN notification-service delivery attempt failed provider=smtp reason="connection reset by pe…).
- kubelet: 22 lines, no warnings or errors (max restart_count 0).
- redis-cache: 39 lines, no warnings or errors (max evictions 0).
- ingress-controller: 22 lines, no warnings or errors.
- 5 anomalies outside any episode (background or residual): 2× "db_latency_ms=N"; 2× "authorization succeeded after retry"; 1× "reserved lag_ms=N".

## Uncertainty

What cannot be determined from these logs:

- The logs do not state a root cause. Causes above are hypotheses ranked from correlation in time.
- Episode 1: what made connections pile up (query, lock, transaction, traffic or network) is not logged.
- Episode 2: which process failed first, why, and who sent any kill signal cannot be determined.
- Whether the 2 episodes share one underlying cause cannot be proven either way.
- Absent from the input (absence is not proof it did not happen): lock/deadlock messages, per-statement durations / slow-query log, kernel or OOM-killer output, disk and I/O metrics.
- postgres-primary metrics are sampled about every 48s; shorter spikes and exact onset are invisible.
- Log density drops after the first episode, so quiet periods may under-report problems.
- Clock skew between components is unknown.

## Next Steps

1. Reconcile first (possible money/data impact): check the 12 unconfirmed and 4 retried items under Impact against the database and any external provider; verify idempotency before replaying.
2. Pull database and infrastructure metrics for 14:04:42–14:11:41, 14:29:23–14:30:31: CPU, memory, disk I/O and latency, connections, network errors.
3. Find why the process died: `journalctl -k`, `dmesg -T`, `journalctl -u <db-unit>`, container OOMKilled/exit code, core dumps, PostgreSQL log lines containing 'terminated by signal'.
4. PostgreSQL: pg_stat_activity (state, wait_event, xact_start), pg_locks blocking chains, pg_stat_statements; enable log_min_duration_statement, log_lock_waits and idle_in_transaction_session_timeout.
5. Add up client pool sizes across all instances against the server connection limit; review acquire timeouts, leaks and a connection pooler (e.g. PgBouncer).
6. Check the network path: TCP retransmits, conntrack/NAT exhaustion, firewall and load-balancer idle timeouts.
7. Confirm queues drained completely; make retries use exponential backoff with jitter and a cap or circuit breaker.
8. Correlate with deploys, migrations, batch jobs, cron and configuration changes just before the first anomaly.
9. Alert on early signals seen here (connection usage above 80%, waiting clients, pool-acquire latency, queue age, 5xx rate).
