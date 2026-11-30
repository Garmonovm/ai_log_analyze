# Incident report

**Severity:** 🔴 CRITICAL

## Summary

Starting at 14:04:42, the postgres-primary database for the orders-payments cluster began saturating its connection pool, escalating to a full crash at 14:29:23. The database ran out of connections (max_connections=100 reached at 14:08:22), dropped client connections, and finally crashed with a SIGKILL at 14:29:38. This caused order-service and payment-service to fail with 502/504 errors; the database restarted and recovered by 14:30:17, and all services returned to normal by ~14:31.

## Affected services

| Service | Severity | Role | Findings |
|---|---|---|---|
| `postgres-primary` | 🔴 critical | cause | #1 |
| `order-service` | 🔴 critical | symptom | #2 |
| `payment-service` | 🔴 critical | symptom | #2 |
| `api-gateway` | 🟠 high | symptom | #3 |
| `billing-worker` | 🟠 high | symptom | #4 |
| `inventory-service` | 🟠 high | symptom | #4 |
| `notification-service` | 🟠 high | symptom | #4 |

## Probable cause

The postgres-primary connection pool saturated progressively from 14:04:42 (first slow acquire) to 14:08:22 (100/100 connections used). Services held connections open too long due to slow queries, causing waiting_clients to grow to 31. Leaked or stale connections with open transactions (multiple 'unexpected EOF on client connection with an open transaction' errors) prevented pool recovery. This culminated in a server process crash at 14:29:23, triggering a SIGKILL and a ~56-second outage until recovery at 14:30:17.

**Confidence:** high

**Alternatives:**

- An external network event caused mass client disconnects, which triggered connection churn and pool exhaustion as services retried.
- A long-running or locking query held connections and blocked others, causing the pool to fill; logs do not show explicit lock/deadlock messages.

## Key findings

### 1. 🔴 PostgreSQL connection pool exhaustion leading to crash

**Type:** cause | **Severity:** critical

**What happened:** Connections grew from 30 (14:00) to 100/100 at 14:08:22, waiting_clients hit 31. Multiple client connection errors appeared. At 14:29:23 a server process crashed, triggering SIGKILL and full restart.

**Services:**

- `postgres-primary`

**Evidence:**

```
2026-03-27T14:08:22.018Z WARN postgres-primary db_cluster=orders-payments active_connections=100 idle_connections=0 waiting_clients=31 txn_per_s=51
2026-03-27T14:29:23.936Z ERROR postgres-primary terminating connection because of crash of another server process
```

### 2. 🔴 order-service and payment-service DB connection failures and order write errors

**Type:** symptom | **Severity:** critical

**What happened:** Both services hit pool_idle=0, timed out acquiring connections, and failed to persist orders. Errors included 'connection reset by peer', 'This connection has been closed', and 'timeout acquiring connection from pool'.

**Services:**

- `order-service`
- `payment-service`

**Evidence:**

```
2026-03-27T14:05:42.391Z ERROR order-service request_id=req-84175 order_id=ord-51122 failed to persist order error="pq: connection reset by peer"
2026-03-27T14:06:08.476Z ERROR payment-service request_id=req-84183 order_id=ord-51123 java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available, request timed out after 3000ms.
```

### 3. 🟠 API gateway 502/504 errors for order creation requests

**Type:** symptom | **Severity:** high

**What happened:** Multiple POST /v1/orders requests returned HTTP 504 (upstream timeout) or 502 (upstream error) from 14:05:31 to 14:30:01, spanning ~25 minutes.

**Services:**

- `api-gateway`

**Evidence:**

```
2026-03-27T14:05:31.514Z ERROR api-gateway request_id=req-84172 ... "upstream timeout" upstream="payment-service" timeout_ms=3000 status=504
2026-03-27T14:29:30.936Z ERROR api-gateway request_id=req-84311 ... "upstream error" upstream="order-service" status=502 error="connection terminated"
```

### 4. 🟠 Billing-worker queue backlog and inventory/notification delays

**Type:** symptom | **Severity:** high

**What happened:** Billing queue grew to depth 45 by 14:08:04. Inventory showed stale reservations and notification delivery was deferred for multiple orders. Queue normalized by 14:31:08.

**Services:**

- `billing-worker`
- `inventory-service`
- `notification-service`

**Evidence:**

```
2026-03-27T14:08:03.594Z WARN billing-worker job_id=job-6114 invoice_id=inv-9114 attempt=3 retrying reason="order write failed" backoff_ms=2000 queue_depth=45
2026-03-27T14:08:05.752Z WARN inventory-service request_id=req-84172 order_id=ord-51121 stale reservation state detected sku=sku-44 event_lag_ms=9067 cache_version_lag=1
```

## Timeline

- 14:04:42 First slow DB connection acquire on order-service (wait_ms=418)
- 14:05:02 postgres-primary: waiting_clients=3, active_connections=44 — pool pressure begins
- 14:08:22 postgres-primary: active_connections=100 (max), idle=0, waiting_clients=31 — pool fully exhausted
- 14:29:23 postgres-primary server process crash; SIGKILL at 14:29:38; restart begins
- 14:30:17 postgres-primary ready to accept connections; services recover

## Impact

**Propagation:** DB pool exhaustion → order-service and payment-service cannot write → API gateway returns 502/504 → billing-worker queue backlog grows → inventory reservations stale → notification delivery deferred

## Transactions to re-check

| IDs | State in log | What to check |
|---|---|---|
| `req-84172`<br>`ord-51121`<br>`pay-7718` | payment-service DB timeout (504); order state pending; inventory reservation delayed | Does ord-51121 exist in DB? Was pay-7718 authorized but not captured? Was customer charged? |
| `req-84175`<br>`ord-51122` | order failed to persist ('connection reset by peer'); 502 returned; inventory skipped | Does ord-51122 exist? No payment ID logged — was any charge attempted at Stripe? |
| `req-84183`<br>`ord-51123` | payment-service HikariPool timeout (504); inventory reservation delayed | Does ord-51123 exist? Was payment authorized or voided at Stripe? |
| `req-84188`<br>`ord-51124` | order-service 'connection has been closed' (502); inventory skipped; notification suppressed | Does ord-51124 exist? Was any payment attempted? |
| `req-84194`<br>`ord-51125` | payment-service DB timeout (504); inventory delayed; notification deferred | Does ord-51125 exist? Was payment authorized or voided? |
| `req-84201`<br>`ord-51126` | order failed to persist ('timeout acquiring connection'); 504 returned; inventory skipped | Does ord-51126 exist? Was any payment attempted? |
| `req-84311`<br>`ord-51143`<br>`pay-7843` | payment authorization_pending at crash; charge write failed; order finalize failed; 502 returned | Was pay-7843 captured or voided at Stripe? Does ord-51143 exist in DB? Customer may have been charged without a confirmed order. |
| `req-84313`<br>`ord-51144`<br>`req-84315`<br>`ord-51145` | DB connection refused / 'database system is starting up'; orders not persisted; 504/502 returned | Do ord-51144 and ord-51145 exist? Were any payments attempted? Verify no partial charges. |

## Uncertainty (cannot be determined from logs)

- Root cause of initial connection growth at 14:04:42 is unknown — no slow query, lock, or migration event is logged.
- Whether open transactions during 'unexpected EOF' errors were rolled back or left partially committed is not confirmed by logs.
- Payment authorizations that succeeded after retry (pay-7801, pay-7836, pay-7839, pay-7847) may have been attempted multiple times at Stripe; double-charge risk cannot be ruled out from logs alone.

## Next steps

1. Check postgres-primary logs and pg_stat_activity for the query or lock that caused initial connection growth starting ~14:04:40.
2. Audit open/uncommitted transactions around the crash at 14:29:23 using pg_stat_activity and transaction logs to confirm rollback.
3. Verify Stripe for duplicate authorization attempts on orders with 'authorization succeeded after retry' (ord-51128, ord-51137, ord-51140, ord-51146) and failed orders (ord-51121, ord-51122, ord-51123, ord-51124, ord-51125, ord-51126).
4. Review HikariCP and PgBouncer (if any) pool sizing and connection timeout settings to prevent future exhaustion.
