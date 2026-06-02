# File Scanning Service — Specification

> **Format:** Knowns are stated as facts. Open decisions are marked `[TBD]` with the known constraints.  
> **Status:** Draft — continuously refined.

---

## 1. Purpose

A backend service that:
1. Accepts file uploads via HTTP (base64 body or external S3 URL reference).
2. Stores files in S3-compatible object storage (base64 path only).
3. Persists metadata in MongoDB.
4. Orchestrates a configurable chain of virus-scanning providers via Kafka.
5. Exposes scan results and receives external scanner webhooks.

---

## 2. Technology Stack

| Concern | Choice | Status |
|---|---|---|
| Language | **Go** | Decided |
| HTTP framework | **Gin** (`github.com/gin-gonic/gin`) | Decided |
| Concurrency | **Goroutines** — one per topic consumer worker, one for HTTP server | Decided |
| Object storage | S3-compatible (MinIO for local/dev, any S3-compatible in prod) | Decided |
| Database | MongoDB | Decided |
| Message broker | Apache Kafka | Decided |
| External AV — cloud | Opswat MetaDefender | Decided |
| External AV — local | ClamAV | Decided |
| Metrics | `prometheus/client_golang`, pull endpoint at `/metrics` | Decided |
| Structured logging | `go.uber.org/zap`; JSON default, text for development | Decided |
| Container orchestration | Kubernetes | Decided |
| Autoscaling | KEDA (Kubernetes Event Driven Autoscaler) | Decided |

---

## 3. Data Model

### 3.1 `files` Collection

| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key |
| `file_name` | string | Original file name as provided by the caller |
| `ingestion_type` | enum | `upload` (base64 endpoint) or `s3_url` (URL reference endpoint) |
| `storage_key` | string \| null | Object key in our S3 bucket; null for `s3_url` ingestion |
| `bucket` | string \| null | Our S3 bucket name; null for `s3_url` ingestion |
| `source_url` | string \| null | Original S3 URL provided by caller; null for `upload` ingestion |
| `content_type` | string | MIME type detected or declared on upload |
| `size_bytes` | int64 | File size |
| `is_archive` | bool | Whether the file is an archive (zip, tar, …) |
| `archive_password` | string \| null | AES-256-GCM encrypted; null if not an archive or no password provided |
| `encryption_key_id` | string \| null | ID of the encryption key used for `archive_password`; null if no password |
| `uploaded_at` | datetime (UTC) | Wall clock at time of HTTP receipt |
| `expires_at` | datetime (UTC) | `uploaded_at` + configured TTL; MongoDB TTL index drives record expiry |

**Notes:**
- `uploader_meta` (caller identity) is **deferred** — not required in the first delivery. Endpoints are public.
- S3 object lifecycle (deletion after the file is no longer needed) is managed externally and is **not the responsibility of this application**. The `expires_at` field covers only the database record.
- The application expects the S3 object (or source URL) to remain accessible for the duration of the record's lifetime (`expires_at`).

### 3.2 Archive Password Encryption

- **Algorithm:** AES-256-GCM (authenticated encryption — provides both confidentiality and integrity).
- **Key material:** Configured via environment variable as a JSON array of key objects (see §9.1).
- **Key rotation:** Supported without data migration. The config holds multiple keys; each encrypted value stores the `encryption_key_id` used to encrypt it. On read, the application selects the key by `encryption_key_id`. On write, the application uses the key identified by `ENCRYPTION_ACTIVE_KEY_ID`. Rotation = add a new key object, update `ENCRYPTION_ACTIVE_KEY_ID`, restart the application. Old records remain decryptable.
- **Application restart** for key rotation is acceptable.

### 3.3 `scans` Collection

| Field | Type | Notes |
|---|---|---|
| `_id` | ObjectId | Primary key |
| `file_id` | ObjectId | Reference to `files._id` |
| `created_at` | datetime (UTC) | When the scan record was created |
| `current_provider` | string | Name of the provider currently owning this scan |
| `current_provider_started_at` | datetime (UTC) | When current provider was scheduled; used for stale detection |
| `status` | enum | `pending`, `in_progress`, `awaiting_external`, `completed`, `failed` |
| `verdict` | enum \| null | `clean`, `infected`, `error`, `unknown`; null until finalized |
| `provider_results` | array of objects | One entry per provider run (see §3.4) |
| `retry_count` | int | Monotonically increasing count of retry re-publishes across all providers for this scan; never decremented; incremented by the consumer worker on each retry, not by providers directly |
| `next_provider_scheduled_at` | datetime \| null | Set when a Kafka message is written; used for stale detection |
| `webhook_token` | string | Cryptographically random token used to construct the unique Opswat callback URL; indexed; not derivable from `_id` or any other field |

**Open questions:**
- `[TBD]` Whether a single `scans` document is updated in-place or if individual provider results are sub-documents vs. a separate `scan_provider_results` collection.
- `[TBD]` Exact fields for stale detection — heartbeat timestamp vs. deadline timestamp.

### 3.4 Provider Result Sub-document

```
{
  provider:       string,       // e.g. "FileTypeScanProvider"
  started_at:     datetime,
  completed_at:   datetime | null,
  status:         "ok" | "warn" | "error",
  detail:         object        // provider-specific payload
}
```

---

## 4. HTTP API

Endpoints are **public** (no authentication) in the first delivery. Authentication is deferred.

### 4.1 File Upload — Multipart

```
POST /files
Content-Type: multipart/form-data
```

**Form fields:**

| Field | Required | Notes |
|---|---|---|
| `file` | yes | Binary file part |
| `file_name` | no | Overrides the filename from the `Content-Disposition` header if provided |
| `is_archive` | no | `"true"` or `"false"`; defaults to `false` |
| `archive_password` | no | Plaintext; encrypted with active key before storage |

**File size check — streaming:**
- The size limit (`FILE_MAX_SIZE_BYTES`) is enforced **during streaming** to S3, not from `Content-Length` headers (which are untrusted and may be absent).
- The request body is read through a counting reader. Once the running byte count exceeds `FILE_MAX_SIZE_BYTES`, the upload is aborted and `413 Payload Too Large` is returned. No complete file is buffered in memory or on disk.

**Processing (must be atomic — see failure semantics below):**
1. Stream multipart body to S3 through a byte-counting reader; obtain `storage_key`.
2. Verify final byte count ≤ `FILE_MAX_SIZE_BYTES` (catches edge case where abort didn't fire cleanly).
3. Encrypt `archive_password` if provided.
4. Insert `files` document (`ingestion_type = "upload"`).
5. Insert `scans` document (`status = "pending"`, `current_provider = "InitScanProvider"`).
6. Publish message to `init-scan` Kafka topic.
7. Return `202 Accepted` with scan ID.

**Failure semantics:**
- Size limit exceeded mid-stream → abort S3 multipart upload, return `413`; no DB writes.
- S3 upload fails → return `500`; no DB writes.
- Any DB write fails → attempt S3 object deletion (best-effort); return `500`.
- Kafka publish fails → delete both DB records (best-effort); attempt S3 object deletion (best-effort); return `500`. The caller is expected to retry. No orphaned records are left behind.

**Open questions:**
- `[TBD]` Response shape beyond `scan_id`.

### 4.2 File Upload — Base64

```
POST /files/b64
Content-Type: application/json
```

**Request body:**
```json
{
  "file_name":        "report.pdf",
  "file":             "<base64-encoded file content>",
  "is_archive":       false,
  "archive_password": "plaintext-password-or-omit"
}
```

| Field | Required | Notes |
|---|---|---|
| `file_name` | yes | Used for storage key generation and file type checking |
| `file` | yes | Base64-encoded file content |
| `is_archive` | no | Defaults to `false` |
| `archive_password` | no | Plaintext; encrypted with active key before storage |

**File size check:**
- Size is checked **after base64 decoding**, since the encoded payload is ~33% larger than the actual file and `Content-Length` reflects the encoded size.
- If decoded size exceeds `FILE_MAX_SIZE_BYTES` → reject with `413 Payload Too Large` before any S3 write.

**Processing (must be atomic — see failure semantics below):**
1. Decode base64; verify decoded size ≤ `FILE_MAX_SIZE_BYTES`.
2. Upload decoded bytes to S3; obtain `storage_key`.
3. Encrypt `archive_password` if provided.
4. Insert `files` document (`ingestion_type = "upload"`).
5. Insert `scans` document (`status = "pending"`, `current_provider = "InitScanProvider"`).
6. Publish message to `init-scan` Kafka topic.
7. Return `202 Accepted` with scan ID.

**Failure semantics:**
- Decode or size check fails → `400`/`413`; no S3 or DB writes.
- S3 upload fails → return `500`; no DB writes.
- Any DB write fails → attempt S3 object deletion (best-effort); return `500`.
- Kafka publish fails → delete both DB records (best-effort); attempt S3 object deletion (best-effort); return `500`. The caller is expected to retry.

**Open questions:**
- `[TBD]` Response shape beyond `scan_id`.

### 4.3 File Upload — S3 URL Reference

```
POST /files/url
Content-Type: application/json
```

**Request body:**
```json
{
  "file_name":        "report.pdf",
  "source_url":       "s3://bucket-name/path/to/report.pdf",
  "is_archive":       false,
  "archive_password": "plaintext-password-or-omit"
}
```

| Field | Required | Notes |
|---|---|---|
| `file_name` | yes | Used for file type checking |
| `source_url` | yes | S3 URL; must be accessible by this service |
| `is_archive` | no | Defaults to `false` |
| `archive_password` | no | Plaintext; encrypted before storage |

**Accessibility check:**
- Upon receipt, the service performs a lightweight S3 `HeadObject` call against `source_url` to verify the object exists and is accessible.
- If inaccessible → `422 Unprocessable Entity`; no DB writes.
- The file is **not copied** to the service's own S3 bucket. Providers access it directly via `source_url`.

**Processing:**
1. Validate and parse `source_url`.
2. Perform S3 `HeadObject` accessibility check; retrieve `size_bytes` and `content_type` from response headers.
3. Encrypt `archive_password` if provided.
4. Insert `files` document (`ingestion_type = "s3_url"`, `storage_key = null`, `bucket = null`, `source_url = <provided url>`).
5. Insert `scans` document.
6. Publish to `init-scan` Kafka topic.
7. Return `202 Accepted` with scan ID.

**Failure semantics:** Same pattern as §4.2, minus the S3 upload/delete steps. On Kafka publish failure, delete both DB records (best-effort) and return `500`.

**Open questions:**
- `[TBD]` Response shape beyond `scan_id`.

### 4.4 Scan Status

```
GET /scans/{scan_id}
```

Returns current scan document fields. Exact response schema **[TBD]**.

### 4.5 Webhook — Opswat Result

```
POST /webhooks/opswat/:webhook_token
```

**Authentication — unique URL per scan:**
- There is no signature or shared-secret validation. Instead, each scan is assigned a `webhook_token` (generated at scan record creation time) that forms an unguessable, scan-specific callback URL.
- The token is generated using a cryptographically secure random source (e.g., 32 bytes from `crypto/rand`, hex-encoded). It is **not derivable** from the `scan_id` or any other public value.
- When `OpswatScanInitProvider` submits a file to Opswat, the callback URL it provides is `{SERVICE_BASE_URL}/webhooks/opswat/{webhook_token}`.
- Opswat only learns this URL at submission time. An attacker who knows the `scan_id` cannot compute or enumerate the token.
- The `webhook_token` is indexed on the `scans` collection for fast lookup.

**Processing:**
- Look up the `scans` document by `webhook_token`. Return `404` if not found.
- Publish to `opswat-scan-result` Kafka topic immediately (bypasses the poll job in §7.2).
- Returns `200 OK`.

**Idempotency:**
- Processing the webhook multiple times is safe. The `OpswatScanResultProvider` and all downstream providers are idempotent: re-running them on an already-processed scan is a no-op (existing `provider_results` entries are detected and skipped). Multiple webhook calls may produce duplicate Kafka messages but will not corrupt scan state.

### 4.6 Metrics Endpoint

```
GET /metrics
```

Prometheus text format. No authentication in the first delivery. Access restriction (e.g. network policy) is a deployment concern for later.

---

## 5. Kafka Topics and Consumer Architecture

### 5.1 Topic Registry

Each provider owns exactly one input topic. Topics are named by convention.

| Topic | Consumer / Provider | Notes |
|---|---|---|
| `init-scan` | `InitScanProvider` | |
| `file-type-scan` | `FileTypeScanProvider` | |
| `opswat-scan-init` | `OpswatScanInitProvider` | |
| `opswat-scan-result` | `OpswatScanResultProvider` | Also triggered by webhook |
| `clam-scan-init` | `ClamScanInitProvider` | |
| `clam-scan-result` | `ClamScanResultProvider` | |
| `finalize-scan` | `FinalizeScanProvider` | |
| `scan-dead-letter` | — (monitoring / alerting only) | Single shared DLT for all topics |

**Open questions:**
- `[TBD]` Topic naming convention — env prefix, versioning scheme.

**Decided:**
- **Message schema:** Avro, with a Schema Registry. Each topic has its own registered schema. The `ScanMessage` base schema is extended per-topic for provider-specific fields.
- **Dead-letter strategy:** Single shared topic (`scan-dead-letter`). Each DLT message includes the original topic, the original message, and the failure reason.

### 5.2 Message Schema (Avro)

All messages are Avro-encoded and registered with the Schema Registry. The base schema shared by every topic is:

```json
{
  "type": "record",
  "name": "ScanMessage",
  "namespace": "com.filescanner",
  "fields": [
    { "name": "scan_id",     "type": "string" },
    { "name": "file_id",     "type": "string" },
    { "name": "provider",    "type": "string" },
    { "name": "attempt",     "type": "int" },
    { "name": "produced_at", "type": "string" }
  ]
}
```

Each topic registers its own schema that extends the base with provider-specific fields (e.g., `opswat_job_id` on `opswat-scan-result`). Schema evolution follows Avro compatibility rules; backward compatibility is required.

The DLT schema wraps the above:

```json
{
  "type": "record",
  "name": "DeadLetterMessage",
  "namespace": "com.filescanner",
  "fields": [
    { "name": "original_topic",   "type": "string" },
    { "name": "original_message", "type": "bytes"  },
    { "name": "failure_reason",   "type": "string" },
    { "name": "failed_at",        "type": "string" }
  ]
}
```

### 5.3 Consumer Configuration

- Each topic has a configurable number of **partitions** and **consumer goroutine instances** (worker count).
- Workers are grouped under a per-topic consumer group ID (e.g., `cg-file-type-scan`).
- Consumer group ID prefix is configurable per environment via `KAFKA_CONSUMER_GROUP_PREFIX`.
- **Max retries per provider invocation** is configurable via `KAFKA_MAX_RETRIES`. The retry budget is **per-provider**: the `attempt` counter in the message envelope resets to `1` each time a provider successfully schedules the next one. A scan can therefore consume up to `KAFKA_MAX_RETRIES` attempts at each provider independently.

### 5.4 Delivery Semantics

The consumer worker handles three distinct outcomes from a provider call:

**On success (`nil` returned):**
1. Provider has written its result to DB and published the next provider's message to Kafka with `attempt = 1`.
2. Consumer worker commits the original offset.

**On external capacity signal (`ExternalCapacityError` returned):**

An `ExternalCapacityError` is a typed error returned by a provider when an external service (Opswat, ClamAV) explicitly signals it cannot accept more work — typically via HTTP `429 Too Many Requests` or a queue-full response. It is **not** a processing failure and must not consume the retry budget.

1. Consumer worker pauses the specific Kafka partition the message arrived on for `RetryAfter` duration (taken from the `Retry-After` response header if present, otherwise `EXTERNAL_BACKPRESSURE_DEFAULT_PAUSE_SECONDS`).
2. The original offset is **not** committed — the same message will be redelivered by Kafka after the partition resumes.
3. `scan.retry_count` and `msg.attempt` are **not** incremented.
4. The consumer poll loop continues on all other partitions and topics during the pause; only the one affected partition is suspended.
5. Logs a `WARN` entry with `scan_id`, `provider`, `retry_after`, and the reason.
6. Increments `external_backpressure_total`.

> Leaving the offset uncommitted here is correct and intentional — unlike the processing-failure path, we have not consumed the message. We are holding it in place while the external service recovers. This is safe because the partition is paused and no other message on that partition will be fetched in the meantime.

> `max.poll.interval.ms` must be set high enough to accommodate the maximum realistic pause duration. Alternatively, see open decision §11 on long-pause behaviour.

**On processing failure (`error` returned, `attempt < KAFKA_MAX_RETRIES`):**
1. Consumer worker commits the original offset (the failing message is consumed — **not** left uncommitted).
2. Consumer worker re-publishes a new message to the **same topic** with `attempt = attempt + 1`.
3. Consumer worker increments `scan.retry_count` in MongoDB.
4. Logs a `WARN` entry with `scan_id`, `provider`, `attempt`, and the error.

> Committing before re-publishing is critical. Leaving an offset uncommitted causes Kafka to redeliver the original message (always `attempt = 1`), making `KAFKA_MAX_RETRIES` unreachable and blocking all subsequent messages in the partition behind the failing one.

> Re-publishing to the end of the topic queue is intentional: other scans' messages are processed between retries rather than being starved by one persistently failing scan.

**On processing failure (`error` returned, `attempt >= KAFKA_MAX_RETRIES`):**
1. Consumer worker publishes a message to `scan-dead-letter` containing: `original_topic`, `original_message` (raw Avro bytes), `failure_reason` (last error string), `failed_at`.
2. Consumer worker sets `scan.status = "failed"` and `scan.verdict = "error"` in MongoDB.
3. Consumer worker commits the original offset.
4. Logs an `ERROR` entry with `scan_id`, `provider`, `attempt`, and the error.

Providers must be **idempotent**: if a retry re-invokes a provider that partially completed on a prior attempt, it detects the existing `provider_results` entry and proceeds directly to scheduling the next provider without repeating side effects.

---

## 6. Scanning Provider Chain

### 6.1 Provider Interface

Every provider implements the same contract:

```
Process(ctx, message) -> error
  1. If scan.provider_results already contains an entry for this provider:
       skip to step 4  ← idempotency guard for retried invocations
  2. Mark scan record: current_provider = self, current_provider_started_at = now
  3. Execute provider logic
       → on external capacity signal: return ExternalCapacityError{RetryAfter, Reason}
       → on any other failure:        return error
  4. Append result to scan.provider_results
  5. Write next_provider_scheduled_at + current_provider to scan record (DB)
  6. Publish message to next provider's topic with attempt = 1
  7. Return nil  ← consumer worker commits offset
```

**Return value semantics:**

| Return value | Meaning | Consumer worker action |
|---|---|---|
| `nil` | Success | Commit offset |
| `ExternalCapacityError` | External service is full; back off | Pause partition, do not commit, do not increment attempt |
| `error` (any other) | Processing failure | Retry path or DLT (see §5.4) |

**Responsibility split:**
- The **provider** is responsible for steps 1–7: doing the work, persisting results, and scheduling the next step. It classifies its return value but has no awareness of retry counts, DLT logic, or partition pausing.
- The **consumer worker** is responsible for acting on the return value: committing offsets, re-publishing with incremented attempts, pausing partitions, and publishing to the DLT (see §5.4).

**Idempotency rule:** The guard at step 1 means a provider re-invoked after a pause or retry sees an existing `provider_results` entry and jumps directly to re-publishing the next provider's message. This is safe and correct — the downstream provider is also idempotent.

### 6.2 Provider Descriptions

#### `InitScanProvider`
- Input topic: `init-scan`
- Logic: Validates that `files` and `scans` documents exist and are consistent. For `s3_url` ingestion, performs a fresh S3 `HeadObject` accessibility check; if the URL is no longer reachable the scan is failed immediately with an appropriate provider result.
- Schedules: `FileTypeScanProvider` → topic `file-type-scan`

#### `FileTypeScanProvider`
- Input topic: `file-type-scan`
- Logic: Accesses the file (S3 download for `upload` ingestion; direct access via `source_url` for `s3_url` ingestion), checks magic bytes against declared extension/MIME type.
- Disk space: If the provider must write the file to local disk for analysis, it checks available disk space first and aborts (retryable error) if insufficient.
- Records: match/mismatch result.
- Schedules: `OpswatScanInitProvider` → topic `opswat-scan-init`
  (Order of AV providers **[TBD]** — may run in parallel or sequentially.)

#### `OpswatScanInitProvider`
- Input topic: `opswat-scan-init`
- Logic: Submits file to Opswat MetaDefender API.
- Disk space: Checks disk space before writing file to filesystem if required.
- Stores: Opswat job ID in scan record; sets `status = awaiting_external`.
- Post-submit: Writes a `pending_external_jobs` record so the poll job (§7.2) can track it.
- Backpressure: If Opswat responds with `429 Too Many Requests` or a queue-full error, returns `ExternalCapacityError` with `RetryAfter` taken from the `Retry-After` response header (or `EXTERNAL_BACKPRESSURE_DEFAULT_PAUSE_SECONDS` if absent). The consumer worker pauses the partition; the submission is retried after the pause without consuming the retry budget.
- Does **not** publish to Kafka on success. Result is triggered by either:
  - Webhook (§4.5) — immediate Kafka publish.
  - Delayed poll job (§7.1) — fallback Kafka publish.

#### `OpswatScanResultProvider`
- Input topic: `opswat-scan-result`
- Logic: Fetches scan result from Opswat. If not ready, reschedules itself after a configurable delay **[TBD]**.
- Records: Full Opswat result payload.
- Schedules: `ClamScanInitProvider` → topic `clam-scan-init`

#### `ClamScanInitProvider`
- Input topic: `clam-scan-init`
- Logic: Submits file to ClamAV daemon (connection model **[TBD]** — TCP vs. Unix socket).
- Disk space: Checks disk space before writing file to filesystem if required.
- Stores: ClamAV job/request identifier; writes a `pending_external_jobs` record.
- Backpressure: If ClamAV signals it cannot accept more work (connection refused, queue-full response), returns `ExternalCapacityError`. The consumer worker pauses the partition for `EXTERNAL_BACKPRESSURE_DEFAULT_PAUSE_SECONDS` (ClamAV does not return a `Retry-After` equivalent).
- Does **not** publish to Kafka on success. Result is triggered by poll job (§7.1).

#### `ClamScanResultProvider`
- Input topic: `clam-scan-result`
- Logic: Retrieves ClamAV result. If not ready, reschedules with configurable delay **[TBD]**.
- Records: ClamAV result.
- Schedules: `FinalizeScanProvider` → topic `finalize-scan`

#### `FinalizeScanProvider`
- Input topic: `finalize-scan`
- Logic: Aggregates all provider results; determines final verdict (`clean`, `infected`, `error`, `unknown`).
- Writes: `verdict` and `status = completed` to `scans` document.
- Schedules: nothing (terminal provider).

**Open questions:**
- `[TBD]` Whether Opswat and ClamAV run sequentially (as above) or can be parallelized (fan-out/fan-in pattern).
- `[TBD]` Verdict aggregation logic — does a single `infected` result from any provider override all others?
- `[TBD]` ClamAV deployment model: sidecar, separate service, socket vs. TCP.
- `[TBD]` Opswat API version and endpoint base URL.
- `[TBD]` Whether additional providers can be added via config without code changes.

---

## 7. Background Jobs

### 7.1 Delayed External Result Poll Job

**Purpose:** For providers that submit async jobs to external services (Opswat, ClamAV), poll for completion as a fallback when no webhook fires.

**Mechanism:** A `pending_external_jobs` collection tracks outstanding external jobs. Each document references a `scan_id`, the external job ID, the scanner type, and a `poll_after` timestamp. The job queries for documents where `poll_after ≤ now`, checks job status at the external scanner, and on completion publishes to the appropriate Kafka result topic and removes the pending record. On a "not ready yet" response, the document's `poll_after` is updated to `now + EXTERNAL_POLL_INTERVAL_SECONDS` and left in the collection.

**Back-off strategy:** Fixed interval, configured via `EXTERNAL_POLL_INTERVAL_SECONDS`. No exponential back-off.

**Maximum poll attempts:** There is no poll attempt cap. A `pending_external_jobs` record that never resolves indicates a genuine external-service failure. The stuck scan monitor (§7.2) will detect the parent scan exceeding the staleness threshold and emit an alert for operator investigation.

**Self-healing:** The poll job is stateless and re-entrant. If the application restarts, the job re-queries `pending_external_jobs WHERE poll_after ≤ now` and resumes without any special recovery logic. If the job crashes between publishing to Kafka and deleting the `pending_external_jobs` record, the next run re-publishes; the downstream provider is idempotent and handles the duplicate safely.

### 7.2 Stuck Scan Monitor

**Purpose:** Detect scans that have not progressed past a threshold age and surface them for operator visibility. This is a **monitoring-only** job — it does not attempt to heal or reschedule.

**Rationale:** Under normal operation, Kafka at-least-once delivery and the poll job (§7.1) ensure all scans progress without intervention. A scan that nonetheless exceeds the threshold indicates an unexpected condition (bug, persistent infrastructure failure, data inconsistency) that requires human investigation, not an automated retry that could mask the root cause.

**Detection criteria:** A scan is considered stuck when:
- `status` is `pending`, `in_progress`, or `awaiting_external`, AND
- `current_provider_started_at` is older than `STUCK_SCAN_THRESHOLD_SECONDS`.

**Action:**
- Log a `WARN` entry per stuck scan, including `scan_id`, `current_provider`, `status`, and age.
- Increment the `scan_stuck_total` Prometheus counter (see §8.2). This counter is the intended alert target in a monitoring system.
- No Kafka messages are published. No DB documents are modified.

**Run interval:** Configurable via `STUCK_SCAN_MONITOR_INTERVAL_SECONDS`.

---

## 8. Observability

### 8.1 Structured Logging

- All log statements are structured key-value pairs using `go.uber.org/zap`.
- Default output format: **JSON**.
- Format is switchable via `LOG_FORMAT` (`json` or `text`).
- Every log line must include at minimum: `timestamp`, `level`, `service`, `component` (provider or handler name), `scan_id` (when applicable), `file_id` (when applicable), `message`.
- Log levels: `DEBUG`, `INFO`, `WARN`, `ERROR`. Global level configured via `LOG_LEVEL` **[TBD: per-component overrides]**.

**Events that must be logged (minimum):**

| Event | Level |
|---|---|
| File received (ingestion type, file name, size) | INFO |
| S3 accessibility check start / result (s3_url path) | INFO |
| S3 upload start / complete / fail (upload path) | INFO / ERROR |
| DB record created (file, scan) | INFO |
| Kafka message produced (topic, scan_id) | INFO |
| Kafka message consumed (topic, scan_id, attempt) | INFO |
| Provider started / completed | INFO |
| Provider failed, retry scheduled (scan_id, provider, attempt, next_attempt, error) | WARN |
| Provider failed, max retries reached, sending to DLT (scan_id, provider, attempt, error) | ERROR |
| External capacity signal received, partition paused (scan_id, provider, topic, partition, retry_after) | WARN |
| Partition resumed after backpressure pause (topic, partition, paused_duration) | INFO |
| Disk space check (provider, available, required) | DEBUG |
| Disk space check failed (provider, scan_id) | WARN |
| Stuck scan detected (scan_id, current_provider, status, age) | WARN |
| Webhook received (type, external job ID) | INFO |
| External job polled (scanner, job_id, status) | DEBUG |
| Scan finalized (scan_id, verdict, duration_ms) | INFO |

### 8.2 Prometheus Metrics

All metrics are labeled at minimum with `provider` (where applicable) and `status` (`success` / `error`).

| Metric | Type | Description |
|---|---|---|
| `file_receive_total` | Counter | Files received via HTTP, labeled by `ingestion_type` |
| `file_receive_duration_seconds` | Histogram | End-to-end HTTP handler duration, labeled by `ingestion_type` |
| `file_upload_s3_duration_seconds` | Histogram | S3 upload duration (upload path only) |
| `file_s3_accessibility_check_duration_seconds` | Histogram | S3 HeadObject check duration (s3_url path only) |
| `scan_provider_runs_total` | Counter | Provider executions, labeled by `provider` and `status` |
| `scan_provider_duration_seconds` | Histogram | Provider execution duration, labeled by `provider` |
| `scan_kafka_produce_total` | Counter | Kafka messages produced, labeled by `topic` and `status` |
| `scan_kafka_consume_total` | Counter | Kafka messages consumed, labeled by `topic` |
| `scan_kafka_retry_total` | Counter | Retry re-publishes by the consumer worker, labeled by `topic`; each increment means a message was committed and re-queued with `attempt+1` |
| `scan_dlt_total` | Counter | Messages sent to the dead-letter topic, labeled by `original_topic`; intended as a high-priority alert target |
| `scan_stuck_total` | Counter | Scans detected as stuck by the monitor, labeled by `current_provider`; intended as an alert target |
| `scan_finalized_total` | Counter | Completed scans, labeled by `verdict` |
| `scan_duration_seconds` | Histogram | Total scan duration from creation to finalization |
| `external_scanner_request_duration_seconds` | Histogram | API call duration, labeled by `scanner` and `operation` |
| `external_backpressure_total` | Counter | External capacity signals received, labeled by `scanner`; each increment means a partition was paused |
| `external_backpressure_pause_duration_seconds` | Histogram | Actual pause duration per backpressure event, labeled by `scanner` |
| `http_requests_in_flight` | Gauge | Current number of HTTP requests actively being served; primary HPA signal for `scanner-api` |

**Open questions:**
- `[TBD]` Histogram bucket boundaries.
- `[TBD]` Metrics endpoint authentication (none vs. basic auth vs. network policy).

---

## 9. Configuration

All configuration via environment variables. No config file; no hardcoded values.

### 9.1 Environment Variables

| Variable | Type | Description |
|---|---|---|
| `MONGODB_URI` | string | MongoDB connection string |
| `MONGODB_DATABASE` | string | Database name |
| `S3_ENDPOINT` | string | S3 / MinIO endpoint URL |
| `S3_BUCKET` | string | Bucket for uploaded files (upload path) |
| `S3_ACCESS_KEY` | string | S3 access key |
| `S3_SECRET_KEY` | string | S3 secret key |
| `KAFKA_BROKERS` | string | Comma-separated broker addresses |
| `KAFKA_CONSUMER_GROUP_PREFIX` | string | Prefix for all consumer group IDs (e.g. `prod`) |
| `KAFKA_MAX_RETRIES` | int | Max Kafka delivery retries per message before DLT |
| `WORKER_COUNT_<TOPIC>` | int | Goroutine worker count per topic (e.g. `WORKER_COUNT_FILE_TYPE_SCAN=4`) |
| `OPSWAT_API_URL` | string | Opswat MetaDefender base URL |
| `OPSWAT_API_KEY` | string | Opswat API key |
| `SERVICE_BASE_URL` | string | Public base URL of this service, used to construct webhook callback URLs (e.g. `https://scanner.example.com`) |
| `KAFKA_SCHEMA_REGISTRY_URL` | string | Confluent Schema Registry URL for Avro serialisation |
| `CLAMD_HOST` | string | ClamAV daemon host |
| `CLAMD_PORT` | int | ClamAV daemon port |
| `STUCK_SCAN_THRESHOLD_SECONDS` | int | Age at which a non-terminal scan is considered stuck and logged |
| `STUCK_SCAN_MONITOR_INTERVAL_SECONDS` | int | Interval between stuck scan monitor runs |
| `EXTERNAL_POLL_INTERVAL_SECONDS` | int | Fixed interval between external job status polls (Opswat, ClamAV) |
| `EXTERNAL_BACKPRESSURE_DEFAULT_PAUSE_SECONDS` | int | Partition pause duration when an external service signals capacity limits and no `Retry-After` header is present |
| `FILE_MAX_SIZE_BYTES` | int64 | Maximum accepted file size (checked after decode for upload path) |
| `FILE_RECORD_TTL_DAYS` | int | How many days a `files` DB record is retained (MongoDB TTL index) |
| `LOG_LEVEL` | string | `debug`, `info`, `warn`, or `error` |
| `LOG_FORMAT` | string | `json` (default) or `text` |
| `ENCRYPTION_KEYS` | JSON string | Array of key objects: `[{"key_id":"v1","key":"<base64>"},…]` |
| `ENCRYPTION_ACTIVE_KEY_ID` | string | Key ID to use for all new encryptions (must exist in `ENCRYPTION_KEYS`) |

### 9.2 Key Rotation Procedure

1. Generate a new AES-256 key (32 random bytes, base64-encoded).
2. Append a new entry to `ENCRYPTION_KEYS` with a new `key_id`.
3. Update `ENCRYPTION_ACTIVE_KEY_ID` to the new `key_id`.
4. Restart the application.
5. Existing records encrypted with old keys remain readable (old keys stay in `ENCRYPTION_KEYS`). New records use the new key.
6. Old keys may be removed from `ENCRYPTION_KEYS` only after all records referencing them have expired (per `FILE_RECORD_TTL_DAYS`) or have been re-encrypted.

---

## 10. Deployment Architecture

The system is split into two independent Kubernetes Deployments built from the **same container image**. A `SERVICE_MODE` environment variable controls which components start at runtime (`api`, `worker`, or `all` for local development).

### 10.1 `scanner-api`

**Runs:** Gin HTTP server only — all endpoints (§4), Prometheus `/metrics` endpoint.  
**Does not run:** Kafka consumers, background jobs.

**Rationale:** Upload traffic is bursty and user-driven. Scaling decisions must be made independently of the Kafka partition ceiling that bounds the worker. Separating the two runtimes removes that ceiling from the API's scaling path entirely.

**HPA strategy — KEDA Prometheus scaler:**

The primary scaling signal is `http_requests_in_flight` — the number of requests being actively served at any moment. Each in-flight upload holds a goroutine, an S3 multipart session, a MongoDB connection, and a Kafka producer slot. This metric captures genuine resource pressure regardless of whether requests are fast (S3 URL check) or slow (large multipart upload), and is completely unaffected by S3 or Kafka latency masking it.

CPU and memory are explicitly excluded as scaling signals: the upload handlers are I/O-bound and stream bytes without buffering, so both metrics stay near zero under high concurrency.

```
Primary trigger (KEDA Prometheus):
  metric:    sum(http_requests_in_flight{deployment="scanner-api"})
  threshold: SCANNER_API_INFLIGHT_THRESHOLD (e.g. 40)
  logic:     desiredReplicas = ceil(total_in_flight / threshold)

Secondary trigger (KEDA Prometheus):
  metric:    sum(rate(file_receive_total{deployment="scanner-api"}[1m]))
  threshold: SCANNER_API_RPS_THRESHOLD (e.g. 20 req/s)
  logic:     forward-looking; scales before in-flight builds up under steady load
```

Both triggers are evaluated by KEDA simultaneously; whichever produces the higher replica count wins.

| Parameter | Value |
|---|---|
| Min replicas | 2 (availability — always at least one pod per zone) |
| Max replicas | No hard ceiling (no partition constraint) |
| Scale-down stabilisation | 300s (avoid thrashing after a burst drains) |

**Middleware:** A Gin middleware increments `http_requests_in_flight` on request entry and decrements it on return (including panics via `defer`). The middleware is applied globally.

### 10.2 `scanner-worker`

**Runs:** All Kafka consumer goroutines (§5.3), delayed external result poll job (§7.1), stuck scan monitor (§7.2).  
**Does not run:** HTTP server.

**Rationale:** Worker throughput is bounded by Kafka partition count, not by traffic volume. Scaling decisions are driven by message queue depth, not request rate. Background jobs run in every worker pod — this is safe because all providers are idempotent and the poll job producing duplicate Kafka messages is handled correctly by idempotent downstream consumers.

**HPA strategy — KEDA Kafka scaler:**

Consumer group lag on the **synchronous** processing topics is the scaling signal. These are the topics where adding consumers directly increases throughput:

| Topic | Included in HPA signal? | Reason |
|---|---|---|
| `init-scan` | ✓ | Synchronous; more consumers = more throughput |
| `file-type-scan` | ✓ | Synchronous; S3 download is I/O-bound but parallelisable |
| `opswat-scan-init` | ✓ | Synchronous submission; more consumers = more parallel submissions |
| `opswat-scan-result` | ✗ | Messages only arrive when Opswat is done; lag near-zero always |
| `clam-scan-init` | ✓ | Synchronous submission |
| `clam-scan-result` | ✗ | Messages only arrive when ClamAV is done; lag near-zero always |
| `finalize-scan` | ✓ | Synchronous; fast but parallelisable |

KEDA evaluates a ScaledObject per included topic and takes the maximum desired replica count across all of them.

```
Per-topic trigger (KEDA Kafka):
  consumerGroup: {KAFKA_CONSUMER_GROUP_PREFIX}-{topic}
  lagThreshold:  SCANNER_WORKER_LAG_THRESHOLD (e.g. 50 messages)
  logic:         desiredReplicas = ceil(lag / lagThreshold), capped at partitionCount
```

| Parameter | Value |
|---|---|
| Min replicas | 1 (background jobs must always run) |
| Max replicas | Partition count of the most-partitioned included topic |
| Scale-down stabilisation | 120s |

**Partition ceiling:** When `desiredReplicas` would exceed the partition count, adding more pods produces idle consumer goroutines on that topic. The correct response at that point is to increase partition count, not replicas. The ceiling is enforced by KEDA's `maxReplicaCount` which must be kept in sync with partition configuration.

**`WORKER_COUNT_<TOPIC>` vs. replica count:** Each pod runs `WORKER_COUNT_<TOPIC>` goroutines per topic. With `WORKER_COUNT_FILE_TYPE_SCAN=2` and 3 pods, there are 6 goroutines competing for `file-type-scan` partitions. Effective parallelism is still capped at partition count. Keep `WORKER_COUNT_<TOPIC>` at 1 when using HPA — let replica count drive parallelism, not goroutine count per pod.

### 10.3 Shared Infrastructure

Both deployments connect to the same MongoDB cluster, Kafka cluster, and S3 endpoint. They use the same environment variables (§9.1) with the exception of mode-specific variables:

| Variable | `scanner-api` | `scanner-worker` |
|---|---|---|
| `WORKER_COUNT_<TOPIC>` | Not used | Required |
| `STUCK_SCAN_THRESHOLD_SECONDS` | Not used | Required |
| `STUCK_SCAN_MONITOR_INTERVAL_SECONDS` | Not used | Required |
| `EXTERNAL_POLL_INTERVAL_SECONDS` | Not used | Required |
| `EXTERNAL_BACKPRESSURE_DEFAULT_PAUSE_SECONDS` | Not used | Required |
| `CLAMD_HOST` / `CLAMD_PORT` | Not used | Required |
| `FILE_MAX_SIZE_BYTES` | Required | Not used |
| `SCANNER_API_INFLIGHT_THRESHOLD` | Required (KEDA) | Not used |
| `SCANNER_API_RPS_THRESHOLD` | Required (KEDA) | Not used |
| `SCANNER_WORKER_LAG_THRESHOLD` | Not used | Required (KEDA) |

---

## 11. Non-Functional Requirements

| Requirement | Specification |
|---|---|
| Atomicity | All three upload handlers clean up DB records and S3 objects on Kafka publish failure and return `500`; Kafka at-least-once delivery handles all mid-chain failures; no self-healing job is required for the processing chain |
| Idempotency | Each provider must be safe to re-run on the same `scan_id` |
| Retry limits | `KAFKA_MAX_RETRIES` attempts per provider; on failure the consumer worker commits the offset and re-publishes with `attempt+1` to avoid partition starvation; at max retries the message goes to `scan-dead-letter` and the scan is marked `failed` |
| Throughput scaling | Increase `WORKER_COUNT_<TOPIC>` and Kafka partition count; no code changes needed |
| Availability | Two independent Kubernetes Deployments (`scanner-api`, `scanner-worker`); `scanner-api` min 2 replicas, scaled by KEDA on `http_requests_in_flight`; `scanner-worker` min 1 replica, scaled by KEDA on Kafka consumer group lag; both are stateless and horizontally scalable |
| Security | Archive passwords encrypted with AES-256-GCM; key rotation supported; Opswat callbacks use per-scan unguessable webhook URLs |
| Observability | 100% of processing events visible in structured logs; Prometheus metrics at every processing boundary |
| Disk safety | Any provider that writes files to disk must check available space before doing so |

---

## 12. Open Decisions Index

> Items resolved in this revision are removed. Remaining items are renumbered.

1. **Upload response shape** — exact JSON body for `POST /files`, `POST /files/b64`, and `POST /files/url` beyond `scan_id`.
2. **Kafka topic naming convention** — env prefix, versioning scheme.
3. **AV provider execution order** — sequential chain (current spec) vs. parallel fan-out with fan-in before `FinalizeScanProvider`.
4. **Verdict aggregation logic** — does a single `infected` from any provider override all others?
5. **ClamAV deployment model** — sidecar vs. separate service; TCP vs. Unix socket.
6. **Opswat API version and endpoint base URL** — to be confirmed with integration docs.
7. **Log level per-component overrides** — global `LOG_LEVEL` only for now; per-component may be added later.
8. **Prometheus histogram bucket boundaries** — to be defined after initial performance profiling.
9. **Authentication / authorization on upload endpoints** — deferred from first delivery; model TBD.
10. **Long backpressure pause and Kafka rebalance** — if `EXTERNAL_BACKPRESSURE_DEFAULT_PAUSE_SECONDS` exceeds `max.poll.interval.ms`, Kafka will consider the consumer dead and trigger a group rebalance. Two options: (a) cap pause duration below `max.poll.interval.ms` and rely on multiple pause cycles for extended outages; (b) actively leave the consumer group on a long pause and rejoin when ready. Trade-offs around rebalance cost and partition assignment stability are not yet evaluated.
11. **KEDA ScaledObject thresholds** — `SCANNER_API_INFLIGHT_THRESHOLD`, `SCANNER_API_RPS_THRESHOLD`, and `SCANNER_WORKER_LAG_THRESHOLD` default values to be determined from load testing. Scale-down stabilisation windows (300s for API, 120s for worker) should be validated against observed traffic patterns.
