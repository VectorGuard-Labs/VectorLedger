# VectorLedger — Production Operations Runbook

**Version:** 2.5.5  
**Audience:** System administrators and on-call engineers responsible for deployed VectorLedger instances.

This is the operator bible for VectorLedger. Read it end-to-end before going to production.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Installation and Upgrade Procedures](#2-installation-and-upgrade-procedures)
3. [Starting and Stopping](#3-starting-and-stopping)
4. [Configuration Reference](#4-configuration-reference)
5. [CLI Command Reference](#5-cli-command-reference)
6. [Health Checks and Monitoring](#6-health-checks-and-monitoring)
7. [Backup and Restore](#7-backup-and-restore)
8. [Key Rotation](#8-key-rotation)
9. [Replication Setup](#9-replication-setup)
10. [HSM Integration](#10-hsm-integration)
11. [pgwire Setup](#11-pgwire-setup)
12. [MCP Server Setup](#12-mcp-server-setup)
13. [User Management](#13-user-management)
14. [License Management](#14-license-management)
15. [Compliance Rules and Reports](#15-compliance-rules-and-reports)
16. [Audit Report Generation and Log Management](#16-audit-report-generation-and-log-management)
17. [Self-Test](#17-self-test)
18. [Security Hardening Checklist](#18-security-hardening-checklist)
19. [Performance Tuning](#19-performance-tuning)
20. [Failure Modes and Recovery](#20-failure-modes-and-recovery)
21. [SQL Syntax Notes and Client Compatibility](#21-sql-syntax-notes-and-client-compatibility)
22. [Benchmarking](#22-benchmarking)
23. [Recovery Point and Time Objectives](#23-recovery-point-and-time-objectives)
24. [Browser Investigation Gateway](#24-browser-investigation-gateway)

---

## 1. Architecture Overview

```
┌──────────────────────────────────────────────────────────┐
│  vledger process                                         │
│                                                          │
│  Port 5433 — Native TLS (JSON protocol)                  │
│  Port 5432 — PostgreSQL wire protocol (--pgwire)         │
│  Port 9090 — Prometheus metrics (--metrics-addr)         │
│  Port 5434 — WAL replication (if replication.json exists)│
│  Port 3000 — MCP server HTTP+SSE (vledger mcp)           │
└──────────────────┬───────────────────────────────────────┘
                   │
        Optional:  │  Port 8088 — Browser investigation gateway
                   │  (gateway/server.mjs, Node 18+, read-only HTTP)
                   │
   ┌───────────────┴────────────────────┐
   │  vledger-data/                     │
   │  ├── wal/          WAL segments    │
   │  ├── pages/        Encrypted pages │
   │  ├── indexes/      SQLite indexes  │
   │  ├── catalog/      Users, metadata │
   │  ├── audit/        WORM log        │
   │  ├── keys/         Key config      │
   │  ├── foureyes/     Approval queue  │
   │  └── snapshots/    Backups         │
   └────────────────────────────────────┘
                   │
   ┌───────────────┴────────────────┐
   │  PyHSM daemon (port 8443 mTLS) │
   │  Master key sealed inside      │
   └────────────────────────────────┘
```

### Key Invariants

- Only one `vledger` process may open a data directory at a time (enforced by an advisory file lock).
- PyHSM must be reachable before `vledger start` — startup **fails closed** if PyHSM is down. This is intentional.
- The WORM audit log is append-only and fsync'd on every write.
- TLS 1.3 is mandatory on all connections (native and pgwire). Plain-text is rejected.

### Data Flow

```
Client → TLS 1.3 → vledger-server → SQL parse/plan/execute → vledger-ledger
                                                              ↓
                                                         vledger-wal (fsync)
                                                              ↓
                                                         vledger-pages (AES-256-GCM)
                                                              ↓
                                                         vledger-audit (WORM)

Browser → HTTP(S) → gateway/server.mjs → TLS 1.3 → vledger-server
  The gateway serves index.html and fixed read-only SQL. It holds no passwords
  and writes nothing; the ledger remains the source of truth.
```

---

## 2. Installation and Upgrade Procedures

### Install via Script

**macOS / Linux:**
```bash
curl --proto '=https' --tlsv1.2 -sSf \
  https://raw.githubusercontent.com/VectorGuard-Labs/VectorLedger/main/install.sh | bash
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/VectorGuard-Labs/VectorLedger/main/install.ps1 | iex
```

### Install from Release Binary

Download from the [GitHub Releases page](https://github.com/VectorGuard-Labs/VectorLedger/releases/tag/v2.5.5):

| Platform | Filename | wget |
|---|---|---|
| Linux x86_64 (glibc) | `vledger-v2.5.5-linux-x86_64.tar.gz` | `wget https://github.com/VectorGuard-Labs/VectorLedger/releases/download/v2.5.5/vledger-v2.5.5-linux-x86_64.tar.gz` |
| Linux x86_64 **musl** (fully static) | `vledger-v2.5.5-linux-x86_64-musl.tar.gz` | `wget https://github.com/VectorGuard-Labs/VectorLedger/releases/download/v2.5.5/vledger-v2.5.5-linux-x86_64-musl.tar.gz` |
| Linux ARM64 (glibc) | `vledger-v2.5.5-linux-aarch64.tar.gz` | `wget https://github.com/VectorGuard-Labs/VectorLedger/releases/download/v2.5.5/vledger-v2.5.5-linux-aarch64.tar.gz` |
| Linux ARM64 **musl** (fully static) | `vledger-v2.5.5-linux-aarch64-musl.tar.gz` | `wget https://github.com/VectorGuard-Labs/VectorLedger/releases/download/v2.5.5/vledger-v2.5.5-linux-aarch64-musl.tar.gz` |
| macOS x86_64 | `vledger-v2.5.5-macos-x86_64.tar.gz` | `wget https://github.com/VectorGuard-Labs/VectorLedger/releases/download/v2.5.5/vledger-v2.5.5-macos-x86_64.tar.gz` |
| macOS ARM64 (Apple Silicon) | `vledger-v2.5.5-macos-aarch64.tar.gz` | `wget https://github.com/VectorGuard-Labs/VectorLedger/releases/download/v2.5.5/vledger-v2.5.5-macos-aarch64.tar.gz` |

> **musl builds:** The `*-musl` binaries are fully statically linked — they have no dependency on glibc and run on any Linux distribution, including Alpine, distroless containers, and systems with older glibc versions. Use them for containerised deployments.

**Verify before deploying:**
```bash
# Linux — checks the archives you downloaded; the others are skipped
sha256sum -c --ignore-missing vledger-v2.5.5-checksums.txt

# macOS
shasum -a 256 -c --ignore-missing vledger-v2.5.5-checksums.txt
```

Each line must end in `OK`. Download the checksums file from the release page over HTTPS. v2.5.5 is published with SHA-256 checksums and a CycloneDX SBOM; it has no cosign signatures, so there are no `.sig` files to verify.

### Build from Source

Prerequisites: Rust toolchain 1.80+

```bash
git clone https://github.com/VectorGuard-Labs/VectorLedger.git
cd VectorLedger
cargo build --release
# Binary: target/release/vledger
```

### Upgrade Procedure

1. **Stop the server gracefully:**
   ```bash
   kill -TERM $(cat /var/run/vledger.pid)
   timeout 60 tail --pid=$(cat /var/run/vledger.pid) -f /dev/null
   ```

2. **Take a backup before upgrading:**
   ```bash
   ./vledger backup --data-dir /var/lib/vledger/data \
     --output /var/lib/vledger/backups/pre-upgrade-$(date +%Y%m%d).tar
   ```

3. **Replace the binary:**
   ```bash
   cp target/release/vledger /opt/vledger/bin/vledger
   ```

4. **Run migrations if needed** (check release notes):
   ```bash
   # Only required when upgrading from pre-SQLite-index versions
   vledger migrate-to-sqlite --data-dir /var/lib/vledger/data
   ```

5. **Start the server and verify:**
   ```bash
   vledger start --data-dir /var/lib/vledger/data --pgwire &
   vledger sql --username admin --query "SELECT VERIFY_CHAIN()"
   ```

> **v2.1.0 upgrade notes:**
>
> **No schema migrations or data directory changes.** Existing v1.9.5 data directories and archives remain valid. The ledger's stored rows are unchanged; the new `ledger` and `accounts` columns are computed at query time.
>
> **Browser investigation UI is now ledger-backed.** `index.html` uses `gateway/server.mjs` (Node 18+, no dependencies) to read a running ledger. The gateway sends only fixed, validated `SELECT`/`VERIFY_*`/`MERKLE_ROOT` statements and never writes. Start it after `vledger start`; see [Section 24](#24-browser-investigation-gateway).
>
> **New SQL projection columns.** `SELECT * FROM ledger` now also returns `effective_status`, `reverses_entry_id`, `reversed_by`, `approved_by`, and `prev_hash`. `SELECT * FROM accounts` now also returns `require_non_negative_balance`, `exposure_limit`, `require_four_eyes`, `legal_hold`, `parent_id`, and `created_at`. Existing column order is preserved; callers that use `SELECT *` should select explicit columns if they depend on position.
>
> **New tests and CI job.** Run gateway tests with `node --test gateway/server.test.mjs`. CI now has a `Browser gateway` job in addition to Rust and SDK tests.
>
> **v1.8.0 upgrade notes:**
>
> **No schema migrations or data directory changes.** This is a documentation, security-hygiene, and banking connector release. No `vledger migrate-*` commands are required.
>
> **Three new crates added:** `vledger-banking-core`, `vledger-banno-connector`, and `vledger-ingest` are new workspace members. They do not affect the core `vledger` binary or any existing data directories. Build from source with `cargo build --release` as usual — the new crates compile automatically.
>
> **`vledger ingest` subcommand:** The ingestion pipeline is now a first-class subcommand of the main `vledger` binary — `vledger ingest` — alongside `vledger start` and `vledger mcp`. There is no separate `vledger-ingest` binary to deploy. The `vledger-ingest` crate is a library that powers this subcommand.
>
> **Repository URL changed:** If you have scripts that reference `https://github.com/pavondunbar/VectorLedger`, update them to `https://github.com/VectorGuard-Labs/VectorLedger`. The old URL redirects but will not redirect indefinitely.
>
> **Go client module path:** Update `go.mod` imports from `github.com/pavondunbar/VectorLedger/clients/go/vledger` to `github.com/VectorGuard-Labs/VectorLedger/clients/go/vledger` and run `go mod tidy`.
>
> **v1.6.6 upgrade notes:**
>
> **SQLite schema migration (version 1 → 2):** On first start after upgrading, the server automatically runs a one-time migration that adds CHECK constraints (`sequence > 0`, status enum, `length(content_hash) = 64`, `length(chain_hash) = 64`) and two append-only guard triggers (`BEFORE UPDATE` / `BEFORE DELETE` on the `entries` table) to the SQLite index. The migration is atomic and crash-safe. Expect a brief pause proportional to the number of entries. After startup confirm it ran: `vledger sql --query "PRAGMA user_version"` should return `2`.
>
> **Reconciliation persistence:** `vledger reconcile` now persists every run as an append-only `ReconciliationRecord` to the WAL (table_id=4). The output includes a `run_id` and `run_at` timestamp. History survives restarts and is rebuilt deterministically from WAL replay.
>
> **Alert channels:** A new `catalog/alerts.json` configuration file lets you route critical alerts (chain integrity failures, financial invariant violations, retention evaluations) to Slack, PagerDuty, Teams, or any generic webhook. See the [Alert Channels](#alert-channels) section below. If `alerts.json` is absent, behaviour is unchanged — alerts continue to appear in `tracing::error!` logs and Prometheus metrics only.
>
> **Retention scheduling:** The server now runs a daily background evaluation of `catalog/retention_policy.json`. Each evaluation writes a `RETENTION_EVAL` event to the WORM audit log, documenting compliance posture. No data is deleted — the ledger is append-only WORM by design.
>
> **Snapshot isolation:** `LedgerStore::current_snapshot()`, `balance_at_snapshot()`, and `entries_at_snapshot()` are new public methods for point-in-time consistent reads. Existing code is unaffected.
>
> **v1.5.7 upgrade notes:**
>
> **SQLite schema migration (version 0 → 1):** On first start after upgrading from any version prior to v1.5.7, the server automatically runs a one-time migration that adds a `UNIQUE(idempotency_key)` constraint to the `entries` table. The migration is atomic and crash-safe — if it is interrupted, it rolls back and retries on the next start. No manual steps are required. Expect a brief pause on startup proportional to the number of entries (~1–5 seconds for most deployments; up to ~2 minutes for 25M+ entries). The migration is logged as `schema migration 0→1: adding UNIQUE(idempotency_key)` at INFO level.
>
> **jemalloc allocator:** The release binary now uses jemalloc (`tikv-jemallocator`) on Linux and macOS. No configuration is required — it is the default allocator. This eliminates the ~7 GB RSS accumulation that occurred during large WAL recovery (25M+ records) when using ptmalloc.
>
> **Backup subsystem:** Plaintext backup paths have been structurally removed. Any code that called the old `create_backup()` or `create_backup_audited()` functions (now deprecated and always returning `Err`) must be updated to call `create_backup_encrypted()` instead. The `vledger backup` CLI command is unaffected — it has always used the encrypted path.
>
> **Four-eyes queue file permissions:** Files in `vledger-data/foureyes/` are now created at mode `0o600` immediately on first write. Existing queue files are unaffected; their permissions may need to be corrected manually on existing deployments: `chmod 600 /var/lib/vledger/data/foureyes/*.jsonl`.

---

## 3. Starting and Stopping

### Recommended Production Start Command

```bash
nohup /opt/vledger/bin/vledger start \
  --data-dir /var/lib/vledger/data \
  --bind 0.0.0.0:5433 \
  --pgwire \
  --wal-sync-mode group_commit \
  --group-commit-delay-ms 2 \
  --max-connections 200 \
  --query-timeout-ms 30000 \
  --metrics-addr 0.0.0.0:9090 \
  >> /var/log/vledger/server.log 2>&1 &

echo $! > /var/run/vledger.pid
```

> ⚠ **Network binding security notice:** Binding to `0.0.0.0` is required in many deployment architectures (behind a load balancer, inside a VPC) but must be paired with firewall rules.
>
> **Never expose ports 5432, 5433, 5434, or 9090 directly to the public Internet.**
> The optional browser gateway on port 8088 must also stay behind loopback or
> be bound with `GATEWAY_TLS_CERT` / `GATEWAY_TLS_KEY` and protected by network policy.
> See [Security Hardening Checklist](#18-security-hardening-checklist) for required firewall rules.

> **Note on `--with-proofs`:** The `MERKLE_ROOT(from_seq, to_seq)` SQL function is available at all times without any server flag. The `--with-proofs` flag is a separate, optional feature that causes every SELECT to automatically append a Merkle proof `NOTICE`. Add it only if you want automatic per-query proofs on every SELECT result. **The browser investigation gateway does not require it**: the gateway requests a proof for the entry lookup with `with_proof: true`, and R7 compares that proof with `MERKLE_ROOT(N, N)`. If a ledger returns no proof or the roots differ, the UI returns `STOP` or a Merkle failure rather than a guessed answer.

### Graceful Stop

```bash
kill -TERM $(cat /var/run/vledger.pid)

# Wait for clean shutdown (up to 60 seconds)
timeout 60 tail --pid=$(cat /var/run/vledger.pid) -f /dev/null
echo "Server stopped"
```

### Immediate Stop (data loss risk)

```bash
# Only use if graceful stop is stuck
kill -KILL $(cat /var/run/vledger.pid)
```

> ⚠ SIGKILL bypasses graceful shutdown, leaving WAL records not yet fsynced. WAL recovery will replay on next start, but transactions in the group-commit buffer may be lost. Never use SIGKILL in production unless the process is hung.

### Verify Server is Running

```bash
vledger status --data-dir /var/lib/vledger/data
```

---

## 4. Configuration Reference

### Directory Layout (after `vledger init`)

| Path | Contents |
|---|---|
| `vledger-data/wal/` | WAL segment files (64 MiB each, default) |
| `vledger-data/pages/` | AES-256-GCM encrypted database pages |
| `vledger-data/indexes/` | SQLite secondary indexes for sequence-range scans |
| `vledger-data/catalog/` | User accounts, metadata, VERSION file |
| `vledger-data/approval_policy.json` | Optional dual-approval thresholds (see Approval Workflow) |
| `vledger-data/audit/` | WORM audit log (`audit.log`) |
| `vledger-data/keys/` | Key source config (`key_source.json`), TLS cert/key |
| `vledger-data/foureyes/` | Approval queue for agent-prepared and four-eyes entries (JSONL, mode 0600) |
| `vledger-data/snapshots/` | Backup archives |

### `keys/key_source.json`

Metadata-only file — never contains the key itself.

**Environment variable backend (dev/CI only):**
```json
{ "backend": "env" }
```
Reads key from `VectorLedger_MASTER_KEY` environment variable.

**File backend (dev/CI only — server warns loudly at startup):**
```json
{ "backend": "file", "path": "./vledger-data/keys/master_key.hex" }
```

**HashiCorp Vault KV v2:**
```json
{
  "backend": "vault",
  "addr": "https://vault.internal.example.com:8200",
  "mount": "secret",
  "path": "vledger/master_key"
}
```
Reads `VAULT_TOKEN` from environment at runtime.

**AWS KMS:**
```json
{
  "backend": "aws_kms",
  "key_id": "arn:aws:kms:us-east-1:123456789012:key/mrk-abc123",
  "region": "us-east-1"
}
```

**PyHSM Model 1 (local Unix socket):**
```json
{
  "backend": "py_hsm",
  "socket_path": "/tmp/pyhsm.sock",
  "caller_id": "vledger",
  "timeout_ms": 5000,
  "max_retries": 3
}
```

**PyHSM Model 2 (remote mTLS — recommended for production):**
```json
{
  "backend": "remote_py_hsm",
  "endpoint": "https://pyhsm.internal.example.com:8443",
  "ca_cert": "/etc/vledger/pyhsm-ca.pem",
  "client_cert": "/opt/vledger/certs/client.crt",
  "client_key": "/opt/vledger/certs/client.key",
  "timeout_ms": 5000,
  "max_retries": 3,
  "caller_id": "vledger",
  "key_id": "vledger.master-key"
}
```

### `replication.json`

Place in the data directory to activate replication.

**Primary:**
```json
{
  "role": "primary",
  "replication_addr": "0.0.0.0:5434",
  "ack_timeout_ms": 5000,
  "heartbeat_interval_ms": 1000,
  "send_buffer_bytes": 67108864,
  "secret_path": null,
  "tls": {
    "enabled": true,
    "server_cert": "/etc/vledger/replication.crt",
    "server_key": "/etc/vledger/replication.key",
    "server_hostname": "vledger-primary",
    "ca_cert": null,
    "client_cert": null,
    "client_key": null
  }
}
```

**Replica:**
```json
{
  "role": "replica",
  "primary_addr": "10.0.1.10:5434",
  "reconnect_delay_ms": 500,
  "tls": {
    "enabled": true,
    "server_hostname": "vledger-primary",
    "ca_cert": "/etc/vledger/replication-ca.pem"
  }
}
```

### `license.json`

```json
{
  "licensee": "acme-corp",
  "email": "ops@acme.com",
  "tier": "growth",
  "issued_at": "2026-08-06",
  "expires_at": "2027-08-06",
  "features": ["pgwire", "replication", "compliance_report", "audit_export_unlimited", "agentic_ai"],
  "signature": "<hex Ed25519 signature>"
}
```

> **Install licenses with the CLI, never by copying the file.** `vledger license install` (or `vledger license sync`) verifies the signature and expiry, installs `license.json` atomically, and creates the signed Agent Query counter (`mcp_queries.json`). On Growth, a `license.json` copied into the data directory by hand leaves agentic AI blocked until `vledger license install` runs. Check the result with `vledger license`: a missing counter shows `Agent Qs : ⚠ BLOCKED`.

Running `vledger start` and `vledger mcp` processes re-read and re-verify this
file every five seconds. Pgwire and MCP entitlement changes take effect without
a restart. A renewal with identical entitlements updates the active snapshot
without restarting listeners. Replication is initialized at service startup.

### `catalog/retention_policy.json`

```json
{ "default_days": 0, "domain_overrides": {}, "updated_at": "2026-01-01T00:00:00Z" }
```

`default_days: 0` = keep forever. Set a positive integer to declare a retention period in days. A daily background task evaluates this policy and writes a `RETENTION_EVAL` audit event documenting compliance posture. Because the ledger is append-only (WORM), no data is deleted — the policy governs archival intent and the compliance paper trail.

Per-domain overrides:
```json
{ "default_days": 2555, "domain_overrides": { "staging": 90 }, "updated_at": "2026-01-01T00:00:00Z" }
```

### `catalog/alerts.json`

Optional. When present, alert channels are loaded at server startup. If absent, alerts appear only in `tracing::error!` logs and Prometheus metrics (existing behaviour).

```json
{
  "channels": [
    {
      "type": "webhook",
      "url": "https://hooks.slack.com/services/T.../B.../...",
      "min_severity": "warning"
    },
    {
      "type": "webhook",
      "url": "https://events.pagerduty.com/v2/enqueue",
      "min_severity": "critical"
    }
  ],
  "cooldown_seconds": 300
}
```

| Field | Values | Description |
|---|---|---|
| `type` | `"webhook"` | Channel type. `webhook` covers Slack, PagerDuty, Teams, and any generic JSON endpoint. |
| `url` | URL string | Webhook destination. Format auto-detected from host: `hooks.slack.com` → Slack format, `events.pagerduty.com` → PagerDuty v2, anything else → generic JSON. |
| `min_severity` | `"info"` \| `"warning"` \| `"critical"` | Alerts below this threshold are suppressed for this channel. |
| `cooldown_seconds` | integer ≥ 0 | Per-source cooldown between repeated alerts. `0` disables cooldown. Default: `300`. |

Alerts fired:

| Event | Severity | Source |
|---|---|---|
| Hash chain integrity failure | `critical` | `verify-chain-scheduler` (hourly) |
| Financial invariant violation | `critical` | `invariant-monitor` (every 15 min) |
| Retention policy evaluation | `warning` | `retention-scheduler` (daily) |

### `catalog/accounting_rules.json`

Array of rule versions:
```json
[
  { "version": "1.0", "description": "Initial rules", "effective_date": "2026-01-01" }
]
```

### Server Runtime Flags

| Flag | Default | Description |
|---|---|---|
| `--bind <ADDR>` | `127.0.0.1:5433` | Native TLS bind address |
| `--pgwire` | off | Enable PostgreSQL wire protocol on port 5432 |
| `--with-proofs` | off | Attach BLAKE3 Merkle proof NOTICE to every SELECT |
| `--wal-sync-mode <MODE>` | `group_commit` | `per_record` \| `group_commit` |
| `--group-commit-delay-ms <MS>` | `2` | Flush interval for group_commit |
| `--query-timeout-ms <MS>` | `30000` | Max query execution time |
| `--metrics-addr <ADDR>` | `127.0.0.1:9090` | Prometheus metrics bind address |
| `--max-connections <N>` | `128` | Max concurrent native connections |
| `-d, --data-dir <PATH>` | `./vledger-data` | Data directory |
| `-l, --log-level <LEVEL>` | `info` | Log level |

---

## 5. CLI Command Reference

Global flags (apply to all subcommands):
- `-d, --data-dir <PATH>` — data directory (default: `./vledger-data`)
- `-l, --log-level <LEVEL>` — log level (default: `info`)

---

### `vledger init`

Initialize a new database. Creates subdirectories, generates Ed25519 signing keypair, writes `catalog/VERSION`, initializes key source.

```bash
vledger init --data-dir ./vledger-data --key-source file
```

| Flag | Default | Description |
|---|---|---|
| `--force` | — | Overwrite existing directory |
| `--key-source <SOURCE>` | `pyhsm` | `pyhsm` \| `env` \| `file` \| `vault` \| `aws_kms` \| `remote-pyhsm` |
| `--vault-addr <URL>` | `http://127.0.0.1:8200` | Vault server address |
| `--vault-mount <MOUNT>` | `secret` | Vault KV v2 mount |
| `--vault-path <PATH>` | `vledger/master_key` | Vault secret path |
| `--kms-key-id <ID>` | — | AWS KMS key ARN or alias |
| `--kms-region <REGION>` | `us-east-1` | AWS region |
| `--pyhsm-socket <PATH>` | — | PyHSM Unix socket (overrides `PYHSM_SOCKET_PATH`) |
| `--pyhsm-caller-id <ID>` | `vledger` | Caller ID for PyHSM audit log |
| `--pyhsm-endpoint <URL>` | — | Remote PyHSM HTTPS endpoint (selects `remote-pyhsm`) |
| `--pyhsm-ca-cert <PATH>` | — | CA cert PEM for remote PyHSM TLS |
| `--pyhsm-client-cert <PATH>` | — | mTLS client certificate PEM |
| `--pyhsm-client-key <PATH>` | — | mTLS client private key PEM |
| `--pyhsm-timeout-ms <MS>` | `5000` | Per-request timeout |
| `--pyhsm-max-retries <N>` | `3` | Max retries on transient errors |

---

### `vledger start`

Start the TLS 1.3 server. Also starts the live license monitor, hourly background `VERIFY_CHAIN`, and a WAL replication shipper when `replication.json` is present and replication is licensed at startup. Replication is initialized once at startup; restart the service after a replication entitlement change.

```bash
vledger start \
  --data-dir /var/lib/vledger/data \
  --bind 0.0.0.0:5433 \
  --pgwire \
  --wal-sync-mode group_commit \
  --max-connections 200
```

| Flag | Default | Description |
|---|---|---|
| `--bind <ADDR>` | `127.0.0.1:5433` | Bind address |
| `--pgwire` | off | Enable pgwire on port 5432 (Growth+) |
| `--with-proofs` | off | Attach Merkle proof NOTICE to every SELECT |
| `--wal-sync-mode <MODE>` | `group_commit` | `per_record` \| `group_commit` |
| `--group-commit-delay-ms <MS>` | `2` | Group commit flush interval |
| `--query-timeout-ms <MS>` | `30000` | Query timeout |
| `--metrics-addr <ADDR>` | `127.0.0.1:9090` | Prometheus metrics |
| `--max-connections <N>` | `128` | Max concurrent native connections |

---

### `vledger status`

Show database status, version, and license info.

```bash
vledger status --data-dir ./vledger-data
```

---

### `vledger verify`

Verify WAL and ledger chain integrity.

```bash
# Live chain check (database must not be running)
vledger verify --data-dir ./vledger-data

# Full isolated self-test
vledger verify --data-dir ./vledger-data --self-test

# Self-test with custom entry count
vledger verify --data-dir ./vledger-data --self-test --entries 1000000

# Keep self-test data for inspection
vledger verify --data-dir ./vledger-data --self-test --keep-data
```

| Flag | Default | Description |
|---|---|---|
| `--self-test` | off | Run full integrity self-test against a fresh isolated database |
| `--entries <N>` | `100000` | Number of entries for self-test (presets: 10000, 100000, 1000000) |
| `--keep-data` | off | Keep self-test database after completion |

---

### `vledger sql`

Run SQL — interactive REPL or single statement via a running server or direct.

```bash
# Interactive REPL (prompts for password)
vledger sql --username admin --server 127.0.0.1:5433

# Single query
vledger sql --username admin --query "SELECT VERIFY_CHAIN()"

# Natural-language query via local Ollama (AgenticAI license required)
ollama pull qwen3.5:9b
vledger sql --ask "show me all payments over \$10,000 last week"
```

| Flag | Default | Description |
|---|---|---|
| `-q, --query <SQL>` | — | SQL statement (omit for REPL) |
| `--ask <QUESTION>` | — | Natural-language query, translated by the local Ollama model |
| `--model <MODEL>` | `qwen3.5:9b` | Local model for `--ask`: `qwen3.5:9b`, `granite4.2:8b`, `gemma4:e4b`, `gpt-oss:20b`, `deepseek-r1:7b`, `gemma4:e4b-8k`, `gpt-oss:20b-8k`, `qwen3.5-16k:latest` |
| `-u, --username <USER>` | — | Falls back to `VLEDGER_CLI_USER` env var |
| `-p, --password <PASS>` | — | Falls back to `VLEDGER_CLI_PASSWORD` (interactive prompt preferred) |
| `--server <HOST:PORT>` | `127.0.0.1:5433` | Running server address |
| `--ca-cert <PATH>` | — | CA cert PEM for non-loopback TLS verification |

`--ask` always uses the local Ollama server at `http://127.0.0.1:11434/v1`. The endpoint is fixed, proxy environment variables are ignored, and redirects are refused, so the question never leaves the machine. No API key is needed — pull the model first with `ollama pull <model>`.

---

### `vledger self-test`

Run Phase 2 self-test suite (deterministic recovery tests: power_loss_mid_commit, segment_boundary_crash, checkpoint_deleted/corrupted, concurrent_open_refused, multi_entry_batch_spanning_segment).

```bash
vledger self-test --data-dir ./vledger-data
```

---

### `vledger self-test-phase3`

Run Phase 3 production-hardening self-test suite.

```bash
vledger self-test-phase3 --data-dir ./vledger-data
```

---

### `vledger mcp`

Start the MCP server (AgenticAI license feature). Auto-detects a running `vledger start` on port 5433 and switches to network mode.

```bash
# Embedded (auto-detects vledger start)
vledger mcp --bind 127.0.0.1:3000

# Explicit network mode
vledger mcp \
  --bind 127.0.0.1:3000 \
  --server 127.0.0.1:5433
```

| Flag | Default | Description |
|---|---|---|
| `--bind <ADDR>` | `127.0.0.1:3000` | MCP server bind address |
| `--server <HOST:PORT>` | — | Proxy to a running `vledger start` instance |
| `--ca-cert <PATH>` | — | CA cert for non-loopback TLS |

The MCP server holds no credentials. Each client logs in on `initialize` with an `Authorization: Basic` header carrying the person's own username and password; every tool call runs as that person. See [Approval Workflow](#approval-workflow).

### `vledger approval`

Review and decide entries waiting for human sign-off: entries an AI agent prepared over MCP, and SQL inserts that touched a `require_four_eyes` account. Uses a running `vledger start` (auto-detected on port 5433 or `--server`), otherwise opens the data directory.

```bash
vledger approval list
vledger approval show <ID>
vledger approval approve <ID>
vledger approval reject <ID> --reason "wrong vendor"
```

| Flag | Default | Description |
|---|---|---|
| `-u, --username <USER>` | — | Falls back to `VLEDGER_CLI_USER` (prompted if both are absent) |
| `-p, --password <PASS>` | — | Falls back to `VLEDGER_CLI_PASSWORD` (prompted if both are absent) |
| `--server <HOST:PORT>` | auto-detect | Running `vledger start` instance |
| `--ca-cert <PATH>` | — | CA cert for non-loopback TLS |

Only an operator or admin who is not the requester can approve or reject, and each approver can sign a request once. The last required approval posts the entries.

---

### `vledger ingest`

Ingest banking data from a connector into VectorLedger. Posts transactions as double-entry journal entries with idempotency keys, verifies the BLAKE3 chain, and generates an Ed25519-signed Merkle audit package.

Safe to run on a schedule — duplicate transactions are detected via idempotency keys and skipped.

```bash
# Scripted / systemd — token from environment variables
export BANNO_ACCESS_TOKEN=<token>
export BANNO_USER_ID=<user_id>
vledger ingest \
  --data-dir /var/lib/vledger/data \
  --source banno \
  --audit-package /var/lib/vledger/audit/$(date +%Y%m%d).json \
  --domain banno-production

# Interactive OAuth (opens browser)
vledger ingest \
  --data-dir ./vledger-data \
  --source banno \
  --audit-package ./audit-package.json

# Explicit token flags
vledger ingest \
  --data-dir ./vledger-data \
  --token <access_token> \
  --user-id <user_id> \
  --audit-package ./audit-package.json
```

| Flag | Default | Description |
|---|---|---|
| `-d, --data-dir <PATH>` | `./vledger-data` | VectorLedger data directory |
| `-s, --source <NAME>` | `banno` | Connector to use (`banno` supported) |
| `--token <TOKEN>` | — | Pre-existing OAuth token. Falls back to `BANNO_ACCESS_TOKEN` env var |
| `--user-id <ID>` | — | User ID for the token. Falls back to `BANNO_USER_ID` env var |
| `-o, --audit-package <PATH>` | auto-timestamped | Path to write the Ed25519-signed Merkle audit package |
| `--domain <DOMAIN>` | `banno` | VectorLedger domain for ingested journal entries |
| `-l, --log-level <LEVEL>` | `info` | Log level |

Token resolution order: `--token` flag → `BANNO_ACCESS_TOKEN` env var → interactive OAuth browser flow.

Required environment variables for Banno connector:

| Variable | Required | Description |
|---|---|---|
| `BANNO_CLIENT_ID` | Yes | OAuth client ID from Jack Henry developer dashboard |
| `BANNO_CLIENT_SECRET` | Yes | OAuth client secret — store in secrets manager |
| `BANNO_ACCESS_TOKEN` | For scripted use | Pre-obtained OAuth access token |
| `BANNO_USER_ID` | For scripted use | User ID extracted from the OAuth identity token |
| `BANNO_REDIRECT_URI` | No | OAuth redirect URI (default: `http://localhost:8080/dynamic`) |
| `BANNO_BASE_URL` | No | Banno environment base URL (default: Garden test institution) |

---

### `vledger backup`

Create an AES-256-GCM encrypted point-in-time backup. Produces a `.tar` archive and a `.tar.key` sidecar — **keep both together**.

```bash
vledger backup \
  --data-dir /var/lib/vledger/data \
  --output /var/lib/vledger/backups/vledger-backup-$(date +%Y%m%d).tar
```

| Flag | Default | Description |
|---|---|---|
| `--output <PATH>` | `./vledger-backup-<timestamp>.tar` | Output archive path |

---

### `vledger restore`

Restore a backup snapshot. Decrypts every file, verifies BLAKE3 hashes against the manifest.

```bash
vledger restore \
  --from /var/lib/vledger/backups/vledger-backup-20260901.tar \
  --target /var/lib/vledger/data-restored \
  --force
```

| Flag | Default | Description |
|---|---|---|
| `--from <PATH>` | — | **Required.** Backup archive path |
| `--target <PATH>` | — | Target directory for restore |
| `--force` | off | Overwrite existing target directory |

**Always verify the restored database before making it live:**
```bash
vledger verify --data-dir /var/lib/vledger/data-restored
```

---

### `vledger backup-verify`

Verify a backup archive without restoring (manifest and hash check).

```bash
vledger backup-verify \
  --from /var/lib/vledger/backups/vledger-backup-20260901.tar
```

| Flag | Default | Description |
|---|---|---|
| `--from <PATH>` | — | **Required.** Backup archive path |
| `--decrypt <bool>` | `true` | Decrypt and verify content hashes |

---

### `vledger rotate-keys`

Rotate all HSM key slots (Enterprise or Enterprise Plus tier — HSM license feature required). Non-destructive: existing ciphertext remains decryptable. Records audit events.

```bash
# Model 1 — local PyHSM
vledger rotate-keys \
  --data-dir /var/lib/vledger/data \
  --caller-id ops-team

# Model 2 — remote PyHSM
vledger rotate-keys \
  --data-dir /var/lib/vledger/data \
  --pyhsm-endpoint https://pyhsm.internal.example.com:8443 \
  --pyhsm-ca-cert /etc/vledger/pyhsm-ca.pem \
  --pyhsm-client-cert /etc/vledger/client.crt \
  --pyhsm-client-key /etc/vledger/client.key \
  --caller-id ops-team
```

| Flag | Default | Description |
|---|---|---|
| `--hsm-socket <PATH>` | — | Local PyHSM socket path |
| `--caller-id <ID>` | `vledger-admin` | Audit log identifier |
| `--pyhsm-endpoint <URL>` | — | Remote PyHSM HTTPS endpoint |
| `--pyhsm-ca-cert <PATH>` | — | CA cert PEM |
| `--pyhsm-client-cert <PATH>` | — | mTLS client cert |
| `--pyhsm-client-key <PATH>` | — | mTLS client key |
| `--pyhsm-timeout-ms <MS>` | `5000` | Per-request timeout |
| `--pyhsm-max-retries <N>` | `3` | Max retries |

---

### `vledger export`

Export all ledger data (accounts, balances, journal entries, journal lines) to a directory of CSV and JSONL files with a BLAKE3 manifest. Used for migration and decommissioning; see [DECOMMISSION.md](./DECOMMISSION.md).

```bash
vledger export --data-dir /var/lib/vledger/data --output /secure/export-2026-11-16
```

| Flag | Default | Description |
|---|---|---|
| `-o, --output <DIR>` | required | Output directory. Must not exist or must be empty. Created with mode `0700`; files `0600`. |
| `--allow-unverified` | off | Export even if hash-chain verification fails. The manifest records `chain_verified: false`. |

Works on every license tier, including Free and after a license has lapsed. Offline command: the server must be stopped, because it needs the data directory lock. The hash chain is verified before anything is written. Exits non-zero if any account balance differs from the journal.

---

### `vledger audit-export`

Export the WORM audit log to JSON or CSV.

```bash
vledger audit-export \
  --data-dir /var/lib/vledger/data \
  --format json \
  --from 2026-09-01T00:00:00Z \
  --to 2026-09-30T23:59:59Z \
  --output /tmp/audit-september-2026.json
```

| Flag | Default | Description |
|---|---|---|
| `--format <json\|csv>` | `json` | Output format |
| `-o, --output <PATH>` | stdout | Output file |
| `--from <RFC3339>` | — | Start of date range |
| `--to <RFC3339>` | — | End of date range |

Export range limits: Free = 30 days, Growth / Enterprise / Enterprise Plus = unlimited.

---

### `vledger audit-package`

Generate a cryptographic audit evidence package. O(n) Merkle root pass over all entries → Ed25519-signed JSON commitment.

```bash
vledger audit-package \
  --data-dir /var/lib/vledger/data \
  --tenant "Acme Corp" \
  --description "Q3 2026 audit package" \
  --period-start 2026-07-01 \
  --period-end 2026-09-30 \
  --output /var/lib/vledger/audit/q3-2026-commitment.json
```

| Flag | Default | Description |
|---|---|---|
| `-o, --output <PATH>` | `./vledger-audit-package-<timestamp>.json` | Output file |
| `--include-entries` | off | Embed all entries + per-entry Merkle proofs (small ledgers only) |
| `--tenant <NAME>` | — | Organization name for package metadata |
| `--description <TEXT>` | — | Human-readable description |
| `--period-start <DATE>` | — | Reporting period start (YYYY-MM-DD or RFC 3339) |
| `--period-end <DATE>` | — | Reporting period end |

---

### `vledger audit-proof`

Generate a single-entry Merkle inclusion proof against a commitment package.

```bash
vledger audit-proof \
  --data-dir /var/lib/vledger/data \
  --commitment /var/lib/vledger/audit/q3-2026-commitment.json \
  --sequence 786295 \
  --output entry-786295-proof.json
```

| Flag | Default | Description |
|---|---|---|
| `--commitment <PATH>` | — | **Required.** Commitment package JSON |
| `--sequence <N>` | — | **Required.** Entry sequence number |
| `--output <PATH>` | — | Output proof file |

---

### `vledger verify-audit-package`

Verify an audit package or entry proof. Checks root signature, content hashes, chain linkage, and Merkle inclusion proofs. No database access, server, or credentials required.

```bash
vledger verify-audit-package --file /var/lib/vledger/audit/q3-2026-commitment.json
vledger verify-audit-package --file entry-786295-proof.json
```

| Flag | Default | Description |
|---|---|---|
| `--file <PATH>` | — | **Required.** Audit package or proof JSON |

---

### `vledger checkpoint`

Sign a checkpoint of the ledger, or check the ledger against one. A checkpoint records the newest entry's sequence and chain hash, signed with the database key (`keys/db_signing_key.hex`). Each chain hash commits to every earlier entry, so a checkpoint kept **outside this system** (with the auditor, in a ticket, in an object-lock bucket) lets anyone later confirm that the ledger only appended entries since, and that nothing before it was rewritten.

When `vledger start` holds this data directory (it is then reached on `127.0.0.1:5433`), or when `--server` is given, both commands ask the server to do the work, logged in as an **unrestricted admin or auditor**, so no downtime is needed. Otherwise they open the data directory directly. Either way the server also keeps a copy in `<data_dir>/checkpoints/checkpoint-<sequence>.json`, which agents use through `stored_checkpoint`. For hourly, shipped checkpoints, install the systemd timer: [deploy/systemd/README.md](deploy/systemd/README.md#hourly-signed-checkpoints).

```bash
vledger --data-dir /var/lib/vledger/data checkpoint create --output checkpoint-2026-12-31.json

# Later, against your off-system copy and the public key recorded at init
vledger --data-dir /var/lib/vledger/data checkpoint verify \
  --file checkpoint-2026-12-31.json --trusted-pubkey <hex>

# Quick consistency check against the server's own latest copy (not an anchor)
vledger --data-dir /var/lib/vledger/data checkpoint verify --stored latest
```

| Flag | Default | Description |
|---|---|---|
| `create --output <PATH>` | `vledger-checkpoint-<sequence>.json` | Where to write the checkpoint |
| `verify --file <PATH>` | — | Checkpoint file, normally the off-system copy |
| `verify --stored <latest\|SEQ>` | — | Use the server's stored copy instead. Shows consistency only: someone who can rewrite the ledger and holds the key can rewrite it too |
| `verify --trusted-pubkey <HEX>` | — | Public key you trust to have signed it. Without it, the signature only proves the file was not edited |
| `--server <HOST:PORT>` | `127.0.0.1:5433` when the data directory is in use | Running server to use |
| `--username <NAME>` | `VLEDGER_CLI_USER` or prompt | Unrestricted admin or auditor (server mode only) |
| `--password-file <PATH>` | `VLEDGER_CLI_PASSWORD` or prompt | Password file for unattended runs (server mode only) |
| `--ca-cert <PEM>` | — | CA certificate for a non-loopback `--server` |

`verify` exits non-zero when the signature is invalid, the signer is not the trusted key, the ledger has a different chain hash at the checkpoint's sequence, or the history up to it does not verify. The signed bytes are `"vledger-checkpoint-v1" ‖ sequence (u64 LE) ‖ chain_hash (32 bytes) ‖ len(created_at) (u32 LE) ‖ created_at (RFC 3339)`, so an auditor can check the Ed25519 signature with any library.

---

### `vledger compliance-report`

Generate a SOC 2 Type II or PCI-DSS v4 compliance evidence report.

```bash
# SOC 2 Markdown report
vledger compliance-report \
  --data-dir /var/lib/vledger/data \
  --standard soc2 \
  --format markdown \
  --output /tmp/soc2-report.md

# PCI-DSS JSON report
vledger compliance-report \
  --data-dir /var/lib/vledger/data \
  --standard pci-dss \
  --format json \
  --output /tmp/pci-report.json
```

| Flag | Default | Description |
|---|---|---|
| `--standard <soc2\|pci-dss>` | `soc2` | Compliance standard |
| `--format <json\|markdown>` | `markdown` | Output format |
| `-o, --output <PATH>` | stdout | Output file |

---

### `vledger user <action>`

Manage user accounts. When the server is stopped, operates directly on the data directory. When connected to a running server, use `--server`.

```bash
# Create user
vledger user create \
  --data-dir /var/lib/vledger/data \
  --username alice \
  --role operator
# (password prompted interactively)

# Change password
vledger user set-password \
  --data-dir /var/lib/vledger/data \
  --username alice

# Disable account
vledger user set-enabled \
  --data-dir /var/lib/vledger/data \
  --username alice \
  --enabled false

# Change role
vledger user set-role \
  --data-dir /var/lib/vledger/data \
  --username alice \
  --role auditor

# List users
vledger user list --data-dir /var/lib/vledger/data

# Delete user
vledger user delete --data-dir /var/lib/vledger/data --username alice
```

Roles: `admin`, `operator`, `auditor`, `readonly`

All `user` subcommands accept `--ca-cert <PATH>` for non-loopback TLS when operating in network mode.

---

### `vledger license`

Show active license tier, features, and expiry date. Install a signed file or
pull the current license from the VectorGuard license server.

```bash
vledger license --data-dir /var/lib/vledger/data

# Verify and atomically install a downloaded signed license.
vledger license install /path/to/license.json \
  --data-dir /var/lib/vledger/data

# Pull from the license server. HTTPS is required except loopback HTTP.
# Prefer --token-file or VLEDGER_LICENSE_TOKEN over --token so the token is
# not exposed in shell history or process command lines.
vledger license sync \
  --server https://licenses.vectorguardlabs.com \
  --token-file /etc/vledger/license-token \
  --data-dir /var/lib/vledger/data
```

`license sync` reads `VLEDGER_LICENSE_URL` and `VLEDGER_LICENSE_TOKEN` when
the corresponding flags are omitted. The signed file is fully verified
(signature and expiry) before it atomically replaces `license.json`.

---

### `vledger migrate-to-sqlite`

One-time migration to populate the SQLite entry index from WAL records. Crash-safe and resumable. Run only when upgrading from a version before the SQLite index was introduced.

```bash
vledger migrate-to-sqlite --data-dir /var/lib/vledger/data
```

Performance: ~45,000 entries/sec. 25 million records ≈ 75 minutes.

---

### `vledger seed`

Seed the database with randomly generated test journal entries.

```bash
vledger seed \
  --data-dir ./vledger-data \
  --entries 10000 \
  --accounts 20
```

| Flag | Default | Description |
|---|---|---|
| `--entries <N>` | `10000` | Number of entries to generate |
| `--accounts <N>` | `20` | Number of accounts |
| `--seed <SEED>` | — | Deterministic RNG seed |
| `--progress <N>` | — | Print progress every N entries |

---

### `vledger import`

Import journal entries from CSV or JSON. Crash-safe with checkpoint/resume.

```bash
vledger import \
  --data-dir ./vledger-data \
  --file transactions.csv \
  --format csv \
  --domain main \
  --default-currency USD \
  --create-accounts \
  --batch-size 1000 \
  --on-error collect \
  --manifest import-manifest.json
```

| Flag | Default | Description |
|---|---|---|
| `--file <PATH>` | — | **Required.** Input file |
| `--format <csv\|json>` | auto | Auto-detected from file extension |
| `--dry-run` | off | Validate only, no writes |
| `--map <SRC=TARGET>` | — | Column mapping (repeatable) |
| `--mapping-file <PATH>` | — | JSON mapping file |
| `--domain <D>` | `main` | Default domain |
| `--default-currency <C>` | `USD` | Default currency |
| `--id-column <COL>` | — | Column for idempotency key (BLAKE3 hash of row if omitted) |
| `--on-error <abort\|skip\|collect>` | `abort` | Error handling |
| `--batch-size <N>` | `1000` | Checkpoint every N rows |
| `--state-file <PATH>` | `import-state.json` | Checkpoint state file |
| `--resume` | off | Resume interrupted import |
| `--progress <N>` | `10000` | Print progress every N rows |
| `--manifest <PATH>` | `import-manifest.json` | Cryptographic import manifest output |
| `--create-accounts` | off | Auto-create missing accounts as Suspense type |
| `--metadata-columns <COLS>` | — | Comma-separated columns to pack into metadata JSON |
| `--wal-sync-mode <MODE>` | `group_commit` | WAL sync mode for import |

Target field mappings: `debit_account`, `credit_account`, `amount`, `description`, `currency`, `domain`, `effective_date`, `external_ref`, `idempotency_key`.

---

### `vledger reconcile`

Reconcile all accounts. Recomputes balances from ledger lines and compares against cached balances. **Every run is persisted as an append-only `ReconciliationRecord` to the WAL** — results survive restarts and are accessible via `LedgerStore::reconciliation_history()`. Exits non-zero on discrepancy.

```bash
vledger reconcile --data-dir ./vledger-data --format text
```

| Flag | Default | Description |
|---|---|---|
| `--format <text\|json>` | `text` | Output format |
| `--output <PATH>` | stdout | Output file |

Output includes a `run_id` (UUID) and `run_at` timestamp for every run. JSON format also includes `entries_scanned`, `accounts_checked`, `ledger_sequence_at_run`, and `chain_tip_at_run` for a complete point-in-time snapshot of reconciliation state.

---

### `vledger settle`

Transition a journal entry through the settlement lifecycle.

```bash
vledger settle \
  --data-dir ./vledger-data \
  --entry-id 550e8400-e29b-41d4-a716-446655440000 \
  --status settled \
  --notes "ACH confirmed"
```

| Flag | Default | Description |
|---|---|---|
| `--entry-id <UUID>` | — | **Required.** Entry UUID |
| `--status <pending\|settled\|failed>` | — | **Required.** New status |
| `--notes <TEXT>` | — | Optional settlement notes |

---

### `vledger start-primary`

Start a WAL replication primary (Growth+ license). Reads `replication.json` from the data directory.

```bash
vledger start-primary \
  --data-dir /var/lib/vledger/data \
  --bind 0.0.0.0:5434
```

---

### `vledger start-replica`

Start a WAL replication replica (Growth+ license). Reads `replication.json` from the data directory.

```bash
vledger start-replica \
  --data-dir /var/lib/vledger/data \
  --primary 10.0.1.10:5434
```

---

### `vledger retention <action>`

Manage data retention policies.

```bash
# Show current policy
vledger retention show --data-dir ./vledger-data

# Set 365-day retention for the 'main' domain
vledger retention set --data-dir ./vledger-data --days 365 --domain main

# Set unlimited retention
vledger retention set --data-dir ./vledger-data --days 0

# Clear policy (revert to keep-forever)
vledger retention clear --data-dir ./vledger-data
```

---

### `vledger hold <action>`

Manage legal holds on accounts. Held accounts block all new entries, reversals, and settlement transitions.

```bash
# Place a legal hold
vledger hold place --data-dir ./vledger-data --account CASH

# Lift a legal hold
vledger hold lift --data-dir ./vledger-data --account CASH

# List all held accounts
vledger hold list --data-dir ./vledger-data
```

---

### `vledger rules <action>`

Manage accounting rule versions.

```bash
# Show current version
vledger rules show --data-dir ./vledger-data

# Set a new version
vledger rules set \
  --data-dir ./vledger-data \
  --version "2.0" \
  --description "Updated exposure limits" \
  --effective-date 2027-01-01

# View history
vledger rules history --data-dir ./vledger-data
```

---

## 6. Health Checks and Monitoring

### TCP Connectivity

```bash
nc -z 127.0.0.1 5433 && echo "port 5433 open" || echo "port 5433 CLOSED"
nc -z 127.0.0.1 5432 && echo "port 5432 open" || echo "port 5432 CLOSED"
```

### SQL Health Check

```bash
vledger sql \
  --server 127.0.0.1:5433 \
  --username admin \
  --query "SELECT sequence, status FROM ledger WHERE sequence = 1"
```

### Hash Chain Integrity

```bash
vledger sql \
  --server 127.0.0.1:5433 \
  --username admin \
  --query "SELECT VERIFY_CHAIN()"
```

Expected output: `status = OK`. Run after every restart and as a daily cron job.

### Merkle Root Spot-Check

```bash
vledger sql \
  --server 127.0.0.1:5433 \
  --username admin \
  --query "SELECT MERKLE_ROOT(1, 100000)"
```

Record the root alongside the sequence range and timestamp. Re-run at a future point — if the root changes for the same range, the ledger has been tampered with.

```bash
# Single entry
vledger sql --server 127.0.0.1:5433 --username admin \
  --query "SELECT MERKLE_ROOT(786295)"
```

### Browser Gateway Health

```bash
curl -s http://127.0.0.1:8088/api/health
# {"ok":true,"service":"vledger-gateway","ledger":"127.0.0.1:5433","ledger_connected":true,"counterparty_allowlist":true,"threshold":"5000000"}
```

The value is cached from a background TLS reachability probe that never authenticates or sends SQL. If `ledger_connected` is false, inspect `ledger_error`, start `vledger start`, and confirm `VLEDGER_CA_CERT` or `VLEDGER_TLS_SERVERNAME`.

### MCP Server Health

```bash
curl http://127.0.0.1:3000/health
# {"ok":true,"service":"vledger-mcp","version":"2.5.5","tools":24,...}
```

### Prometheus Metrics

```bash
curl -s http://127.0.0.1:9090/metrics | grep vledger
```

### Recommended Alert Thresholds

| Metric | Warning | Critical | Action |
|---|---|---|---|
| `VERIFY_CHAIN()` result | — | `status != OK` | Page on-call immediately — chain is broken |
| Server process not running | — | Process absent | Restart immediately |
| Disk usage on data dir | 70% | 85% | Expand volume or archive WAL segments |
| WAL segment count | > 100 | > 500 | Run `vledger backup` and consider WAL archiving |
| Audit log chain broken | — | Any break | Page on-call — potential tampering |
| Replication lag | > 10s | > 60s | Check replica connectivity and disk |
| License expiry | 30 days | 7 days | Contact pavon@vectorguardlabs.com |

### Alert Channels

VectorLedger's background monitors (hourly `VERIFY_CHAIN`, 15-minute invariant check, daily retention evaluation) can route alerts to external destinations via `catalog/alerts.json`. See the [Configuration Reference](#4-configuration-reference) for the full schema.

**Slack example:**
```json
{
  "channels": [{ "type": "webhook", "url": "https://hooks.slack.com/services/T.../B.../...", "min_severity": "warning" }],
  "cooldown_seconds": 300
}
```

**PagerDuty example:**
```json
{
  "channels": [{ "type": "webhook", "url": "https://events.pagerduty.com/v2/enqueue", "min_severity": "critical" }],
  "cooldown_seconds": 60
}
```

When `alerts.json` is absent, alerts surface only as `tracing::error!` log lines and Prometheus counter increments — the pre-v1.8.0 behaviour.

### Recommended Cron Jobs```cron
# Daily chain integrity check — 2 AM UTC
0 2 * * * /opt/vledger/bin/vledger sql --server 127.0.0.1:5433 \
  --username admin --query "SELECT VERIFY_CHAIN()" \
  >> /var/log/vledger/chain-check.log 2>&1

# Daily Merkle root snapshot — 2:05 AM UTC
5 2 * * * /opt/vledger/bin/vledger sql --server 127.0.0.1:5433 \
  --username admin \
  --query "SELECT MERKLE_ROOT(1, (SELECT MAX(sequence) FROM ledger))" \
  >> /var/log/vledger/merkle-root.log 2>&1

# Daily reconciliation (result persisted to WAL automatically) — 2:10 AM UTC
10 2 * * * /opt/vledger/bin/vledger reconcile \
  --data-dir /var/lib/vledger/data \
  --format json \
  --output /var/log/vledger/reconcile-$(date +%Y%m%d).json \
  >> /var/log/vledger/reconcile.log 2>&1

# Daily backup — 3 AM UTC
0 3 * * * /opt/vledger/scripts/daily-backup.sh >> /var/log/vledger/backup.log 2>&1

# Weekly audit package commitment — Sunday 4 AM UTC
0 4 * * 0 /opt/vledger/bin/vledger audit-package \
  --data-dir /var/lib/vledger/data \
  --tenant "Acme Corp" \
  --output /var/lib/vledger/audit/weekly-$(date +%Y%m%d).json \
  >> /var/log/vledger/audit-package.log 2>&1

# License expiry check — daily 8 AM UTC
0 8 * * * /opt/vledger/bin/vledger license \
  --data-dir /var/lib/vledger/data \
  >> /var/log/vledger/license-check.log 2>&1
```

### Daily Backup Script

Save as `/opt/vledger/scripts/daily-backup.sh`:

```bash
#!/bin/bash
set -euo pipefail

DATA_DIR="/var/lib/vledger/data"
BACKUP_DIR="/var/lib/vledger/backups"
DATE=$(date +%Y%m%d-%H%M%S)
OUTPUT="$BACKUP_DIR/vledger-backup-$DATE.tar"

mkdir -p "$BACKUP_DIR"

/opt/vledger/bin/vledger backup \
  --data-dir "$DATA_DIR" \
  --output "$OUTPUT"

echo "Backup complete: $OUTPUT"

# Retain last 30 daily backups
find "$BACKUP_DIR" -name "vledger-backup-*.tar" -mtime +30 -delete
echo "Old backups pruned"
```

---

## 7. Backup and Restore

> **Decommissioning or migrating?** See [DECOMMISSION.md](./DECOMMISSION.md). Always prove a backup restores (`vledger restore` into a scratch directory, then `vledger verify`) before relying on it. Backups taken with versions before the Unreleased changelog entry from a symlinked or relative data directory may be unrestorable; check with `tar tf <archive>` that entry names look like `wal/…`, not `wal//…`.

### Create a Backup

```bash
vledger backup \
  --data-dir /var/lib/vledger/data \
  --output /var/lib/vledger/backups/vledger-backup-$(date +%Y%m%d).tar
```

The backup creates:
- An AES-256-GCM encrypted `.tar` archive (per-backup key derived from master key via HKDF-SHA256)
- A BLAKE3 manifest hash for each archived file
- A `.tar.key` sidecar file alongside the archive

> ⚠ **Keep the `.tar` and `.tar.key` files together.** The archive cannot be decrypted without its sidecar. Private key material is excluded from backups — only the public signing key is archived.

The backup event is recorded in the WORM audit log.

### Verify a Backup (Without Restoring)

```bash
vledger backup-verify \
  --from /var/lib/vledger/backups/vledger-backup-20260901.tar
```

Verifies manifest and BLAKE3 content hashes without writing to disk.

### Restore a Backup

```bash
# 1. Stop the server
kill -TERM $(cat /var/run/vledger.pid)
sleep 10

# 2. Restore to a staging directory
vledger restore \
  --from /var/lib/vledger/backups/vledger-backup-20260901.tar \
  --target /var/lib/vledger/data-restored \
  --force

# 3. Verify integrity before going live
vledger verify --data-dir /var/lib/vledger/data-restored

# 4. Swap directories
mv /var/lib/vledger/data /var/lib/vledger/data-old
mv /var/lib/vledger/data-restored /var/lib/vledger/data

# 5. Restart
nohup vledger start --data-dir /var/lib/vledger/data --pgwire &
```

### Quarterly Restore Drill

A backup that has never been tested in a restore is not a verified backup. Perform a documented restore drill at least quarterly and after any material change to the backup or restore subsystem. Record:

- Date and time of drill
- Backup file used (name, date, size)
- Restore duration (wall clock time)
- Transaction/sequence count after restore
- `VERIFY_CHAIN()` result
- `vledger verify` result
- Operator who performed the drill
- Any issues encountered and how they were resolved

---

## 8. Key Rotation

Key rotation requires Enterprise or Enterprise Plus tier (HSM license feature).

```bash
# Model 1 — local PyHSM
vledger rotate-keys \
  --data-dir /var/lib/vledger/data \
  --caller-id ops-team

# Model 2 — remote PyHSM
vledger rotate-keys \
  --data-dir /var/lib/vledger/data \
  --pyhsm-endpoint https://pyhsm.internal.example.com:8443 \
  --pyhsm-ca-cert /etc/vledger/pyhsm-ca.pem \
  --pyhsm-client-cert /etc/vledger/client.crt \
  --pyhsm-client-key /etc/vledger/client.key \
  --caller-id ops-team
```

Key rotation is **non-destructive**:
- Existing ciphertext remains decryptable with the archived key version
- New writes use the new key immediately after rotation
- Every rotation event is recorded in the WORM audit log as `KeyRotated` and `KeyRotationStarted`

---

## 9. Replication Setup

Replication requires Growth, Enterprise, or Enterprise Plus tier. The primary accepts up to 1 replica on Growth, 4 on Enterprise, and 9 on Enterprise Plus. A replica over the limit is rejected during the handshake with `replica limit reached` and retries with back-off; free a slot or upgrade the primary's license, then restart the primary.

### Architecture

```
Primary: post_entry() → WAL commit → WalShipper::ship(record) → waits for ACK → returns Ok
Replica: WalReceiver receives records → writes to local WAL → sends ACK(lsn) → ReplicaApplier applies
```

Failover is **manual only** — there is no automatic primary election.

### Configure the Primary

Create `/var/lib/vledger/data/replication.json`:

```json
{
  "role": "primary",
  "replication_addr": "0.0.0.0:5434",
  "ack_timeout_ms": 5000,
  "heartbeat_interval_ms": 1000,
  "tls": {
    "enabled": true,
    "server_cert": "/etc/vledger/replication.crt",
    "server_key": "/etc/vledger/replication.key",
    "server_hostname": "vledger-primary"
  }
}
```

Then `vledger start` automatically activates the WAL shipper on port 5434.

### Configure the Replica

Create `/var/lib/vledger/data/replication.json` on the replica:

```json
{
  "role": "replica",
  "primary_addr": "10.0.1.10:5434",
  "tls": {
    "enabled": true,
    "server_hostname": "vledger-primary",
    "ca_cert": "/etc/vledger/replication-ca.pem"
  }
}
```

### Copy the Replication Secret

```bash
# Run on primary after first start
scp /var/lib/vledger/data/replication_secret.hex \
  ubuntu@replica-host:/var/lib/vledger/data/replication_secret.hex

# Set permissions on replica
ssh ubuntu@replica-host \
  "chmod 600 /var/lib/vledger/data/replication_secret.hex"
```

### Start the Replica

```bash
vledger start-replica \
  --data-dir /var/lib/vledger/data \
  --primary 10.0.1.10:5434
```

### Check Replication Lag

Compare row counts on primary and replica:

```bash
# On primary
vledger sql --server 127.0.0.1:5433 --username admin \
  --query "SELECT COUNT(*) FROM ledger"

# On replica
vledger sql --server 10.0.1.11:5433 --username admin \
  --query "SELECT COUNT(*) FROM ledger"
```

### Manual Failover

1. Confirm primary is down and will not restart automatically
2. Stop `vledger start-replica` on the replica
3. Update `replication.json` on the replica (change `"role"` to `"primary"` or remove the file)
4. Start the replica as the new primary:
   ```bash
   vledger start --data-dir /var/lib/vledger/data --pgwire &
   ```
5. Update load balancer/DNS to point to the new primary
6. Notify clients of the failover

> ⚠ Ensure only one node is ever acting as primary at any time. Split-brain (two nodes acting as primary) will produce divergent chains that cannot be automatically reconciled.

---

## 10. HSM Integration

HSM is an Enterprise and Enterprise Plus feature.

### Model 1 — Local PyHSM

PyHSM daemon on the same server; Unix socket transport.

```bash
# Initialize with local PyHSM
vledger init \
  --data-dir /var/lib/vledger/data \
  --key-source pyhsm \
  --pyhsm-socket /tmp/pyhsm.sock \
  --pyhsm-caller-id vledger

# Override socket path via environment variable
export PYHSM_SOCKET_PATH=/tmp/pyhsm.sock
```

### Model 2 — Remote PyHSM (Recommended for Production)

PyHSM on a separate dedicated server in the same region's private subnet. Raw key material never accessible from the VectorLedger host.

```bash
vledger init \
  --data-dir /var/lib/vledger/data \
  --key-source remote-pyhsm \
  --pyhsm-endpoint https://pyhsm.internal.example.com:8443 \
  --pyhsm-ca-cert /etc/vledger/pyhsm-ca.pem \
  --pyhsm-client-cert /etc/vledger/client.crt \
  --pyhsm-client-key /etc/vledger/client.key \
  --pyhsm-caller-id vledger \
  --pyhsm-timeout-ms 5000 \
  --pyhsm-max-retries 3
```

### AWS CloudHSM

Configure as `aws_kms` backend with the CloudHSM bridge sidecar. See AWS CloudHSM documentation for bridge sidecar setup.

### Azure Dedicated HSM (Thales Luna Network HSM 7)

Configure via the Azure Dedicated HSM bridge sidecar. The bridge exposes the PKCS#11 interface to VectorLedger.

### Startup Behavior

VectorLedger **fails closed** if the configured HSM is unreachable at startup. Verify PyHSM is running before starting VectorLedger:

```bash
ls -la /tmp/pyhsm.sock      # Model 1
curl -k https://pyhsm.internal.example.com:8443/health  # Model 2
```

---

## 11. pgwire Setup

pgwire requires Growth or higher license.

### Enable pgwire

```bash
vledger start --data-dir ./vledger-data --pgwire
```

Binds on port 5432. TLS 1.3 is mandatory — plain-text connections are rejected.

### Connect with psql

```bash
psql "host=127.0.0.1 port=5432 user=admin dbname=vledger sslmode=require"
```

> **Use `host=127.0.0.1`** rather than `host=localhost`. On many systems `localhost` resolves to `::1` (IPv6), which may not route through SSH tunnels.

### Connect with DBeaver

1. Create a new **PostgreSQL** connection
2. Host: `127.0.0.1`, Port: `5432`, Database: `vledger`
3. Under **Driver Properties**: set `assumeMinServerVersion=9.0`
4. Click **Connect** (not **Test Connection** — see DBeaver note below)

**DBeaver connection note:** The **Test Connection** button shows `SQL Error [02000]` because DBeaver runs catalog introspection queries (`pg_catalog.*`) that VectorLedger doesn't implement. This is cosmetic — the TCP connection and authentication succeeded. Dismiss the error and open a SQL editor; queries work normally.

### Merkle Proofs via pgwire

Start with `--with-proofs --pgwire`:

```bash
vledger start --data-dir ./vledger-data --pgwire --with-proofs
```

Every SELECT result includes a PostgreSQL `NoticeResponse` with the BLAKE3 Merkle root:

```
NOTICE:  Merkle root: 5a8b9ce38e7e95d66070c74d889fbe1811d9a19e459889839fc2384780a366f4 (1 leaf, verified: true)
```

> **Note:** `MERKLE_ROOT()` SQL function is always available without `--with-proofs`. The flag only adds automatic per-query proof notices to every SELECT.

---

## 12. MCP Server Setup

MCP requires AgenticAI license feature (Growth, Enterprise, or Enterprise Plus).

### Start the MCP Server

```bash
# With a running vledger start (auto-detects port 5433, recommended)
vledger mcp --bind 127.0.0.1:3000

# Standalone binary (direct mode only: opens the data directory)
vledger-mcp \
  --data-dir ./vledger-data \
  --bind 127.0.0.1:3000
```

### Local AI Agent (Ollama)

VectorLedger's agentic AI runs only on local models served by [Ollama](https://ollama.com). Prompts, tool results, and ledger data never leave the machine — no hosted frontier-model API is used.

The bridge script `mcp-ollama.py` in the project root connects a local Ollama model to the VectorLedger MCP server. It accepts only these models:

| Model | Pull command |
|---|---|
| `qwen3.5:9b` (default) | `ollama pull qwen3.5:9b` |
| `granite4.2:8b` | `ollama pull granite4.2:8b` |
| `gemma4:e4b` | `ollama pull gemma4:e4b` |
| `gpt-oss:20b` | `ollama pull gpt-oss:20b` |
| `deepseek-r1:7b` | `ollama pull deepseek-r1:7b` |
| `gemma4:e4b-8k` | Local build: `ollama create gemma4:e4b-8k` from `gemma4:e4b` with `PARAMETER num_ctx 8192` |
| `gpt-oss:20b-8k` | Local build: `ollama create gpt-oss:20b-8k` from `gpt-oss:20b` with `PARAMETER num_ctx 8192` |
| `qwen3.5-16k:latest` | Local build: `ollama create qwen3.5-16k` from a Qwen 3.5 model with `PARAMETER num_ctx 16384` |

Start the MCP server first, then:

**Step 1 — Start Ollama and pull a model:**

```bash
ollama serve            # skip if Ollama already runs as a background service
ollama pull qwen3.5:9b
```

The script logs in as you. It reads `VLEDGER_CLI_USER` / `VLEDGER_CLI_PASSWORD` or prompts for them, and the agent then has your role: an auditor can read, an operator can also prepare entries. It refuses an `--mcp-url` that is not on this machine, since your password is sent to it.

**Step 2 — Ask a question (single prompt):**

```bash
python3 mcp-ollama.py --model qwen3.5:9b "What is the balance of the CASH account?"
```

**Step 3 — Or start an interactive session:**

```bash
python3 mcp-ollama.py --model gpt-oss:20b
# > Verify the hash chain and tell me if the ledger is intact
# > exit
```

Each tool the model calls is printed to stderr as `→ tool: <name>`.

| Flag | Default | Description |
|---|---|---|
| `--model` | `qwen3.5:9b` | One of the four approved models above. Any other value is rejected. |
| `--ollama-url` | `http://127.0.0.1:11434` | Ollama base URL. Must be a loopback address (`127.0.0.1`, `::1`, `localhost`). |
| `--mcp-url` | `http://127.0.0.1:3000/message` | VectorLedger MCP JSON-RPC endpoint. |

**Guarantees enforced by the script:**
- The model must be one of the four approved names and already pulled locally; otherwise it exits with `ollama pull <model>` instructions. Ollama `*-cloud` model variants run on remote servers and are not accepted.
- A non-loopback `--ollama-url` is refused, so requests cannot be routed to a remote inference host.
- The script uses only the Python standard library (Python 3.10+) — nothing to install.
- The `instructions` field from the server's `initialize` response (`AGENT_SYSTEM_PROMPT`) is used as the model's system prompt, so the financial-domain rules apply.
- One script run (single prompt or interactive session) sends one `initialize`, i.e. one Agent Query. The script sends the returned `Mcp-Session-Id` header with every tool call. If the session expires (30 minutes idle or 2 hours total), the script prints a notice, sends a new `initialize` (one more Agent Query), and retries the tool call once.

---

### Verifying the MCP Connection

You can confirm the MCP server is reachable and tools are loaded:

```bash
# Health check — returns tool count and agent query usage
curl http://127.0.0.1:3000/health
# {"ok":true,"service":"vledger-mcp","version":"2.5.5","tools":24,
#  "agent_queries_used":0,"agent_query_counter_verified":true,"agent_queries_limit":100,
#  "agent_queries_remaining":100,"active_sessions":0,"session_timeout_secs":1800,
#  "session_max_age_secs":7200}
```

If `tools` shows `24`, the server is healthy and all tools are registered.

### All 24 MCP Tools

| Tool | Category | Description |
|---|---|---|
| `query_ledger` | Query | Run any SELECT, BALANCE(), VERIFY_CHAIN(), MERKLE_ROOT() |
| `prepare_entry` | Entry request | Validate an entry and queue it for human approval (posts nothing) |
| `get_approval_status` | Entry request | Pending, approved (with sequences), or rejected (with reason) |
| `get_balance` | Query | Current balance of any account |
| `list_accounts` | Query | All accounts with balances (optional domain/currency filter, default limit 500) |
| `query_ledger_lines` | Query | Individual debit/credit lines |
| `verify_chain` | Integrity | Verify the BLAKE3 hash chain; reports a `Status:` line, entries checked, and `chain_tip` (the newest entry's chain hash, not a Merkle root) |
| `merkle_root` | Integrity | BLAKE3 Merkle commitment over a sequence range |
| `verify_entry` | Integrity | Recompute one entry's content and chain hashes and check its link to the previous entry |
| `get_entry_status` | Integrity | One entry's lifecycle status (Posted, Reversed, Reversal, Pending, Settled, Failed), approver, and reversal links |
| `get_inclusion_proof` | Integrity | Merkle inclusion proof that an entry belongs to a sequence range, with the exact BLAKE3 leaf and node rules, verifiable offline against the `merkle_root` result |
| `investigate_entry` | Integrity | Evidence engine: gathers and cross-checks everything about one entry and returns findings labelled VERIFIED / EXCEPTION / UNVERIFIED / INFORMATIONAL with their source |
| `create_checkpoint` | Integrity | Signs a checkpoint (newest sequence and chain hash) to keep outside the system |
| `verify_checkpoint` | Integrity | Checks that the ledger still extends a checkpoint: one the user supplies, or one stored on the server (`stored_checkpoint`, default `latest`) |
| `explain_balance` | Reasoning | Why is an account at its current balance? Totals from the full journal, the reconciliation result, and the most recent lines |
| `reconcile_account` | Reasoning | Recomputes the balance from every journal entry with the same rules as `vledger reconcile`; reports `Status: VERIFIED` or `EXCEPTION` with the exact difference |
| `find_policy_violations` | Reasoning | Large transactions, pending-too-long, missing refs, failures |
| `summarize_period` | Reasoning | One domain over a date range: counts by status, debit volume per currency, Merkle commitment |
| `audit_report` | Reasoning | Full cryptographic audit evidence report |
| `run_compliance_check` | Compliance | Evaluate SOC 2 or PCI-DSS controls with PASS/FAIL/WARN evidence per control (admin/auditor role, `compliance_report` license feature) |
| `query_audit_log` | Compliance | Recent audit log events with a check of the audit log's own hash chain (admin/auditor role) |
| `resolve_account` | Identity | Resolve name/code/UUID → authoritative account ID |
| `propose_correction` | Correction | Show reversal+correction plan (writes nothing) |
| `request_correction` | Correction | Queue a reversal + corrected entry, built from the ledger's record, for human approval (requires `reason`) |

**Execution modes:** all 24 tools work the same way in both modes.

- **Network mode (recommended for production):** `vledger mcp --server 127.0.0.1:5433` (or auto-detected when `vledger start` is running). The MCP server never opens the data directory; every tool, including `get_inclusion_proof`, `run_compliance_check`, and `query_audit_log`, is executed by the ledger server against its own ledger, audit log, license, and compliance evidence, as the logged-in user. The ledger server stays the single authority over ledger state, transactions, access control, verification, audit history, and compliance.
- **Direct mode:** `vledger mcp` with no server running, or the standalone `vledger-mcp` binary. The MCP process opens the data directory itself and calls the same server-side code, so results and access rules are identical. Use it for single-user or offline work.

All tools execute through the same RBAC pipeline as direct SQL, as the logged-in user — no tool bypasses authorization. All SQL from MCP is read-only.

### Approval Workflow

An agent cannot post entries, approve them, or write with SQL. It prepares entries; people approve them.

1. **Prepare.** `prepare_entry` / `request_correction` validate the entry against the ledger (accounts, currency, balances, exposure limits, tenant scope) and queue it in `<data_dir>/foureyes/`. The requester needs an operator or admin role. `prepare_entry` requires an `idempotency_key`; the same key returns the same request. `request_correction` takes only the sequence and corrected amount and builds the reversal and corrected entries from the ledger's record.
2. **Authorize.** `vledger approval approve <ID>` by an operator or admin who is not the requester. The server refuses approval commands from agent connections, and MCP has no approve tool.
3. **Commit.** The final approval posts the entries with `approved_by` set to the approvers. The ledger re-validates at commit. Each entry carries the idempotency key `<request key>#<n>`, so retrying an approval after a crash never double-posts.

| Request | Approvers |
|---|---|
| Agent-prepared entry | 1 |
| Agent-prepared, largest entry ≥ the currency's threshold | 2 different people |
| Agent-prepared, touches a `require_four_eyes` account | 2 different people |
| A person's SQL insert touching a `require_four_eyes` account | 1 other person |

Thresholds are in minor units in `<data_dir>/approval_policy.json` (default `1000000` for every currency). A missing file uses the default; an invalid file stops the server or command from starting, so a typo cannot loosen the policy.

```json
{ "dual_approval_threshold": { "default": 1000000, "JPY": 150000000 } }
```

Audit events (hash-chained, written before each state change; a failed write refuses the change): `approval_requested` (requester, agent session and client, entries, amount, required approvals, reason), `approval_granted`, `approval_rejected`, `approved_entry_posted` (entry, requester, agent session, approvers).

pgwire inserts that touch a four-eyes account still fail with `FourEyesRequired`; use the TLS client or `vledger sql`.

#### Corrections

`request_correction(sequence, correct_amount_minor_units, reason)` requires a reason of 10–1,000 characters and builds both entries from the ledger's record of the original. When approved:

- The original is re-checked first: hash verification must pass and its status must still be `Posted`. If it was reversed after the request, approval fails with "reject this request".
- The reversal is appended through the ledger's linked-reversal path (`reverses_entry_id` = original; the original's status reads `Reversed`). The original row is never rewritten.
- The corrected entry is appended at the new amount.
- Both carry `approved_by` and `metadata.correction` (approval ID, original ID and sequence, reason, requester, agent session, approvers, and the reversal ID on the corrected entry). The metadata is covered by each entry's content hash.
- Each `approved_entry_posted` audit event records `entry_chain_hash` and `corrects_entry_id`; `vledger approval show <ID>` prints the posted chain hashes. Check them with `SELECT VERIFY_ENTRY(<seq>)` and `SELECT VERIFY_CHAIN()`.

If a crash interrupts an approval after the reversal is committed, approving again finds that reversal (by its approval ID) and posts only the corrected entry.

### Agent Query Billing and Session Expiry

One **Agent Query** is counted for each MCP `initialize` request and each successful `vledger sql --ask` translation. Both draw on the same monthly count.

**Sessions:** each `initialize` opens a session for that client and returns its ID in the `Mcp-Session-Id` response header. Every `tools/call` must send that header back; a call without a valid session is refused with JSON-RPC error code `-32001`. All tool calls inside a session count as one Agent Query. A session ends after 30 minutes without a request (`session_timeout_secs`) or 2 hours after it opened (`session_max_age_secs`), whichever comes first, and the client must `initialize` again (one more Agent Query). `mcp-ollama.py` does this automatically and prints a notice.

| Tier | Monthly Limit |
|---|---|
| Free | Disabled |
| Growth | 100 |
| Enterprise | Unlimited |
| Enterprise Plus | Unlimited |

Counter stored in `<data_dir>/mcp_queries.json`, signed with a key bound to the licensee. Resets automatically on the first day of each UTC month — no restart required. The MCP server and `vledger sql --ask` re-read the file before every query, so they share one count.

**Counter missing or failed verification (Growth):** Agent Queries are refused with a message naming the problem, and `/health` reports `"agent_query_counter_verified": false`. Run `vledger license install <license.json>` to write a new counter. Installing again, or installing a renewal for the same licensee, keeps a valid count. After upgrading from a version with the unsigned counter, run `vledger license install` once.

### MCP Security Note

The MCP server does not implement TLS. Bind to `127.0.0.1` (default) or place behind a TLS-terminating reverse proxy for non-loopback access.

All MCP tool inputs are validated server-side before any SQL is constructed:
- Date/timestamp parameters (`from`, `to`) are validated against an ISO-8601 character whitelist — any character that is not a digit, hyphen, colon, `T`, `Z`, or `+` is rejected before the SQL string is built.
- `LIKE`-pattern parameters have `%`, `_`, and `\` escaped before interpolation.
- FTS5 full-text search inputs have operator characters (`*`, `^`, `-`) stripped before phrase-quoting.

These controls supplement the SQL planner's statement-type whitelist and single-statement enforcement. Do not rely on them as the sole defence — run the MCP server behind authentication and restrict access to trusted clients only.

---

## 13. User Management

### Create Users

```bash
vledger user create \
  --data-dir /var/lib/vledger/data \
  --username alice \
  --role operator
# Password prompted interactively
```

### Roles and Capabilities

| Role | Read | Write | Verify / Merkle | Compliance | User Management |
|---|---|---|---|---|---|
| `admin` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `operator` | ✓ | ✓ | ✓ | — | — |
| `auditor` | ✓ | — | ✓ | ✓ | — |
| `readonly` | ✓ | — | — | — | — |

### Common Operations

```bash
# Change password (revokes all active sessions for that user)
vledger user set-password --data-dir /var/lib/vledger/data --username alice

# Disable compromised account (revokes all active sessions immediately)
vledger user set-enabled --data-dir /var/lib/vledger/data \
  --username alice --enabled false

# Change role
vledger user set-role --data-dir /var/lib/vledger/data \
  --username alice --role auditor

# List all users
vledger user list --data-dir /var/lib/vledger/data

# Delete user
vledger user delete --data-dir /var/lib/vledger/data --username alice
```

### Initial Admin Credentials

After `vledger init`, an initial credential file is written at:
```
vledger-data/catalog/.admin_initial_credentials
```

**Delete this file after first login:**
```bash
rm /var/lib/vledger/data/catalog/.admin_initial_credentials
```

---

## 14. License Management

### Check Current License

```bash
vledger license --data-dir /var/lib/vledger/data
```

### Install or Renew a License

```bash
# Install a downloaded signed license. The signature and expiry are verified
# before it atomically replaces the active license.json.
vledger license install /path/to/new-license.json \
  --data-dir /var/lib/vledger/data

# Or pull the current signed license from the VectorGuard license server.
# Store the long-lived API token in a mode-0600 file instead of passing it
# on the command line.
vledger license sync \
  --server https://licenses.vectorguardlabs.com \
  --token-file /etc/vledger/license-token \
  --data-dir /var/lib/vledger/data
```

No service restart is required for pgwire or MCP. Running `vledger start --pgwire`
and `vledger mcp` processes re-read the license every five seconds and activate
newly entitled listeners automatically. Renewals with unchanged entitlements
do not restart listeners. Replication is the exception: its entitlement is
evaluated at startup, so restart the service after an upgrade or downgrade
that changes replication access.

For systemd deployments, install the units and hourly sync timer from
`deploy/systemd/`. See [deploy/systemd/README.md](deploy/systemd/README.md).

### License Expiry Behavior

- Checked at startup and every five seconds by the live license monitor
- Pgwire and MCP listeners stop when their entitlement is lost; the core ledger stays up
- Replication is initialized at startup and requires a service restart to change
- Free tier operates indefinitely with no license file

**What happens to your data when a license lapses.** Nothing is locked. The ledger, hash chain, and all stored data remain readable and writable on the Free tier. Pgwire and MCP listeners stop within five seconds. Replication and startup-gated features (compliance reports, HSM key-source setup, key rotation) are evaluated at the next service start. Audit-log export falls back to the Free 30-day window. `vledger export`, `backup`, `restore`, `verify`, `reconcile`, and `audit-package` keep working on every tier. If you intend to leave VectorLedger, follow [DECOMMISSION.md](./DECOMMISSION.md) and finish the exports while the license is still active.

Contact **pavon@vectorguardlabs.com** at least 30 days before expiry.

### License Tiers

| Tier | Nodes | Features | Price |
|---|---|---|---|
| **Free** | 1 | Core ledger, 30-day audit export | Free |
| **Growth** | 1 production node + 1 hot standby | Single-node deployment, pgwire, local agentic AI, 100 agent queries/month, WAL replication to one hot standby, compliance evidence tools, unlimited audit export | $2,499/mo |
| **Enterprise** | Up to 5 production nodes | Multi-node deployment, HSM key management, unlimited agent queries, advanced replication (up to 4 replicas), compliance evidence tools, priority support | $9,999/mo |
| **Enterprise Plus** | Up to 10 production nodes | Everything in Enterprise, expanded deployment capacity (up to 9 replicas), advanced deployment support, enhanced SLA options | $14,999/mo |

A node is a replication primary or one of its replicas. The primary turns away replicas beyond the tier's limit during the handshake with `replica limit reached`, and the replica keeps retrying with back-off. Priority support, advanced deployment support, and SLA options are part of the commercial agreement and are not enforced by the binary.

---

## 15. Compliance Rules and Reports

### Generate a Report

```bash
# SOC 2 Type II
vledger compliance-report \
  --data-dir /var/lib/vledger/data \
  --standard soc2 \
  --format markdown \
  --output soc2-$(date +%Y%m%d).md

# PCI-DSS v4
vledger compliance-report \
  --data-dir /var/lib/vledger/data \
  --standard pci-dss \
  --format json \
  --output pci-$(date +%Y%m%d).json
```

Reports check real filesystem state — not pre-written documentation. See [SECURITY.md](./SECURITY.md) for the full list of controls evaluated.

### Key Findings That Cause PCI-DSS FAIL

| Finding | Remediation |
|---|---|
| `MASTER_KEY_PLACEHOLDER.txt` present | Remove the placeholder file; configure a real key source |
| Key source is `env` or `file` | Migrate to `vault`, `aws_kms`, or PyHSM (Req 3.5) |
| No CA-signed TLS certificate | Replace self-signed cert with CA-signed cert |

### Accounting Rules Versioning

```bash
# View current version
vledger rules show --data-dir ./vledger-data

# Set a new version
vledger rules set \
  --data-dir ./vledger-data \
  --version "2.0" \
  --description "Updated exposure limits" \
  --effective-date 2027-01-01

# View history
vledger rules history --data-dir ./vledger-data
```

Rule versions provide an immutable audit trail of accounting policy changes.

---

## 16. Audit Report Generation and Log Management

### WORM Audit Log

Written to `audit/audit.log` via O_APPEND. Every event is BLAKE3-hashed into an independent chain and fsync'd before returning.

All security-relevant events recorded:

| Event | Trigger |
|---|---|
| `server_started` | Every `vledger start` |
| `auth_event` | Every login attempt (success and failure) |
| `query_executed` | Every SQL statement |
| `entry_posted` | Every committed journal entry |
| `account_created` | Every new account |
| `account_closed` | Every account closure |
| `key_rotated` | Every key rotation |
| `replication_event` | Replica connect/disconnect |
| `approval_requested` | Entry queued for approval (requester, agent session, required approvals) |
| `approval_granted` | An approver signed off |
| `approval_rejected` | A request was rejected; nothing posted |
| `approved_entry_posted` | An approved entry was committed (requester, agent session, approvers) |
| `backup_created` | Every backup |
| `key_rotation_started` | Start of key rotation |

### Export the Audit Log

```bash
# JSON export for a date range
vledger audit-export \
  --data-dir /var/lib/vledger/data \
  --format json \
  --from 2026-09-01T00:00:00Z \
  --to 2026-09-30T23:59:59Z \
  --output /tmp/audit-september-2026.json

# CSV export
vledger audit-export \
  --data-dir /var/lib/vledger/data \
  --format csv \
  --output /tmp/audit.csv
```

### Generate a Cryptographic Audit Package

```bash
vledger audit-package \
  --data-dir /var/lib/vledger/data \
  --tenant "Acme Corp" \
  --description "Q3 2026 audit package" \
  --period-start 2026-07-01 \
  --period-end 2026-09-30 \
  --output /var/lib/vledger/audit/q3-2026-commitment.json
```

### Generate an Entry-Level Proof

```bash
vledger audit-proof \
  --data-dir /var/lib/vledger/data \
  --commitment /var/lib/vledger/audit/q3-2026-commitment.json \
  --sequence 786295 \
  --output entry-786295-proof.json
```

### Verify a Package (No Server Required)

```bash
vledger verify-audit-package --file q3-2026-commitment.json
vledger verify-audit-package --file entry-786295-proof.json
```

An external auditor can verify a package without access to the database, server, or credentials.

---

## 17. Self-Test

Run all three phases before every production deployment.

### Phase 1 — Chain Integrity Self-Test

```bash
# Default (100,000 entries)
vledger verify --data-dir ./vledger-data --self-test

# Development-scale (10,000 entries)
vledger verify --data-dir ./vledger-data --self-test --entries 10000

# Enterprise-scale (1,000,000 entries)
vledger verify --data-dir ./vledger-data --self-test --entries 1000000
```

Creates a fresh isolated database, writes N random entries, verifies the full chain, and cleans up. Never touches production data.

### Phase 2 — Recovery Self-Test

```bash
vledger self-test --data-dir ./vledger-data
```

Runs deterministic recovery scenarios: power_loss_mid_commit, segment_boundary_crash, checkpoint_deleted, checkpoint_corrupted, concurrent_open_refused, multi_entry_batch_spanning_segment.

### Phase 3 — Production Hardening Self-Test

```bash
vledger self-test-phase3 --data-dir ./vledger-data
```

### Phase 4 — Correction Concurrency Tests

Run the targeted concurrency suite for correction idempotency (concurrent posts of the same reversal/correction keys) and the database-layer constraints:

```bash
cargo test --package vledger-ledger correction_concurrency
```

Expected output: 7 tests pass —
- `concurrent_correction_idempotency`
- `correction_loser_receives_winner_result_not_error`
- `partial_correction_recovery_only_missing_half_written`
- `correction_does_not_disturb_unrelated_entries`
- `high_concurrency_correction_stress_50_tasks`
- `schema_version_is_current` *(v1.8.0: asserts `PRAGMA user_version == 2`)*
- `database_unique_constraint_prevents_duplicate_without_app_layer_check` *(asserts schema version 2 before bypassing `post_entry` to prove SQLite UNIQUE + CHECK constraints fire independently)*

All three phases plus the concurrency suite must pass before deploying a new build to production.

---

## 18. Security Hardening Checklist

Run through this entire checklist before going to production:

**File system permissions:**
- [ ] `chmod 700 /var/lib/vledger/data`
- [ ] `chmod 700 /var/lib/vledger/data/keys/`
- [ ] `chmod 700 /var/lib/vledger/data/catalog/`

**Key management:**
- [ ] Remove `keys/MASTER_KEY_PLACEHOLDER.txt` if present
- [ ] Switch from `file` or `env` key source to PyHSM, Vault, or KMS
- [ ] Confirm Model 2 (remote mTLS) PyHSM for production

**TLS:**
- [ ] Replace self-signed TLS certificate with a CA-signed one:
  ```bash
  cp /path/to/server.crt /var/lib/vledger/data/keys/server.crt
  cp /path/to/server.key /var/lib/vledger/data/keys/server.key
  ```

**User accounts:**
- [ ] Change the default admin password:
  ```bash
  vledger user set-password --data-dir /var/lib/vledger/data --username admin
  ```
- [ ] Delete the initial credential file:
  ```bash
  rm /var/lib/vledger/data/catalog/.admin_initial_credentials
  ```
- [ ] Create per-user accounts with minimum required roles (principle of least privilege)

**Firewall:**
- [ ] Port 5433 accessible only to application servers
- [ ] Port 5432 accessible only to application servers
- [ ] Port 5434 (replication) accessible only to replica hosts
- [ ] Port 9090 (metrics) accessible only to monitoring infrastructure
- [ ] Port 3000 (MCP) accessible only from 127.0.0.1 unless behind a TLS reverse proxy
- [ ] Port 8088 (browser gateway) bound to 127.0.0.1, or behind GATEWAY_TLS_CERT/KEY and restricted to analyst networks

**Tamper evidence (checkpoints):**
- [ ] Record the signing public key from `vledger init` with your auditor, kept apart from the checkpoints
- [ ] Install `vledger-checkpoint.timer` with a configured `/etc/vledger/ship-checkpoint` ([deploy/systemd/README.md](deploy/systemd/README.md#hourly-signed-checkpoints); hourly by default), or schedule `vledger checkpoint create` and copy each file off the machine
- [ ] Ship to a destination the ledger's operators cannot rewrite (object-lock bucket, auditor inbox, another team's host)
- [ ] `systemctl start vledger-checkpoint.service` succeeds and the file arrives at the destination
- [ ] `vledger checkpoint verify --file <shipped copy> --trusted-pubkey <hex>` passes

**License:**
- [ ] Install the license with `vledger license install <license.json>` (or `vledger license sync`), not by copying the file
- [ ] `vledger license` shows no warnings, and on Growth or above shows an `Agent Qs` line with queries remaining (not `BLOCKED`)
- [ ] License expiry is more than 30 days out

**Testing:**
- [ ] Run all three self-test phases and confirm they pass
- [ ] Run `SELECT VERIFY_CHAIN()` and confirm `status = OK`
- [ ] Schedule daily `VERIFY_CHAIN()` cron job
- [ ] Schedule daily backup cron job
- [ ] Perform a documented restore drill from a real backup before going live

**MCP server (if used):**
- [ ] Bind MCP server to `127.0.0.1` (the default) unless behind a TLS-terminating reverse proxy
- [ ] Restrict network access to port 3000 to trusted AI assistant clients only
- [ ] Confirm MCP server version is 1.5.5 or later (contains SQL injection fixes for date parameters and LIKE wildcards)
- [ ] Confirm database schema is at version 2 (v1.8.0+) — verify with `vledger sql --query "PRAGMA user_version"` against the SQLite file; should return `2`
- [ ] If running an older version, disable `summarize_period`, `audit_report`, and `resolve_account` tools via firewall or by not granting MCP access to untrusted callers until upgraded

**Browser investigation gateway (if used):**
- [ ] Run as an unprivileged service account with read access only to the ledger TLS certificate; no data-directory write access is needed
- [ ] Use `auditor` or another account that can run `VERIFY_ENTRY`, `VERIFY_CHAIN`, and `MERKLE_ROOT`; do not share the bootstrap `admin` credential. `readonly` cannot run those checks, so R1 stops rather than passing them
- [ ] Set `R5_THRESHOLD_AMOUNT` to the compliance-approved value and supply `COUNTERPARTY_ALLOWLIST`; without an allow-list, R6 is an explicit analyst answer, not a ledger fact
- [ ] Confirm the gateway receives a proof for the entry lookup; it requests `with_proof: true` directly. `--with-proofs` is optional and only affects ordinary client queries
- [ ] Keep `GATEWAY_BIND` on loopback, or configure `GATEWAY_TLS_CERT`/`GATEWAY_TLS_KEY` for a non-loopback bind
- [ ] Run `node --test gateway/server.test.mjs` after any gateway change

**Alert channels (recommended for production):**
- [ ] Create `catalog/alerts.json` with at least one webhook channel pointing to your on-call system (Slack, PagerDuty, Teams)
- [ ] Set `min_severity: "critical"` for your paging destination and `min_severity: "warning"` for non-urgent channels
- [ ] Verify a test alert fires by temporarily stopping and restarting the server with a broken chain (use `vledger verify --self-test` in a separate data directory, not production)

**CI/CD verification:**
```bash
cargo test --package vledger-ledger --package vledger-sql \
           --package vledger-server --package vledger-audit \
           --package vledger-replication --package vledger-compliance \
           --package vledger-foureyes --package vledger-hsm \
           --package vledger-license --package vledger-crypto \
           --package vledger-wal --package vledger-mcp
```
All tests must pass before deploying a new build to production. The `vledger-ledger` package includes the correction concurrency suite (`correction_concurrency_tests`) — 7 tests covering TOCTOU race behaviour under 20–50 concurrent callers, schema migration verification, and the database-layer UNIQUE constraint on `idempotency_key`.

---

## 19. Performance Tuning

### WAL Sync Mode

| Mode | Durability | TPS (relative) | When to Use |
|---|---|---|---|
| `group_commit` (default) | Up to 1 flush interval (default 2ms) | Highest | Most deployments |
| `per_record` | Zero data loss on crash | ~30–50% lower | Strict regulatory (e.g. PCI-DSS per_record requirement) |

```bash
# Group commit (default — 2ms flush interval)
--wal-sync-mode group_commit --group-commit-delay-ms 2

# Higher throughput (larger flush window)
--wal-sync-mode group_commit --group-commit-delay-ms 10

# Zero data loss
--wal-sync-mode per_record
```

> `WalSyncMode::NoSync` is not available in release binaries. It is gated behind `--features dev-no-sync` at compile time.

### Connection Limits

Default: 128 native + 64 pgwire. Increase for high-concurrency deployments:

```bash
--max-connections 500
```

### Query Timeout

Default: 30 seconds. Reduce for stricter SLAs:

```bash
--query-timeout-ms 10000
```

### Storage

| Storage Type | Use Case | Notes |
|---|---|---|
| Local NVMe (e.g. AWS i4i) | Highest TPS | Best fsync latency |
| EBS gp3 | Most deployments | Adequate, simpler ops |
| EBS io2 | per_record workloads | 10,000+ IOPS recommended |

Minimum recommended free disk space: 20% of data directory size at all times.

### Memory Allocator

VectorLedger uses jemalloc on Linux and macOS (`tikv-jemallocator`) to prevent ~7 GB RSS accumulation during large WAL recovery. No configuration needed — it is the default allocator in the release binary.

---

## 20. Failure Modes and Recovery

### Server Won't Start

| Error Message | Cause | Fix |
|---|---|---|
| `Data directory not found` | Wrong `--data-dir` path | Check path; run `vledger init` if new install |
| `cannot lock data directory` | Another `vledger` process is running | `pkill vledger`; check for stale PID files |
| `HSM daemon not reachable` | PyHSM is down | Start PyHSM; check socket/endpoint |
| `Feature 'pgwire' is not available` | License tier too low | Remove `--pgwire` or upgrade license |
| `Audit log cannot be opened` | Permissions or disk full | Check disk space; `chmod 700 data/audit/` |
| `gateway: set VLEDGER_CA_CERT=...` | Gateway has no way to verify the ledger certificate | Set `VLEDGER_CA_CERT=<data-dir>/catalog/tls_cert.pem`, or `VLEDGER_TLS_INSECURE=1` for loopback-only throwaway tests |
| `gateway: GATEWAY_BIND is not loopback` | Non-loopback HTTP would expose passwords | Set `GATEWAY_TLS_CERT` and `GATEWAY_TLS_KEY`, or bind to `127.0.0.1` |
| `ledger_connected:false` in `/api/health` | Ledger is down or TLS trust is wrong | Start `vledger start`; check host/port, CA, and `VLEDGER_TLS_SERVERNAME` |

### Hash Chain Broken (`VERIFY_CHAIN()` Returns Non-OK)

This is a critical incident. **Do not accept new writes until resolved.**

1. Stop the server: `kill -TERM $(cat /var/run/vledger.pid)`
2. Run: `vledger verify --data-dir /var/lib/vledger/data`
3. Note the sequence number where the chain breaks
4. Do not modify any files in the data directory
5. Contact `pavon@vectorguardlabs.com` immediately
6. Restore from the most recent verified backup

### WAL Corruption on Startup

**Symptom:** Log shows `torn_write_detected=true` during recovery.

1. The server automatically truncates at the corruption point and continues
2. Transactions after the last clean checkpoint are discarded
3. Run `VERIFY_CHAIN()` after startup to confirm integrity
4. The number of discarded transactions is logged as `discarded=N`
5. If `discarded > 0`, notify affected clients of the data loss

### Disk Full

1. Stop the server gracefully
2. Expand the volume or free space
3. Verify: `df -h /var/lib/vledger`
4. Restart the server

### PyHSM Unreachable at Startup

The server will refuse to start if PyHSM is configured but unreachable (fail-closed behavior).

1. Check PyHSM daemon: `systemctl status pyhsm` or `ls -la /tmp/pyhsm.sock`
2. Start PyHSM before restarting VectorLedger

### Replica Lagging or Disconnected

1. Check replica logs for `Replication error:` entries
2. Verify network connectivity from replica to primary port 5434
3. Verify `replication_secret.hex` matches on both nodes
4. If replica has diverged significantly, reseed from a backup:

```bash
# On primary
vledger backup --data-dir /var/lib/vledger/data --output /tmp/reseed.tar
scp /tmp/reseed.tar ubuntu@replica:/tmp/
scp /var/lib/vledger/data/replication_secret.hex \
  ubuntu@replica:/var/lib/vledger/data/

# On replica
pkill vledger
vledger restore --from /tmp/reseed.tar \
  --target /var/lib/vledger/data --force
# Restart vledger start-replica
```

### Forgotten Admin Password

1. Stop the server
2. Check for the initial credential file:
   ```bash
   cat /var/lib/vledger/data/catalog/.admin_initial_credentials
   ```
3. If the file is gone, reset the password in direct mode:
   ```bash
   vledger user set-password \
     --data-dir /var/lib/vledger/data \
     --username admin
   ```
   This works only when the server is stopped.

---

## 21. SQL Syntax Notes and Client Compatibility

### Quoting Rules

```sql
-- Numeric literal: no quotes
SELECT * FROM ledger WHERE sequence = 45289;

-- String literal: single quotes only (standard)
SELECT * FROM ledger WHERE description = 'Payment to Jeremy Tamura';

-- Non-standard: double-quoted string literals
-- Do NOT use this form — behavior may change without notice
SELECT * FROM ledger WHERE description = "Payment to Jeremy Tamura";  -- avoid
```

Use single quotes for string values at all times. Double-quote string acceptance is a parser quirk, not a supported feature, and will break if the query is run against a standard PostgreSQL instance.

### Ledger-derived columns for investigations

`SELECT * FROM ledger` preserves the original column order and appends the following fields. They are derived from the ledger's append-only event indexes rather than mutable entry rows:

| Column | Meaning |
|---|---|
| `effective_status` | Query-time lifecycle status (settlement event, then reversal index, then stored status) |
| `reverses_entry_id` | UUID of the entry this reversal corrects, if any |
| `reversed_by` | UUID of the reversal entry, if the entry has been reversed |
| `approved_by` | Second principal recorded on the entry, if any |
| `prev_hash` | Hash of the previous chain entry (zero hash for sequence 1) |

`SELECT * FROM accounts` preserves the original columns and appends the account policy fields used by R9 and exposure checks:

| Column | Meaning |
|---|---|
| `require_non_negative_balance` | Whether Asset/Expense balance may go negative |
| `exposure_limit` | Aggregate debit limit per entry, in minor units (`NULL` = no limit) |
| `require_four_eyes` | Whether entries touching the account require a second approver |
| `legal_hold` | Whether the account blocks new entries and reversals |
| `parent_id` | Parent account UUID for hierarchical charts, if any |
| `created_at` | Account creation timestamp |

### Unsupported Features

| Feature | Notes |
|---|---|
| `pg_catalog.*` | System catalog tables do not exist |
| `information_schema.*` | Not implemented |
| `\dt`, `\d`, `\l` psql meta-commands | Query `pg_catalog` internally — not supported |
| `CREATE TABLE`, `DROP TABLE` | Fixed schema, append-only |
| `UPDATE`, `DELETE` | Immutable by design |
| `CREATE INDEX`, `ALTER TABLE` | Not supported |

### Recommended SQL Clients

| Tool | Notes |
|---|---|
| `psql` | Use `sslmode=require` and `host=127.0.0.1` (force IPv4) |
| DBeaver Community | Set `assumeMinServerVersion=9.0`; dismiss Test Connection error |
| TablePlus | Works without special configuration |
| DataGrip | Works without special configuration |

### Connecting via psql

```bash
psql "host=127.0.0.1 port=5432 user=admin dbname=vledger sslmode=require"
```

---

---

## 22. Benchmarking

The `vledger-bench` tool (included in the workspace under `tools/vledger-bench/`) measures throughput and latency for a running VectorLedger instance.

### Running a Benchmark

The server must be running before invoking `vledger-bench`.

```bash
vledger-bench \
  --server 127.0.0.1:5433 \
  --clients 10 \
  --transactions 1000 \
  --workload mixed \
  --report bench-report.json
```

| Flag | Default | Description |
|---|---|---|
| `--server <HOST:PORT>` | `127.0.0.1:5433` | Running vledger server address |
| `--clients <N>` | `10` | Number of concurrent client goroutines |
| `--transactions <N>` | `1000` | Transactions per client |
| `--workload <mixed\|insert\|select>` | `mixed` | Workload distribution (70% INSERT / 30% SELECT for `mixed`) |
| `--report <PATH>` | — | Write a JSON report file at completion |

### Reference Performance Numbers

Measured on Apple Silicon, `group_commit` mode, 10 clients × 1,000 transactions (70% INSERT / 30% SELECT):

| Metric | Result |
|---|---|
| Throughput | 430 TPS |
| Min latency | 311 µs |
| p50 latency | 23 ms |
| p95 latency | 36 ms |
| p99 latency | 42 ms |

These numbers are measured with `group_commit` at default 2 ms flush interval. `per_record` mode will show 30–50% lower throughput with zero-loss durability.

---

## 23. Recovery Point and Time Objectives

| Scenario | RPO | RTO |
|---|---|---|
| Process crash (WAL replay) | 0 committed transactions | Minutes |
| Hard power loss (group_commit) | Up to 1 flush interval (default 2ms) | Minutes |
| Hard power loss (per_record) | 0 committed transactions | Minutes |
| Manual replica failover | 0 (replica is synchronous) | Minutes (manual steps) |
| Full restore from backup | Equals backup interval (typically 24h) | Depends on data size — measure quarterly |

**Minimum recommended practices:**
- Daily backups
- Quarterly restore drills (documented)
- Daily `VERIFY_CHAIN()` health checks
- Retain at least 30 days of backup archives

Measure your actual RTO by timing a restore drill on a representative dataset. Do not rely on estimates — time it.

The optional browser investigation gateway is stateless and is not part of the ledger's RPO/RTO. If it stops, ledger writes and existing clients are unaffected; restart it with the same configuration and verify `GET /api/health` reports `ledger_connected:true`. Do not treat a gateway restart as ledger recovery — always run `VERIFY_CHAIN()` after ledger recovery itself.

---

## 24. Browser Investigation Gateway

`gateway/server.mjs` is a dependency-free Node 18+ process that serves `index.html` and a small read-only HTTP API. A browser cannot open the ledger's native TLS socket, so the gateway holds that connection on the user's behalf. It is the only supported way to make the investigation UI read a live ledger; opening `index.html` from disk is an offline rule lab only.

### Install and start

```bash
# 1. Start the ledger.
vledger start --data-dir ./vledger-data --bind 127.0.0.1:5433

# 2. In a second terminal, create an analyst account
#    (auditor can run VERIFY_* but cannot post).
vledger user create --username analyst1 --role auditor

# 3. Start the gateway, pinning the ledger certificate.
VLEDGER_CA_CERT=./vledger-data/catalog/tls_cert.pem \
R5_THRESHOLD_AMOUNT=5000000 \
COUNTERPARTY_ALLOWLIST=/etc/vledger/counterparties.json \
node gateway/server.mjs

# 4. Open http://127.0.0.1:8088 and sign in with the ledger account.
```

`COUNTERPARTY_ALLOWLIST` is a JSON array of approved counterparty IDs (for example `["CP-119", "CP-044"]`). If it is omitted, the page asks the analyst to answer R6 manually because the ledger has no counterparty approval list.

### Source-of-truth behaviour

The UI applies rules R1–R11 to the gateway response, not to browser-entered values:

| Rule input | Source |
|---|---|
| Entry ID, description, domain, amount, currency | `ledger` / `ledger_lines` |
| Content/chain hash validity (R2) | `VERIFY_ENTRY(N)` plus matching row hashes |
| Prior chain linkage (R3) | `VERIFY_CHAIN(N-1, N)` and `prev_hash`/`chain_hash` comparison when the predecessor is visible |
| Merkle proof (R7) | Per-query entry proof (`with_proof: true`) compared with `MERKLE_ROOT(N, N)` |
| Timestamp order (R8) | `posted_at` of the entry and predecessor |
| Reversal state (R4) | `effective_status`, `reverses_entry_id`, `reversed_by` |
| Four-eyes policy (R9) | `accounts.require_four_eyes` and `approved_by` |
| Counterparty ID (R6) | Hash-protected entry metadata |
| R5 threshold | Gateway policy: `R5_THRESHOLD_AMOUNT` (default 5,000,000 minor units) |
| Counterparty approval (R6) | Gateway allow-list; analyst only when no allow-list is configured |
| Draft narrative | Template text; not an AI output |

Ledger-derived fields are locked in the browser, including empty values. Missing evidence causes **R1 STOP**; a definite hash/chain/proof failure causes the corresponding legal escalation. The four-eyes approval action is not exposed by the read-only gateway; use the ledger's four-eyes workflow and then reload the entry.

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `VLEDGER_HOST` / `VLEDGER_PORT` | `127.0.0.1` / `5433` | Ledger native protocol |
| `VLEDGER_CA_CERT` | none (required for loopback) | PEM used to verify the ledger certificate |
| `VLEDGER_TLS_SERVERNAME` | `localhost` when a CA is pinned and the host is an IP | Certificate name to verify |
| `VLEDGER_TLS_INSECURE=1` | off | Skip certificate checks; loopback ledger only |
| `GATEWAY_BIND` | `127.0.0.1:8088` | HTTP listen address |
| `GATEWAY_TLS_CERT` / `GATEWAY_TLS_KEY` | none | Required when `GATEWAY_BIND` is not loopback |
| `R5_THRESHOLD_AMOUNT` | `5000000` | R5 threshold in minor units |
| `COUNTERPARTY_ALLOWLIST` | none | JSON file containing an array of approved counterparty IDs |
| `GATEWAY_INDEX_HTML` | `../index.html` | UI file to serve |
| `VERIFY_CHAIN_TIMEOUT_MS` | `1800000` | Timeout for full chain or Merkle requests |
| `MERKLE_MAX_RANGE` | `1000000` | Maximum `/api/merkle` range |

### Operations

- `GET /api/health` returns `ledger_connected` based on a background TLS probe that never authenticates and never sends SQL. Inspect `ledger_error` when it is false.
- `GET /api/entries/:seq/investigation` issues one entry lookup with proof, `VERIFY_ENTRY`, a two-entry `VERIFY_CHAIN`, the previous entry, the entry's `ledger_lines`, an `IN (...)` lookup for at most 256 referenced accounts, and `MERKLE_ROOT(N, N)`. It does not scan the ledger.
- Session cookies are `HttpOnly; SameSite=Strict` (and `Secure` over HTTPS); sessions expire after 15 minutes idle or 55 minutes total. Ledger tokens expire after 60 minutes.
- Per-user ledger RBAC and the WORM audit log apply. Use `auditor` or a least-privilege account, not the bootstrap admin.
- Run `node --test gateway/server.test.mjs` after changes; CI has a `Browser gateway` job.

---

## 25. Banking Connector Integration

VectorLedger ships a vendor-agnostic banking connector framework comprising three crates. This section covers operating the `vledger ingest` subcommand in production.

### Architecture

```
Banking API (Jack Henry Banno, Plaid, Open Banking, etc.)
        │
        ▼
vledger-banno-connector  (or any CoreBankingConnector implementation)
        │
        ▼
vledger ingest pipeline
        │  1. ensure_contra_account()   — creates EXTERNAL_TRANSFER if absent
        │  2. ensure_account()          — creates VectorLedger accounts (idempotent)
        │  3. fetch_transactions()      — pulls from banking API
        │  4. post_entry()              — double-entry, idempotency key dedup
        │  5. verify_chain_integrity()  — BLAKE3 chain verified after every run
        │  6. generate_audit_package()  — Ed25519-signed Merkle commitment
        ▼
LedgerStore (WAL fsynced, chain extended)
```

### Prerequisites

1. VectorLedger data directory must be initialized before first ingestion run:

```bash
vledger init --data-dir /var/lib/vledger/data --key-source file
```

2. Environment variables must be set:

```bash
export BANNO_CLIENT_ID=<client_id_from_developer_dashboard>
export BANNO_CLIENT_SECRET=<client_secret_from_developer_dashboard>
export BANNO_REDIRECT_URI=http://localhost:8080/dynamic   # default
export BANNO_BASE_URL=https://digital.garden-fi.com       # Garden / override for production
```

### Running the Pipeline

**Interactive mode (OAuth browser flow):**
```bash
vledger ingest \
  --data-dir /var/lib/vledger/data \
  --source banno \
  --audit-package /var/lib/vledger/audit/$(date +%Y%m%d)-audit.json \
  --domain banno-production
```

**Scripted / CI mode (pre-existing token):**
```bash
vledger ingest \
  --data-dir /var/lib/vledger/data \
  --token $BANNO_ACCESS_TOKEN \
  --user-id $BANNO_USER_ID \
  --audit-package /var/lib/vledger/audit/$(date +%Y%m%d)-audit.json \
  --domain banno-production
```

**All flags:**

| Flag | Default | Description |
|---|---|---|
| `-d, --data-dir <PATH>` | `./vledger-data` | VectorLedger data directory |
| `-s, --source <NAME>` | `banno` | Connector to use (`banno` is the only built-in connector) |
| `--token <TOKEN>` | — | Pre-existing OAuth access token (skips interactive flow). Falls back to `BANNO_ACCESS_TOKEN` |
| `--user-id <ID>` | — | User ID associated with the token. Falls back to `BANNO_USER_ID` |
| `-o, --audit-package <PATH>` | auto-timestamped | Path to write the Ed25519-signed Merkle audit package |
| `--domain <DOMAIN>` | `banno` | VectorLedger domain for ingested journal entries |
| `-l, --log-level <LEVEL>` | `info` | Log level (trace, debug, info, warn, error) |

### Idempotency

The pipeline is safe to run on a schedule. Every transaction is posted with the source transaction ID as the idempotency key. Re-running against already-ingested data produces:

```
║  TRANSACTIONS                                 ║
║    Fetched:   N                               ║
║    Posted:    0                               ║
║    Skipped:   N                               ║
║    Failed:    0                               ║
```

No duplicate entries are ever written. The Merkle root is identical across all runs over the same data set.

### Ingestion Report

Every run writes a JSON report to `<data-dir>/last-ingest-report.json`:

```json
{
  "started_at": "2026-11-05T01:20:24Z",
  "completed_at": "2026-11-05T01:20:25Z",
  "connector": "vledger-banno-connector",
  "source_system": "Jack Henry Banno Consumer API",
  "accounts_fetched": 2,
  "accounts_created": 2,
  "accounts_existing": 0,
  "transactions_fetched": 2,
  "entries_posted": 2,
  "entries_skipped": 0,
  "entries_failed": 0,
  "total_ledger_entries": 2,
  "chain_tip": "560c40ec...",
  "chain_verified": true,
  "audit_package_path": "./audit-package.json"
}
```

### systemd Deployment

All three services use the single `vledger` binary. The token written by `auth.py` is passed via `EnvironmentFile`.

**`/etc/systemd/system/vledger.service`:**
```ini
[Unit]
Description=VectorLedger cryptographic ledger server
After=network.target

[Service]
Type=simple
User=vledger
Group=vledger
EnvironmentFile=/opt/vledger/auth/token.env
ExecStart=/opt/vledger/bin/vledger start \
  --data-dir /opt/vledger/data \
  --bind 127.0.0.1:5433 \
  --pgwire \
  --wal-sync-mode group_commit
Restart=on-failure
RestartSec=5
StandardOutput=append:/opt/vledger/logs/vledger.log
StandardError=append:/opt/vledger/logs/vledger.log

[Install]
WantedBy=multi-user.target
```

**`/etc/systemd/system/vledger-mcp.service`:**
```ini
[Unit]
Description=VectorLedger MCP server (AI agent interface)
After=vledger.service
Requires=vledger.service

[Service]
Type=simple
User=vledger
Group=vledger
EnvironmentFile=/opt/vledger/auth/token.env
ExecStart=/opt/vledger/bin/vledger mcp \
  --bind 127.0.0.1:3000 \
  --server 127.0.0.1:5433 \
  --data-dir /opt/vledger/data \
  --username admin
Restart=on-failure
RestartSec=5
StandardOutput=append:/opt/vledger/logs/vledger-mcp.log
StandardError=append:/opt/vledger/logs/vledger-mcp.log

[Install]
WantedBy=multi-user.target
```

**`/etc/systemd/system/vledger-ingest.service`:**
```ini
[Unit]
Description=VectorLedger Jack Henry ingestion pipeline
After=vledger.service
Requires=vledger.service

[Service]
Type=oneshot
User=vledger
Group=vledger
EnvironmentFile=/opt/vledger/auth/token.env
ExecStart=/opt/vledger/bin/vledger ingest \
  --data-dir /opt/vledger/data \
  --source banno \
  --token $BANNO_ACCESS_TOKEN \
  --user-id $BANNO_USER_ID \
  --domain banno-production
StandardOutput=append:/opt/vledger/logs/vledger-ingest.log
StandardError=append:/opt/vledger/logs/vledger-ingest.log

[Install]
WantedBy=multi-user.target
```

**Enable and load:**
```bash
sudo systemctl daemon-reload
sudo systemctl enable vledger vledger-mcp
```

**Demo / production flow:**
```bash
# 1. Authenticate (writes BANNO_ACCESS_TOKEN and BANNO_USER_ID to token.env)
python3 /opt/vledger/bin/auth.py

# 2. Run ingestion
sudo systemctl start vledger-ingest
sudo systemctl status vledger-ingest

# 3. Start ledger + MCP servers
sudo systemctl start vledger vledger-mcp
sudo systemctl status vledger vledger-mcp

# 4. Verify MCP server is up
curl http://127.0.0.1:3000/health
```

> **Token expiry:** Banno OAuth tokens expire in 900 seconds (15 minutes). Re-run `auth.py` before each demo or scheduled ingestion run and restart the affected services to pick up the new token from `token.env`.

### Querying Ingested Data

```bash
# All entries
vledger sql --data-dir /var/lib/vledger/data --username admin \
  --query "SELECT sequence, description, status, domain FROM ledger LIMIT 100"

# Specific entry by sequence number
vledger sql --data-dir /var/lib/vledger/data --username admin \
  --query "SELECT * FROM ledger WHERE sequence = 1"

# Account balances
vledger sql --data-dir /var/lib/vledger/data --username admin \
  --query "SELECT code, name, account_type, currency, balance FROM accounts"

# Verify the hash chain
vledger sql --data-dir /var/lib/vledger/data --username admin \
  --query "SELECT VERIFY_CHAIN()"

# Merkle root over a range
vledger sql --data-dir /var/lib/vledger/data --username admin \
  --query "SELECT MERKLE_ROOT(1, 100)"
```

### Adding a New Banking Connector

To integrate a new banking provider, create a new crate that implements `CoreBankingConnector` from `vledger-banking-core`:

```rust
use vledger_banking_core::{
    CoreBankingConnector, CoreBankingError,
    types::{AccountQuery, ConnectorStatus, NormalizedAccount,
            NormalizedTransaction, TransactionQuery},
};

pub struct MyBankConnector { /* auth state, http client */ }

impl CoreBankingConnector for MyBankConnector {
    async fn authenticate(&mut self) -> Result<(), CoreBankingError> { … }
    async fn fetch_accounts(&self, params: &AccountQuery)
        -> Result<Vec<NormalizedAccount>, CoreBankingError> { … }
    async fn fetch_transactions(&self, params: &TransactionQuery)
        -> Result<Vec<NormalizedTransaction>, CoreBankingError> { … }
    async fn health_check(&self) -> ConnectorStatus { … }
    fn name(&self) -> &'static str { "vledger-mybank-connector" }
    fn source_system(&self) -> &'static str { "My Bank API" }
}
```

Pass the connector to `IngestPipeline::run()` — the pipeline, chain verification, and audit package generation work identically regardless of source system.

### Monitoring

Add these checks to your existing monitoring:

| Check | Threshold | Action |
|---|---|---|
| `chain_verified: false` in report | Any | Stop ingestion, run `VERIFY_CHAIN()`, page on-call |
| `entries_failed > 0` in report | Any | Investigate failed transactions in logs |
| Ingestion run not completed | > 24 h | Alert — pipeline may be stalled |
| Audit package not generated | Any run | Verify `--audit-package` flag is set |

### Security Notes

- Store `BANNO_CLIENT_SECRET` in a secrets manager (Vault, AWS Secrets Manager) — never in environment files committed to source control.
- OAuth access tokens expire in 900 seconds (15 minutes). For scheduled runs, implement token refresh or re-authenticate before each run.
- The data directory contains ingested transaction data. Apply the same access controls as the VectorLedger data directory — mode 0700, accessible only to the `vledger` service user.
- Never commit the data directory, `last-ingest-report.json`, or audit package files to source control.

---

## 26. Banking Demo — Jack Henry Banno Garden

Complete step-by-step demo script for showing VectorLedger to a bank using live Jack Henry data. Two paths are provided for each server step: **manual** (two terminal windows) and **systemd** (single binary, three unit files).

---

### Before the Meeting

**1. Check your license includes AgenticAI:**

```bash
vledger license --data-dir ./demo-data
```

Confirm `agentic_ai` appears in the features list. If it doesn't, contact `pavon@vectorguardlabs.com` before the meeting.

**2. Get a fresh Jack Henry token** (tokens expire in 15 minutes — do this right before you start):

```bash
python3 ~/vectorguard/jxchange/auth.py
```

Save the `access_token` and `user_id` from the SUCCESS output. You'll need them in Step 3.

> If using systemd, `auth.py` writes the token automatically to `/opt/vledger/auth/token.env` — no manual copy needed.

**3. Have two terminal windows open and ready** (manual path only).

---

### Step 1 — Initialize a Clean Data Directory

```bash
vledger init --data-dir ./demo-data --key-source file
```

> **systemd:** Replace `./demo-data` with `/opt/vledger/data`. Run as the `vledger` service user:
> ```bash
> sudo -u vledger vledger init --data-dir /opt/vledger/data --key-source file
> ```

Tell the bank: *"We're starting from zero. Nothing pre-loaded. Every record you're about to see comes directly from your Jack Henry environment in real time."*

---

### Step 2 — Authenticate to Jack Henry

```bash
python3 ~/vectorguard/jxchange/auth.py
```

The script opens an authorization URL. Open it in the browser, log in, complete 2FA. The terminal prints a SUCCESS block with your access token.

> **systemd:** `auth.py` writes `BANNO_ACCESS_TOKEN` and `BANNO_USER_ID` to `/opt/vledger/auth/token.env` automatically. No manual token handling needed.

Tell the bank: *"This is a live authenticated connection to the Jack Henry Banno environment. We're using OAuth 2.0 with PKCE — the same standard your mobile banking app uses."*

---

### Step 3 — Run the Ingestion Pipeline

**Manual:**

```bash
vledger ingest \
  --data-dir ./demo-data \
  --token <access_token_from_step_2> \
  --user-id 75b6830d-d6ab-4e89-93d6-a9d9ac77503c \
  --audit-package ./demo-audit-package.json
```

**systemd:**

```bash
sudo systemctl start vledger-ingest
sudo systemctl status vledger-ingest
```

The report prints as it runs:

```
╔══════════════════════════════════════════════════════════════╗
║  VectorLedger Ingestion Report                               ║
╠══════════════════════════════════════════════════════════════╣
║  Source:      Jack Henry Banno Consumer API                   ║
║  Accounts Created:   2                                        ║
║  Transactions Posted: 2                                       ║
║  Integrity: ✅ VERIFIED                                        ║
║  Audit Package: ./demo-audit-package.json                     ║
╚══════════════════════════════════════════════════════════════╝
```

Tell the bank: *"Every transaction Jack Henry returned was posted to VectorLedger as a double-entry journal entry. Each one carries an idempotency key — the same transaction can never post twice regardless of how many times this pipeline runs. The BLAKE3 hash chain was extended and verified on every write."*

---

### Step 4 — Query the Raw Data

```bash
vledger sql --data-dir ./demo-data --username admin \
  --query "SELECT sequence, description, status, domain FROM ledger"
```

```bash
vledger sql --data-dir ./demo-data --username admin \
  --query "SELECT code, name, account_type, currency, balance FROM accounts"
```

> **systemd:** Replace `./demo-data` with `/opt/vledger/data` in all `vledger sql` commands.

Tell the bank: *"The data is queryable. Standard SQL. Every record that came from Jack Henry is here, in a cryptographically linked ledger."*

---

### Step 5 — Verify the Hash Chain

```bash
vledger sql --data-dir ./demo-data --username admin \
  --query "SELECT VERIFY_CHAIN()"
```

Output: `CHAIN_OK — 2 entries verified`

Tell the bank: *"Every entry in this ledger has been verified. The BLAKE3 hash chain is intact from the first record to the last. Any modification to any historical record — by anyone, including a database administrator — would break this chain immediately."*

---

### Step 6 — Start the Ledger Server

**Manual** — open Terminal 1:

```bash
vledger start \
  --data-dir ./demo-data \
  --bind 127.0.0.1:5433 \
  --pgwire \
  --wal-sync-mode group_commit
```

Wait for: `INFO VectorLedger listening addr=127.0.0.1:5433`

**systemd:**

```bash
sudo systemctl start vledger
sudo systemctl status vledger
```

---

### Step 7 — Start the MCP Server

**Manual** — open Terminal 2:

```bash
vledger mcp \
  --bind 127.0.0.1:3000 \
  --data-dir ./demo-data \
  --server 127.0.0.1:5433
```

**systemd:**

```bash
sudo systemctl start vledger-mcp
sudo systemctl status vledger-mcp
```

**Confirm it's running (both paths):**

```bash
curl http://127.0.0.1:3000/health
```

Expected response:

```json
{
  "ok": true,
  "service": "vledger-mcp",
  "version": "2.5.5",
  "tools": 24
}
```

Tell the bank: *"VectorLedger now exposes 24 tools over the Model Context Protocol. A local AI model running on this machine can now query, reason about, and audit this ledger data directly, and prepare entries that your staff approve — no client data is sent to an outside AI provider."*

---

### Step 8 — Connect the AI Agent

Start an interactive session with a local Ollama model (see [Local AI Agent (Ollama)](#local-ai-agent-ollama)):

```bash
ollama pull qwen3.5:9b
python3 mcp-ollama.py --model qwen3.5:9b
```

Keep the terminal visible so the bank can see each `→ tool:` call as the model queries the ledger.

---

### Step 9 — Let the AI Query the Data Live

Ask these questions out loud, one at a time. Don't pre-script the answers — the point is that the AI is querying live cryptographically verified data in real time.

**Start with the basics:**

> *"What are the balances on all accounts?"*

> *"Show me all transactions in the ledger"*

**Move to verification:**

> *"Verify the hash chain and tell me if the ledger is intact"*

> *"What is the Merkle root over all entries?"*

**Ask for reasoning:**

> *"Explain why the checking account is at its current balance"*

> *"Summarize the financial activity for this period"*

**Ask for audit evidence:**

> *"Generate an audit report for all activity"*

> *"Are there any policy violations or anomalies in the transaction history?"*

Tell the bank: *"The AI is not guessing or hallucinating. Every answer it gives is backed by a direct query to the cryptographic ledger. The chain integrity is verified as part of every response. This is audit-ready output, generated in seconds, from data that cannot be tampered with."*

---

### Step 10 — Demonstrate Tamper Detection

Tell the bank: *"Now I'm going to do something that would be impossible to detect in a traditional database. I'm going to modify a historical record directly."*

Run the self-test tamper simulation:

```bash
vledger self-test --data-dir ./demo-data
```

Or show it manually — open the SQLite database directly, change a description field on sequence 1, then run:

```bash
vledger sql --data-dir ./demo-data --username admin \
  --query "SELECT VERIFY_CHAIN()"
```

Output:

```
CHAIN_BROKEN at sequence 1 — content_hash mismatch
```

Tell the bank: *"The moment that record was changed, the chain broke. Not at the end — at the exact point of modification. This is not a log you can clear. This is not an audit trail someone can edit. The mathematics of the hash chain make tampering immediately and permanently detectable."*

Then ask the AI the same question:

> *"Verify the hash chain and tell me if the ledger is intact"*

The AI will report the broken chain through the MCP tools.

---

### Step 11 — Show the Audit Package

```bash
cat ./demo-audit-package.json
```

Point out the key fields:

```json
{
  "merkle_root":    "cfc8a48b...",
  "root_signature": "ed25519 signature hex...",
  "chain_tip":      "560c40ec...",
  "entry_count":    2,
  "algorithm":      "BLAKE3 + Ed25519"
}
```

Tell the bank: *"This file is a cryptographic commitment over the entire ledger. It was signed with an Ed25519 key. Your external auditor can verify this file independently — without touching your database, without credentials, without running any VectorLedger software. The math verifies itself."*

---

### Step 12 — Generate the Compliance Report

```bash
vledger compliance-report \
  --data-dir ./demo-data \
  --standard soc2 \
  --format markdown \
  --output ./soc2-report.md

cat ./soc2-report.md
```

Tell the bank: *"This is machine-generated SOC 2 Type II evidence. Not documentation someone wrote. Evidence computed from the actual system state — encryption at rest confirmed, hash chain integrity confirmed, audit log chain confirmed, replication status confirmed. This is what your next audit looks like."*

---

### Step 13 — Prove Idempotency

Get a fresh token and run the pipeline a second time.

**Manual:**

```bash
python3 ~/vectorguard/jxchange/auth.py

vledger ingest \
  --data-dir ./demo-data \
  --token <fresh_token> \
  --user-id 75b6830d-d6ab-4e89-93d6-a9d9ac77503c \
  --audit-package ./demo-audit-package-2.json
```

**systemd:**

```bash
python3 /opt/vledger/bin/auth.py

sudo systemctl start vledger-ingest
sudo systemctl status vledger-ingest
```

Show the report:

```
║  Transactions Posted:  0   ║
║  Transactions Skipped: 2   ║
║  Integrity: ✅ VERIFIED     ║
```

Tell the bank: *"The same data from Jack Henry came in again. Nothing was double-posted. The Merkle root is identical to the first run. You can run this pipeline on a schedule every hour and the ledger stays consistent — no manual deduplication, no reconciliation job, no cleanup process needed."*

---

### Closing Statement

*"What you just saw was Jack Henry transaction data — pulled live from an authenticated banking environment — ingested into a cryptographically verifiable ledger, queried by an AI agent, verified by a BLAKE3 hash chain, and committed to an Ed25519-signed Merkle audit package. Every piece of that is running on a single binary with no external dependencies. It runs on any Linux server you already have. It connects to your existing Jack Henry infrastructure. And it makes every transaction in your system tamper-detectable, audit-ready, and AI-queryable — from day one."*

---

### systemd Quick Reference

```bash
# After running auth.py — start everything
sudo systemctl start vledger-ingest   # ingest first (Type=oneshot)
sudo systemctl start vledger          # ledger server
sudo systemctl start vledger-mcp      # MCP / AI server

# Check all three
sudo systemctl status vledger vledger-mcp vledger-ingest

# Follow logs live during the demo
sudo journalctl -u vledger -f
sudo journalctl -u vledger-mcp -f
sudo journalctl -u vledger-ingest -f

# Reload after editing unit files
sudo systemctl daemon-reload

# Enable on boot (ledger + MCP only — ingest is on-demand)
sudo systemctl enable vledger vledger-mcp
```
