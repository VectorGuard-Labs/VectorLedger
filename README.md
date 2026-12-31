# VectorLedger

**A cryptographically verifiable database engine built for institutions that can't afford to trust their own database.**

VectorLedger is a purpose-built, append-only financial ledger written entirely in Rust. Every journal entry is linked by a tamper-evident BLAKE3 hash chain, every page of data is encrypted at rest with AES-256-GCM, and every query result can carry a cryptographic Merkle proof proving the returned data has not been modified since it was written. Historical tampering is **cryptographically detectable** — any modification to a past record invalidates every hash in the chain from that point forward.

Built by [VectorGuard Labs](https://vectorguardlabs.com) · **Version 2.5.0** · License: BUSL-1.1

---

## Table of Contents

1. [Why VectorLedger?](#why-vectorledger)
2. [Key Features](#key-features)
3. [Architecture Overview](#architecture-overview)
4. [Quick Install](#quick-install)
5. [Quick Start](#quick-start)
6. [SQL Dialect](#sql-dialect)
7. [Double-Entry Accounting Model](#double-entry-accounting-model)
8. [Client Libraries](#client-libraries)
9. [MCP Server](#mcp-server)
10. [pgwire Support](#pgwire-support)
11. [Licensing Tiers](#licensing-tiers)
12. [Performance](#performance)
13. [Changelog](#changelog)
14. [Further Reading](#further-reading)

---

## Why VectorLedger?

Traditional relational databases treat audit trails as an afterthought: triggers that can be disabled, log tables that can be truncated, and backup files that can be silently replaced. For organizations operating under SOC 2, PCI-DSS, financial regulation, or internal zero-trust policies, this is not good enough.

VectorLedger makes tampering **cryptographically detectable**:

- A row written years ago cannot be changed without invalidating every hash in the chain from that point to the present.
- Every SELECT response optionally carries a Merkle proof that any client can independently verify.
- The audit log is WORM-append-only — each event is hashed into the next, forming a second independent tamper-evident chain.
- The compliance engine generates machine-generated **technical evidence supporting SOC 2 Type II and PCI-DSS v4 control assessments** — not pre-written documentation.

> **Important scope note:** VectorLedger generates technical evidence *supporting* an audit. It does not by itself make an organization compliant. Organizational compliance requires additional controls, policies, and independent auditor assessment beyond what any database engine can provide.

---

## Key Features

### Core Ledger Engine

- **Double-entry accounting** enforced at the type level — every journal entry must balance (debits == credits) before it is accepted
- **Append-only storage** — entries are never modified or deleted; corrections are posted as explicit reversal entries that extend the hash chain
- **BLAKE3 hash chain** — every journal entry contains `H(sequence || prev_hash || content_hash)`, forming an unbroken chain from first entry to last
- **16 financial invariants** enforced in code on every write — not by policy (see [Double-Entry Accounting Model](#double-entry-accounting-model))
- **Idempotency keys** — duplicate submissions for the same financial event are detected and skipped without double-posting
- **Multi-domain support** — each account and entry is tagged to a legal entity or business domain
- **Hash-protected metadata** — arbitrary JSON metadata included in `canonical_bytes()` and indexed via SQLite FTS5 for full-text search
- **Settlement lifecycle** — entries support `Pending → Settled | Failed` status transitions as append-only events
- **Legal holds** — accounts can be placed under a legal hold, blocking all new entries, reversals, and settlement transitions
- **Reconciliation** — on-demand balance reconciliation recomputes all account balances from journal lines; every run is **persisted as an append-only `ReconciliationRecord`** to the WAL with run timestamp, entries scanned, discrepancy count, and chain tip at time of run
- **Snapshot isolation** — `current_snapshot()` captures a sequence-number read fence; `balance_at_snapshot()` and `entries_at_snapshot()` provide consistent point-in-time reads without blocking writers

### Cryptographic Security

- **AES-256-GCM** encryption at rest with per-table keys derived via HKDF-SHA256 from a master key — compromising one table key does not expose others
- **Ed25519** commit signing on every WAL commit record — external auditors can verify the transaction log without trusting the server
- **Argon2id** password hashing (64 MiB / 3 iterations / 4 lanes — above OWASP minimum)
- **Merkle proofs** on every SELECT response — clients can verify the returned rows match the committed database state
- **ZeroizeOnDrop** on all sensitive key material — private keys are erased from memory when dropped
- `WalSyncMode::NoSync` is a **compile-time feature gate**, not a runtime option — it does not exist in the release binary type system

### HSM and Secrets Management

- **PyHSM integration** — Model 1 (local Unix socket) and Model 2 (remote mTLS) deployment
- **AWS CloudHSM** and **Azure Dedicated HSM** (Thales Luna Network HSM 7) via bridge sidecars
- **HashiCorp Vault KV v2** and **AWS KMS** as additional key backends
- Raw key material never accessible from the VectorLedger host in Model 2

### Compliance and Audit

- **SOC 2 Type II** (8 controls) and **PCI-DSS v4** (9 controls) compliance evidence reports
- **WORM audit log** with its own independent BLAKE3 hash chain
- **Cryptographic audit packages** — Ed25519-signed Merkle commitments over any entry range
- **Four-eyes (dual-control) approval** workflow for high-value transactions
- **Persistent reconciliation history** — every `vledger reconcile` run is stored as an immutable WAL record with full discrepancy details, run timestamp, and chain tip
- **Retention policy scheduling** — daily background evaluation writes `RETENTION_EVAL` audit events documenting compliance posture (WORM-compatible — no deletion)
- **Alert channels** — critical events (chain integrity failures, financial invariant violations) routed to Slack, PagerDuty, Teams, or any webhook via `catalog/alerts.json`

### Developer Experience

- **PostgreSQL wire protocol** compatibility (port 5432) — connect with psql, DBeaver, any PG driver
- **MCP server** — local AI models (Ollama: `qwen3.5:9b`, `granite4.2:8b`, `gemma4:e4b`, `gpt-oss:20b`, `deepseek-r1:7b`, `gemma4:e4b-8k`, `gpt-oss:20b-8k`, `qwen3.5-16k:latest`) can query and write to the ledger directly; no client data is sent to frontier-model providers
- **Natural-language queries** via `vledger sql --ask`, translated by a local Ollama model
- **Client SDKs** for Go, Python, and TypeScript
- **24 MCP tools** including 5 financial reasoning tools; agents prepare entries, people approve them
- **Ledger-backed browser investigation UI** — `index.html` is served by `gateway/server.mjs`, a dependency-free Node 18+ read-only gateway. Entry data, hashes, chain linkage, Merkle results, amount, lifecycle/reversal state, and account policy come from the ledger; ledger-derived fields are locked and missing evidence returns STOP

---

## Architecture Overview

```
┌──────────────────────────────────────────────────────────┐
│  vledger process                                         │
│                                                          │
│  Port 5433 — Native TLS (JSON protocol)                  │
│  Port 5432 — PostgreSQL wire protocol (--pgwire)         │
│  Port 9090 — Prometheus metrics (--metrics-addr)         │
│  Port 5434 — WAL replication (replication.json present)  │
│  Port 3000 — MCP server HTTP+SSE (vledger mcp)           │
└──────────────────┬───────────────────────────────────────┘
                   │
   ┌───────────────┴────────────────┐
   │  vledger-data/                 │
   │  ├── wal/          WAL segments│
   │  ├── pages/        Page store  │
   │  ├── indexes/      SQLite idx  │
   │  ├── catalog/      Users, meta │
   │  ├── audit/        WORM log    │
   │  ├── keys/         Key config  │
   │  ├── foureyes/     Approval Q  │
   │  └── snapshots/    Backups     │
   └────────────────────────────────┘
                   │
   ┌───────────────┴────────────────┐
   │  PyHSM daemon (port 8443 mTLS) │
   │  Master key sealed inside      │
   └────────────────────────────────┘
```

An optional **browser investigation gateway** (`gateway/server.mjs`, Node 18+) sits in front of the native TLS listener. It serves `index.html` and a fixed read-only HTTP API on `127.0.0.1:8088` by default, holds the ledger TLS connection, and passes each signed-in user's ledger token through to the server. It stores no passwords and writes nothing to the ledger.

### Crates Overview

| Crate | Responsibility |
|---|---|
| `vledger` | Main binary, CLI subcommands |
| `vledger-ledger` | Core ledger engine, 16 financial invariants |
| `vledger-crypto` | All cryptographic primitives (BLAKE3, AES-256-GCM, Ed25519, Argon2id) |
| `vledger-wal` | Write-ahead log, durability, recovery |
| `vledger-pages` | Encrypted page store |
| `vledger-sql` | SQL parser, planner, executor |
| `vledger-server` | TLS 1.3 server, RBAC, sessions, rate limiting |
| `vledger-pgwire` | PostgreSQL wire protocol v3 compatibility |
| `vledger-mcp` | Model Context Protocol server, 24 tools |
| `vledger-hsm` | HSM integration (PyHSM, AWS CloudHSM, Azure HSM) |
| `vledger-secrets` | Secrets manager backends (Vault, KMS, env, file) |
| `vledger-audit` | WORM audit log with independent hash chain |
| `vledger-compliance` | SOC 2 and PCI-DSS compliance evidence reports |
| `vledger-foureyes` | Approval queue for agent-prepared and four-eyes entries |
| `vledger-replication` | Synchronous hot-standby WAL replication |
| `vledger-license` | License tier enforcement, Ed25519 verification |
| `vledger-kani` | 21 formal verification (Kani) proof harnesses |
| `vledger-banking-core` | Vendor-agnostic banking connector trait and normalized types |
| `vledger-banno-connector` | Jack Henry Banno Consumer API connector (OAuth 2.0 + PKCE) |
| `vledger-ingest` | Ingestion pipeline library — powers `vledger ingest` subcommand |

### Key Invariants

- Only one `vledger` process may open a data directory at a time (enforced by advisory lock).
- PyHSM must be reachable before `vledger start` — startup fails closed if PyHSM is down.
- The WORM audit log is append-only and fsync'd on every write.
- TLS 1.3 is mandatory on all connections — plain-text is rejected.

---

## Quick Install

### Option 1 — Install script (recommended)

**macOS / Linux:**
```bash
curl --proto '=https' --tlsv1.2 -sSf \
  https://raw.githubusercontent.com/VectorGuard-Labs/VectorLedger/main/install.sh | bash
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/VectorGuard-Labs/VectorLedger/main/install.ps1 | iex
```
**Note:** The install script URL remains the same; it fetches the latest version-specific binary.

### Option 2 — Download a release binary

Pre-built binaries for v2.5.0 are available on the [GitHub Releases page](https://github.com/VectorGuard-Labs/VectorLedger/releases/tag/v2.5.0):

| Platform | Filename | wget |
|---|---|---|
| Linux x86_64 (glibc) | `vledger-v2.5.0-linux-x86_64.tar.gz` | `wget https://github.com/VectorGuard-Labs/VectorLedger/releases/download/v2.5.0/vledger-v2.5.0-linux-x86_64.tar.gz` |
| Linux x86_64 **musl** (fully static) | `vledger-v2.5.0-linux-x86_64-musl.tar.gz` | `wget https://github.com/VectorGuard-Labs/VectorLedger/releases/download/v2.5.0/vledger-v2.5.0-linux-x86_64-musl.tar.gz` |
| Linux ARM64 (glibc) | `vledger-v2.5.0-linux-aarch64.tar.gz` | `wget https://github.com/VectorGuard-Labs/VectorLedger/releases/download/v2.5.0/vledger-v2.5.0-linux-aarch64.tar.gz` |
| Linux ARM64 **musl** (fully static) | `vledger-v2.5.0-linux-aarch64-musl.tar.gz` | `wget https://github.com/VectorGuard-Labs/VectorLedger/releases/download/v2.5.0/vledger-v2.5.0-linux-aarch64-musl.tar.gz` |
| macOS x86_64 | `vledger-v2.5.0-macos-x86_64.tar.gz` | `wget https://github.com/VectorGuard-Labs/VectorLedger/releases/download/v2.5.0/vledger-v2.5.0-macos-x86_64.tar.gz` |
| macOS ARM64 (Apple Silicon) | `vledger-v2.5.0-macos-aarch64.tar.gz` | `wget https://github.com/VectorGuard-Labs/VectorLedger/releases/download/v2.5.0/vledger-v2.5.0-macos-aarch64.tar.gz` |

> **musl builds** (`*-musl`) are fully statically linked — no glibc dependency. Use them for Alpine Linux, distroless containers, or any system with an older or non-standard libc.

Each release is accompanied by a checksums file and a CycloneDX SBOM. Verify before installing:

```bash
# Linux — checks the archives you downloaded; the others are skipped
sha256sum -c --ignore-missing vledger-v2.5.0-checksums.txt

# macOS
shasum -a 256 -c --ignore-missing vledger-v2.5.0-checksums.txt
```

Each line must end in `OK`. Download the checksums file from the release page over HTTPS. v2.5.0 is published with SHA-256 checksums and a CycloneDX SBOM; it has no cosign signatures, so there are no `.sig` files to verify.

### Option 3 — Build from source

Prerequisites: Rust toolchain 1.80+

```bash
git clone https://github.com/VectorGuard-Labs/VectorLedger.git
cd VectorLedger
cargo build --release
# Binary at: target/release/vledger
```

---

## Quick Start

### 1. Initialize a new database

```bash
# Development (file-based key — not for production)
vledger init --data-dir ./vledger-data --key-source file

# Production (local PyHSM)
vledger init --data-dir /var/lib/vledger/data --key-source pyhsm

# Production (remote PyHSM with mTLS)
vledger init \
  --data-dir /var/lib/vledger/data \
  --key-source remote-pyhsm \
  --pyhsm-endpoint https://pyhsm.internal.example.com:8443 \
  --pyhsm-ca-cert /etc/vledger/pyhsm-ca.pem \
  --pyhsm-client-cert /etc/vledger/client.crt \
  --pyhsm-client-key /etc/vledger/client.key
```

### 2. Start the server

```bash
vledger start \
  --data-dir ./vledger-data \
  --bind 127.0.0.1:5433 \
  --pgwire \
  --wal-sync-mode group_commit
```

### 3. Run SQL queries

```bash
# Interactive REPL
vledger sql --username admin --server 127.0.0.1:5433

# Single query
vledger sql --username admin \
  --query "SELECT BALANCE('CASH')"

# Natural-language query (local Ollama model, AgenticAI license)
ollama pull qwen3.5:9b
vledger sql --ask "show me all payments over \$10,000 last week"
```

### 4. Post a journal entry

```sql
INSERT INTO accounts (code, name, account_type, currency, domain)
  VALUES ('CASH', 'Cash Account', 'Asset', 'USD', 'main');

INSERT INTO accounts (code, name, account_type, currency, domain)
  VALUES ('REV', 'Revenue', 'Income', 'USD', 'main');

INSERT INTO ledger (debit_account, credit_account, amount, description, currency, domain)
  VALUES ('CASH', 'REV', 100000, 'Cash sale', 'USD', 'main');
-- amount is in minor units: 100000 = $1,000.00
```

### 5. Verify chain integrity

```bash
vledger sql --username admin \
  --query "SELECT VERIFY_CHAIN()"
```

### 6. Start the MCP server (AgenticAI license required)

```bash
vledger mcp --bind 127.0.0.1:3000

# Add to your MCP client config:
# { "mcpServers": { "vledger": { "url": "http://127.0.0.1:3000/sse" } } }
```

### 7. Start the browser investigation UI (optional)

```bash
# Start the ledger, then in another terminal create an analyst account.
vledger start --data-dir ./vledger-data
vledger user create --username analyst1 --role auditor

# Serve index.html and the read-only API on http://127.0.0.1:8088.
VLEDGER_CA_CERT=./vledger-data/catalog/tls_cert.pem node gateway/server.mjs
```

Open `http://127.0.0.1:8088` and sign in with a ledger account (the `auditor` role can run `VERIFY_*` but cannot post). The gateway runs fixed read-only statements; see `gateway/README.md` for `R5_THRESHOLD_AMOUNT`, `COUNTERPARTY_ALLOWLIST`, TLS, and session settings.

---

## SQL Dialect

VectorLedger implements a **financial-ledger SQL dialect** parsed by the `sqlparser` crate. It is PostgreSQL wire-protocol compatible but is not a full PostgreSQL implementation.

### Supported Tables

| Table | Description | Key Columns |
|---|---|---|
| `ledger` | Journal entries | `sequence`, `id`, `status`, `description`, `domain`, `effective_at`, `posted_at`, `external_ref`, `content_hash`, `chain_hash`, `lines`, `metadata`, `effective_status`, `reverses_entry_id`, `reversed_by`, `approved_by`, `prev_hash` |
| `ledger_lines` | Debit/credit lines | `date`, `sequence`, `entry_id`, `description`, `domain`, `account_id`, `dr_cr`, `amount`, `currency`, `status`, `metadata` |
| `accounts` | Chart of accounts | `id`, `code`, `name`, `account_type`, `currency`, `status`, `domain`, `balance`, `require_non_negative_balance`, `exposure_limit`, `require_four_eyes`, `legal_hold`, `parent_id`, `created_at` |

### Supported Operations

```sql
-- Query entries
SELECT * FROM ledger WHERE sequence = 786295;
SELECT sequence, status, description FROM ledger WHERE domain = 'main' LIMIT 100;
SELECT * FROM ledger WHERE sequence IN (1, 2, 3);

-- Query lines
SELECT * FROM ledger_lines WHERE entry_id = 'e99c3ea8-...';

-- Account balance
SELECT BALANCE('CASH');
SELECT BALANCE('e99c3ea8-7761-419b-9a5a-79b570220a13');

-- Hash chain integrity
SELECT VERIFY_CHAIN();
SELECT VERIFY_CHAIN(1, 100000);  -- range
SELECT VERIFY_ENTRY(786295);      -- single entry

-- Merkle root
SELECT MERKLE_ROOT(786295);             -- single entry
SELECT MERKLE_ROOT(786000, 786500);     -- range

-- Post an entry
INSERT INTO ledger (debit_account, credit_account, amount, description, currency, domain)
  VALUES ('CASH', 'REV', 100000, 'Cash sale', 'USD', 'main');

-- Create an account
INSERT INTO accounts (code, name, account_type, currency, domain)
  VALUES ('CASH', 'Cash Account', 'Asset', 'USD', 'main');
```

### Browser gateway and investigation UI

The browser UI (`index.html`) is served by `gateway/server.mjs`, a dependency-free Node 18+ process that holds the TLS connection to `vledger start` and exposes a small read-only HTTP API. Users sign in with their own ledger accounts; RBAC and the WORM audit log apply per user. The gateway issues only fixed, validated statements, and the browser renders ledger text escaped.

```bash
vledger start --data-dir ./vledger-data
VLEDGER_CA_CERT=./vledger-data/catalog/tls_cert.pem node gateway/server.mjs
# open http://127.0.0.1:8088 and sign in
```

When served by the gateway, investigations are **ledger-backed**: entry data, hashes, chain link, Merkle commitment, amount, lifecycle status, reversal links and account policy (`require_four_eyes`, exposure limits) come from the ledger. Ledger-derived fields are locked in the form; missing evidence makes R1 stop rather than accepting a browser-typed answer. Only policy not stored in the ledger (R5 threshold, counterparty allow-list) is supplied by gateway configuration or the analyst. See `gateway/README.md` for configuration and security properties.

### Not Supported

`UPDATE`, `DELETE`, `CREATE TABLE`, `DROP TABLE`, `CREATE INDEX`, `ALTER TABLE`, `pg_catalog.*`, `information_schema.*`

Multi-row `INSERT ... VALUES (...), (...)` is refused with an error: send one row per statement. (Before 1.8.6 such a statement posted only the first row and silently discarded the rest.)

### Important Notes

- **Amounts are always in minor units** — $10.00 USD = `1000` (integer cents). Never use decimals.
- **String literals use single quotes** — `'value'`. Double-quoted string literals are non-standard and may be removed in a future release.
- **Default scan cap**: 10,000 rows on unbounded full-table scans. Point lookups (`WHERE sequence = N`) bypass this cap.
- **RBAC on plans**: privilege is checked on the resolved query plan, not raw SQL text — immune to comment/whitespace bypass.
- **`MERKLE_ROOT()`** does not require `--with-proofs`. It is always available to `admin`, `operator`, and `auditor` roles.

### DBeaver Connection Note

DBeaver shows `SQL Error [02000]` on the **Test Connection** button because it runs catalog introspection queries that VectorLedger doesn't implement. This is cosmetic — the connection itself is open and authenticated. Dismiss the error and open a SQL editor; queries work normally. To suppress: set `assumeMinServerVersion=9.0` in DBeaver driver properties.

---

## Double-Entry Accounting Model

VectorLedger enforces **16 financial invariants at the engine layer** — not by policy or documentation. Every invariant is verified by the automated test suite on every release.

### The 16 Financial Invariants

**Core double-entry rules:**
1. **Debits == Credits** on every entry — `UnbalancedEntry` returned before any WAL write
2. **At least 2 lines** per entry — `TooFewLines` if fewer
3. **Non-zero amounts** — `ZeroAmount` enforced at the `Amount` type level (no float path exists to compile)

**Account validity:**
4. **Account existence** — every referenced account must exist — `AccountNotFound`
5. **Account status** — closed accounts reject new entries — `AccountClosed`
6. **Currency match** — each line must match the account's registered currency — `CurrencyMismatch`

**Balance protection:**
7. **Non-negative balance (opt-in)** — off by default, so overdrawn accounts keep posting and record a negative balance. Accounts with `require_non_negative_balance = true` (Asset and Expense only) reject entries that would take them below zero — `InsufficientFunds`
8. **Exposure limits** — aggregate debit in one entry cannot exceed the account's configured limit — `ExposureLimitExceeded`

**Legal and compliance controls:**
9. **Legal holds** — held accounts block all new entries, reversals, and settlement transitions — `AccountUnderLegalHold`
10. **Four-eyes requirement** — entries to accounts with `require_four_eyes = true` need a second person's approval (`vledger approval approve`); posting without one returns `FourEyesRequired`

**Reversal rules:**
11. **Reversal of posted only** — only `Posted` entries can be reversed — `CannotReverse`
12. **One reversal per entry** — `AlreadyReversed` on second attempt

**Cryptographic and structural integrity:**
13. **Sequence monotonicity** — strictly monotonic with no gaps
14. **Hash chain** — BLAKE3 chain maintained on every entry; `VERIFY_CHAIN()` detects any tampering
15. **Currency precision** — amounts cannot exceed max minor unit value for currency precision — `PrecisionViolation` (USD: 2, BTC: 8, ETH: 18)

**Idempotency:**
16. **Duplicate detection** — entries with the same idempotency key are detected and skipped — `IdempotencyConflict`

### Account Types

`Asset`, `Liability`, `Equity`, `Income`, `Expense`, `Suspense`

Normal balance directions:
- **Asset / Expense** → increased by Debits (positive balance = Debit)
- **Liability / Equity / Income** → increased by Credits (positive balance may appear as Credit/negative)

### Entry Status Lifecycle

```
Posted → Pending → Settled
                 → Failed
Posted → Reversed
       → Reversal
       → PendingApproval → Posted (after four-eyes approval)
                         → Rejected
```

### Corrections

The original entry is never modified or deleted. A correction is two compensating entries, and it goes through three separate steps:

1. **Propose** (agent, read-only). `propose_correction` looks up the entry and shows the reversal and corrected entry it would create. It writes nothing.
2. **Request** (agent, queues only). `request_correction(sequence, correct_amount_minor_units, reason)` builds both entries from the ledger's own record of the original — the agent supplies only the sequence, the new amount, and the reason. The reason is required (10–1,000 characters). The request is queued with the requesting user and agent session; nothing is posted. One open or approved correction is allowed per original entry.
3. **Approve** (a person). An operator or admin who is not the requester runs `vledger approval approve <id>`. At that moment the original is re-checked: it must still pass hash verification and still be `Posted`. If someone reversed it in the meantime, the approval fails and the request stays pending for rejection.

On approval the ledger appends:

- a **reversal** through the ledger's linked-reversal path: `reverses_entry_id` points at the original, the original's derived status becomes `Reversed`, and the link is committed in the same WAL transaction;
- the **corrected entry** at the right amount.

Both new entries carry `approved_by` and hash-protected metadata under `correction`: the role (`reversal` / `corrected_entry`), the approval ID, the original's ID and sequence, the reason, the requester, the agent session, the approvers, and (on the corrected entry) the reversal's ID. Each `approved_entry_posted` audit event records the entry's chain hash and `corrects_entry_id`, so the audit log and the ledger chain can be checked against each other with `VERIFY_ENTRY` / `VERIFY_CHAIN`. `vledger approval show <id>` prints the posted sequences and chain hashes.

No SQL statement, MCP tool, or CLI command updates or deletes a ledger entry.

### Global Ledger Equation

`Σ(Assets + Expenses) == Σ(Liabilities + Equity + Income)` — verified by `check_financial_invariants()`

---

## Client Libraries

All three SDKs speak the **native newline-delimited JSON wire protocol** over TLS 1.3 on port 5433.

**Wire protocol:** the first frame on a connection is a login. Every later request carries the returned session token.
```
Login:    {"auth": {"username": "analyst1", "password": "..."}}\n
          -> {"ok": true, "token": "<hex>", "role": "auditor"}\n
Request:  {"sql": "SELECT ...", "with_proof": false, "token": "<hex>"}\n
Response: {"ok": true, "columns": [...], "rows": [[...]], "rows_affected": N,
           "proof": {"root_hex": "...", "leaf_count": N, "verified": true}}\n
```

All three clients validate account identifiers via the same character allowlist (`^[A-Za-z0-9_\-\.:]{1,128}$`) before SQL interpolation to prevent injection. The MCP server additionally validates date/timestamp parameters against an ISO-8601 whitelist and escapes `LIKE`-pattern metacharacters before SQL construction (v1.5.5+).

### Python

```python
from vledger_client import VledgerClient

# Use host "localhost" with tls_ca_cert=<data-dir>/catalog/tls_cert.pem to verify the
# generated certificate; loopback without a CA cert skips verification with a warning.
with VledgerClient.connect("127.0.0.1", 5433, username="analyst1", password="...") as client:
    result = client.query("SELECT * FROM ledger LIMIT 10")
    for row in result.rows:
        print(row.get("description"), row.get("amount"))

    balance = client.balance("CASH")  # returns int (minor units)
    ok = client.verify_chain()        # returns bool

# With Merkle proofs
with VledgerClient.connect("127.0.0.1", 5433, with_proofs=True,
                           username="analyst1", password="...") as client:
    result = client.query("SELECT * FROM ledger WHERE sequence = 1")
    if result.proof:
        print(f"Merkle root: {result.proof.root_hex}")
        print(f"Verified: {result.proof.verified}")
```

Install: `pip install vledger-client` (or from `clients/python/`)

### TypeScript

```typescript
import { VledgerClient } from './src/client';

const client = await VledgerClient.connect({
  host: '127.0.0.1',
  port: 5433,
  tls: true,
  username: 'analyst1',
  password: process.env.VLEDGER_PASSWORD!,
});

const result = await client.query('SELECT * FROM ledger LIMIT 10');
for (const row of result.rows) {
  console.log(row.get('description'), row.get('amount'));
}

const balance = await client.balance('CASH'); // returns number (minor units)
const ok = await client.verifyChain();

// With Merkle proofs
const proofResult = await client.query(
  'SELECT * FROM ledger WHERE sequence = 1',
  { withProof: true }
);
console.log(proofResult.proof?.rootHex);

client.close();
```

Install: `npm install` in `clients/typescript/`

### Go

```go
import "github.com/VectorGuard-Labs/VectorLedger/clients/go/vledger"

client, err := vledger.Connect(vledger.Options{
    Host:     "127.0.0.1",
    Port:     5433,
    Username: "analyst1",
    Password: os.Getenv("VLEDGER_PASSWORD"),
    // UseTLS defaults to true. TLSCACert pins the server CA (use Host "localhost"
    // with the generated certificate); InsecureSkipVerify is for local testing only.
})
if err != nil { log.Fatal(err) }
defer client.Close()

result, err := client.Query("SELECT * FROM ledger LIMIT 10")
for _, row := range result.Rows {
    desc, _ := row.GetString("description")
    fmt.Println(desc)
}

balance, err := client.Balance("CASH") // returns int64 (minor units)
ok, err := client.VerifyChain()

// With Merkle proofs
result, err = client.Query(
    "SELECT * FROM ledger WHERE sequence = 1",
    vledger.WithProof(),
)
fmt.Println(result.Proof.RootHex)
```

---

## MCP Server

VectorLedger ships a [Model Context Protocol](https://modelcontextprotocol.io) server that lets local AI models query the ledger and prepare entries for human approval — no SQL required. Agentic AI runs only on local [Ollama](https://ollama.com) models so sensitive client data never leaves the machine.

Requires **AgenticAI** license feature (Growth, Enterprise, or Enterprise Plus tier).

### Starting the MCP Server

```bash
# Embedded — shares the data directory with a running vledger start
# (auto-detects port 5433 and switches to network mode)
vledger mcp --bind 127.0.0.1:3000

# Or point it at a specific server
vledger mcp --bind 127.0.0.1:3000 --server 127.0.0.1:5433

# Standalone binary (direct mode only: opens the data directory)
vledger-mcp --data-dir ./vledger-data --bind 127.0.0.1:3000
```

### Logging In

The MCP server holds no credentials of its own. Each client logs in on `initialize` with an `Authorization: Basic` header carrying the person's own VectorLedger username and password. Every tool call in that session runs with that person's role and tenant scope, and the audit log records them as the requester. A failed login is refused with JSON-RPC error code `-32002` and does not count as an Agent Query.

### Approval Workflow

An agent cannot post entries. It prepares them, and a person approves them outside MCP:

1. **Prepare.** `prepare_entry` (or `request_correction`) checks the accounts, currency, balances, limits, and tenant scope, then queues the entry. It needs an operator or admin login and an `idempotency_key`; repeating the key returns the same request instead of a duplicate.
2. **Authorize.** An operator or admin who is **not** the requester runs `vledger approval approve <id>` (or `reject <id> --reason …`). MCP has no approve tool, and the server refuses approval commands from agent connections.
3. **Commit.** The last required approval posts the entries with `approved_by` set. The ledger validates them again at that moment, and each entry's idempotency key (`<key>#<n>`) makes a retried approval safe.

| Request | Approvers needed |
|---|---|
| Agent-prepared entry | 1 |
| Agent-prepared entry ≥ the dual-approval threshold (default 1,000,000 minor units = $10,000.00) | 2, different people |
| Agent-prepared entry touching a `require_four_eyes` account | 2, different people |
| A person's SQL insert touching a `require_four_eyes` account (queued instead of failing) | 1 other person |

Set per-currency thresholds in `<data_dir>/approval_policy.json`:

```json
{ "dual_approval_threshold": { "default": 1000000, "JPY": 150000000 } }
```

Every step is written to the hash-chained audit log: `approval_requested` (requester, agent session and client, amount, required approvals, reason), `approval_granted`, `approval_rejected`, and `approved_entry_posted` (entry, requester, agent session, approvers). If the audit write fails, the step is refused.

```bash
vledger approval list
vledger approval show 3f2c…
vledger approval approve 3f2c…          # as someone other than the requester
vledger approval reject 3f2c… --reason "wrong vendor"
```

All SQL from MCP tools is read-only, and so is SQL generated by `vledger sql --ask`.

### Local AI Agent (Ollama)

`mcp-ollama.py` connects a local Ollama model to the MCP server. Only these models are accepted:
`qwen3.5:9b` (default), `granite4.2:8b`, `gemma4:e4b`, `gpt-oss:20b`, `deepseek-r1:7b`,
`gemma4:e4b-8k`, `gpt-oss:20b-8k`, `qwen3.5-16k:latest`. The Ollama URL must be a
loopback address. Standard library only — nothing to install.

The script logs in as you: it reads `VLEDGER_CLI_USER` / `VLEDGER_CLI_PASSWORD` or prompts, and only connects to an MCP server on this machine.

```bash
ollama pull qwen3.5:9b
python3 mcp-ollama.py --model qwen3.5:9b "What is the balance of the CASH account?"
python3 mcp-ollama.py --model gpt-oss:20b    # interactive session
```

See [OPERATIONS.md § Local AI Agent (Ollama)](OPERATIONS.md#local-ai-agent-ollama) for all flags.

### Health Endpoint

```bash
curl http://127.0.0.1:3000/health
# {"ok":true,"service":"vledger-mcp","version":"2.5.0","tools":24,
#  "agent_queries_used":3,"agent_query_counter_verified":true,"agent_queries_limit":100,
#  "agent_queries_remaining":97,"active_sessions":1,"session_timeout_secs":1800,
#  "session_max_age_secs":7200}
```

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
| `find_policy_violations` | Reasoning | Large transactions, pending-too-long, missing external refs, failed entries |
| `summarize_period` | Reasoning | One domain over a date range: counts by status, debit volume per currency, Merkle commitment, chain integrity |
| `audit_report` | Reasoning | Full cryptographic audit evidence report for a period |
| `run_compliance_check` | Compliance | Evaluate SOC 2 or PCI-DSS controls with PASS/FAIL/WARN evidence per control (admin/auditor role, `compliance_report` license feature) |
| `query_audit_log` | Compliance | Recent audit log events with a check of the audit log's own hash chain (admin/auditor role) |
| `resolve_account` | Identity | Resolve name/code/UUID → authoritative account ID (mandatory before writes) |
| `propose_correction` | Correction | Show reversal+correction plan (writes nothing) |
| `request_correction` | Correction | Queue a reversal + corrected entry, built from the ledger's record, for human approval |

**Execution modes:** all 24 tools work the same way in both modes.

- **Network mode (recommended for production):** `vledger mcp --server 127.0.0.1:5433` (or auto-detected when `vledger start` is running). The MCP server never opens the data directory; every tool, including `get_inclusion_proof`, `run_compliance_check`, and `query_audit_log`, is executed by the ledger server against its own ledger, audit log, license, and compliance evidence, as the logged-in user. The ledger server stays the single authority over ledger state, transactions, access control, verification, audit history, and compliance.
- **Direct mode:** `vledger mcp` with no server running, or the standalone `vledger-mcp` binary. The MCP process opens the data directory itself and calls the same server-side code, so results and access rules are identical. Use it for single-user or offline work.

### Agent Query Billing

One **Agent Query** is counted for each MCP `initialize` request and each successful `vledger sql --ask` translation. Both draw on the same monthly count.

**Sessions:** each `initialize` opens a session for that client and returns its ID in the `Mcp-Session-Id` response header. Every `tools/call` must send that header back; a call without a valid session is refused with JSON-RPC error code `-32001`. All tool calls inside a session count as one Agent Query. A session ends after 30 minutes without a request or 2 hours after it opened, whichever comes first, and the client must `initialize` again (one more Agent Query). `mcp-ollama.py` does this automatically and prints a notice.

| Tier | Agent Queries / Month |
|---|---|
| Free | Disabled |
| Growth | 100 |
| Enterprise | Unlimited |
| Enterprise Plus | Unlimited |

The counter file (`mcp_queries.json`) resets on the first day of each UTC month. It is signed with a key bound to the licensee. On Growth, a missing, edited, or corrupt counter file blocks Agent Queries until `vledger license install <license.json>` writes a new one; re-installing keeps a valid count. Enterprise and Enterprise Plus are unlimited and start a fresh counter instead. The signing key is derived from a constant in the binary, so the counter stops casual edits but is a metering mechanism, not a security control.

### Natural-Language Queries (`--ask`)

`--ask` translates the question to SQL with a model on the local Ollama server at
`http://127.0.0.1:11434/v1`. The endpoint is fixed — it cannot be pointed at a hosted AI provider,
proxy environment variables are ignored, and redirects are refused. No API key is needed.

```bash
ollama pull qwen3.5:9b
vledger sql --ask "show me all payments over \$10,000 last week"
vledger sql --ask "what is the balance of the CASH account" --model granite4.2:8b
vledger sql --ask "compute the Merkle root over entries 100000 to 200000"
```

| Flag | Default | Allowed values |
|---|---|---|
| `--model` | `qwen3.5:9b` | `qwen3.5:9b`, `granite4.2:8b`, `gemma4:e4b`, `gpt-oss:20b`, `deepseek-r1:7b`, `gemma4:e4b-8k`, `gpt-oss:20b-8k`, `qwen3.5-16k:latest` |

The generated SQL is printed to stderr as `→ SQL: ...` before execution. Only the question text and the static schema context are sent to the local model; no ledger data, credentials, or key material are included.

### `AGENT_SYSTEM_PROMPT`

A public `AGENT_SYSTEM_PROMPT` constant is exported from `vledger-mcp` and returned in the MCP `initialize` response's `instructions` field. It contains financially-aware instructions covering minor-units semantics, double-entry rules, account type normal balances, entry status lifecycle, tool routing guidance, and behavioral rules.

`mcp-ollama.py` uses this `instructions` field as the local model's system prompt.

---

## Banking Connectors

VectorLedger ships a vendor-agnostic banking connector framework that ingests transaction data from external banking APIs, normalizes it into double-entry journal entries, and posts it to the ledger — extending the BLAKE3 hash chain on every write.

### Architecture

```
Banking Core / Open Banking API
        │
        ▼
vledger-banno-connector  (or any future connector)
        │  implements CoreBankingConnector trait
        ▼
vledger-banking-core     (vendor-agnostic normalized types)
        │  NormalizedAccount, NormalizedTransaction, IngestRecord
        ▼
vledger-ingest pipeline
        │  account setup, double-entry posting, idempotency, audit log
        ▼
LedgerStore              (BLAKE3 chain extended, WAL fsynced)
        │
        ▼
Audit Package            (Ed25519-signed Merkle commitment)
```

### Crates

| Crate | Responsibility |
|---|---|
| `vledger-banking-core` | `CoreBankingConnector` trait, `NormalizedAccount`, `NormalizedTransaction`, `IngestRecord`, `MinorUnits` amount parser |
| `vledger-banno-connector` | Jack Henry Banno Consumer API: OAuth 2.0 Authorization Code + PKCE, account and transaction fetch, field mapping |
| `vledger-ingest` | Ingestion pipeline library — account provisioning, double-entry posting with idempotency keys, chain verification, audit package generation. Powers the `vledger ingest` subcommand |

### Vendor-Agnostic by Design

`vledger-banking-core` and `vledger-ingest` contain zero vendor-specific code. Adding support for a new banking provider (Plaid, FIS, Fiserv, Open Banking UK/PSD2, jXchange SOAP) requires only a new connector crate that implements `CoreBankingConnector`. The ingestion pipeline, cryptographic chain, and audit package generation are identical regardless of source.

### Running the Ingestion Pipeline

```bash
# Set environment variables
export BANNO_CLIENT_ID=<your_client_id>
export BANNO_CLIENT_SECRET=<your_client_secret>

# Initialize the data directory (first time only)
vledger init --data-dir ./vledger-data --key-source file

# Authenticate and get a token (interactive OAuth flow)
python3 ~/vectorguard/jxchange/auth.py

# Run the ingestion pipeline with a pre-existing token
vledger ingest \
  --data-dir ./vledger-data \
  --token <access_token> \
  --user-id <user_id_from_token> \
  --audit-package ./audit-package.json

# Or use interactive OAuth (opens browser)
vledger ingest \
  --data-dir ./vledger-data \
  --source banno \
  --audit-package ./audit-package.json
```

### Idempotency

The pipeline is safe to run on a schedule. Every transaction is posted with the source transaction ID as the idempotency key. Re-running the pipeline against the same data produces a report showing `Posted: 0 / Skipped: N` — no double-posting regardless of how many times it runs.

### Querying Ingested Data

After ingestion, query the data with `vledger sql`:

```bash
# All entries
vledger sql --data-dir ./vledger-data --username admin \
  --query "SELECT sequence, description, status FROM ledger LIMIT 100"

# Account balances
vledger sql --data-dir ./vledger-data --username admin \
  --query "SELECT code, name, account_type, balance FROM accounts"

# Verify the hash chain
vledger sql --data-dir ./vledger-data --username admin \
  --query "SELECT VERIFY_CHAIN()"

# Merkle root over all entries
vledger sql --data-dir ./vledger-data --username admin \
  --query "SELECT MERKLE_ROOT(1, 2)"
```

---

## pgwire Support

VectorLedger implements the PostgreSQL wire protocol v3 on port 5432. Requires **Growth or higher** license.

Enable at startup:
```bash
vledger start --data-dir ./vledger-data --pgwire
```

Connect with psql:
```bash
psql "host=127.0.0.1 port=5432 user=admin dbname=vledger sslmode=require"
```

TLS 1.3 is mandatory — plain-text connections are rejected. Authentication is cleartext password inside TLS, verified against Argon2id hashes.

**Merkle proofs via pgwire:** start with `--with-proofs --pgwire` and every SELECT result includes a `NoticeResponse` with the BLAKE3 Merkle root:

```
NOTICE:  Merkle root: 5a8b9ce38e7e95d66070c74d889fbe1811d9a19e459889839fc2384780a366f4 (1 leaf, verified: true)
```

> Note: `MERKLE_ROOT()` SQL function is available at all times without `--with-proofs`. The flag only adds automatic per-query proof notices.

**Known incompatibilities:** `pg_catalog.*`, `information_schema.*`, `\dt` psql meta-commands, `CREATE/DROP TABLE`, `UPDATE`, `DELETE`. See [SQL Dialect](#sql-dialect) for the full list.

---

## Licensing Tiers

License files (`license.json`) are Ed25519-signed by VectorGuard Labs and verified against the public key baked into the binary. Running processes re-check the file every five seconds. Installing a signed license activates pgwire and MCP automatically; renewals with unchanged entitlements do not restart listeners.

| Tier | Nodes | Features | Price |
|---|---|---|---|
| **Free** | 1 | Core ledger, 30-day audit export | Free |
| **Growth** | 1 production node + 1 hot standby | Single-node deployment, pgwire, local agentic AI, 100 agent queries/month, WAL replication to one hot standby, compliance evidence tools, unlimited audit export | $2,499/mo |
| **Enterprise** | Up to 5 production nodes | Multi-node deployment, HSM key management, unlimited agent queries, advanced replication (up to 4 replicas), compliance evidence tools, priority support | $9,999/mo |
| **Enterprise Plus** | Up to 10 production nodes | Everything in Enterprise, expanded deployment capacity (up to 9 replicas), advanced deployment support, enhanced SLA options | $14,999/mo |

A node is a replication primary or one of its replicas. The primary turns away replicas beyond the tier's limit during the handshake with `replica limit reached`, and the replica keeps retrying with back-off. Priority support, advanced deployment support, and SLA options are part of the commercial agreement and are not enforced by the binary.

Contact `pavon@vectorguardlabs.com` to purchase or renew a license.

**If a license lapses or is cancelled,** running processes fall back to the Free tier within five seconds. Your data is never locked: the ledger stays readable and writable, and `vledger export`, `backup`, `restore`, `verify`, and `audit-package` keep working. Pgwire and MCP listeners stop automatically. Replication is initialized at startup and stops or starts on the next service restart. Compliance reports and HSM setup are gated when invoked, and audit-log export falls back to 30 days. To leave VectorLedger entirely, see [DECOMMISSION.md](./DECOMMISSION.md).

> **Install licenses with the CLI, never by copying the file.** `vledger license install` (or `vledger license sync`) verifies the signature and expiry, installs `license.json` atomically, and creates the signed Agent Query counter (`mcp_queries.json`). On Growth, a `license.json` copied into the data directory by hand leaves agentic AI blocked until `vledger license install` runs. Check the result with `vledger license`: a missing counter shows `Agent Qs : ⚠ BLOCKED`.

Install a signed license (activating listeners without a restart) or pull it from the billing server:
```bash
vledger license install /path/to/license.json --data-dir ./vledger-data
vledger license sync --data-dir ./vledger-data
```
See [OPERATIONS.md](./OPERATIONS.md) for systemd units and the hourly sync timer.

Check your current license:
```bash
vledger license --data-dir ./vledger-data
```

License file format:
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

---

## Performance

Benchmark results (Apple Silicon, group_commit, 10 clients × 1,000 transactions, 70% INSERT / 30% SELECT):

| Metric | Result |
|---|---|
| Throughput | 430 TPS |
| Min latency | 311 µs |
| p50 latency | 23 ms |
| p95 latency | 36 ms |
| p99 latency | 42 ms |

Run your own benchmarks with the included tool:
```bash
vledger-bench \
  --server 127.0.0.1:5433 \
  --clients 10 \
  --transactions 1000 \
  --workload mixed \
  --report bench-report.json
```

---

## Changelog

### Unreleased

- **Checkpoints are hourly by default:** `vledger-checkpoint.timer` now runs every hour (`OnCalendar=hourly`, up to 5 minutes of jitter) instead of daily, so at most about an hour of entries is ever unanchored. Change it with `systemctl edit vledger-checkpoint.timer`.

### v2.5.0

- **`vledger checkpoint` works while the server runs:** when `vledger start` holds the data directory, `create` and `verify` ask it to do the work over TLS (log in as an unrestricted admin or auditor), so checkpoints need no downtime. `--server` targets another address; `--password-file` supports unattended runs. The server is used only when this data directory is in use or `--server` is given, never just because something listens on the default port.
- **Daily shipped checkpoints:** `deploy/systemd/vledger-checkpoint.service` and `.timer` sign a checkpoint every day and pass it to `/etc/vledger/ship-checkpoint`, which copies it off the machine (`ship-checkpoint.example` shows S3 Object Lock, email, and scp). The example fails until a destination is configured, and a failed copy fails the unit, so a checkpoint that was not shipped shows in `systemctl --failed`.
- **Stored checkpoints:** every checkpoint the server signs is kept in `<data_dir>/checkpoints/checkpoint-<sequence>.json`. `verify_checkpoint` (default: the latest), `investigate_entry`, and `vledger checkpoint verify --stored` accept `"latest"` or a sequence, so agents never copy hashes or signatures. A stored copy is reported as consistency only; the external anchor stays UNVERIFIED until a person compares it with an off-system copy.
- **Onboarding:** `vledger init` prints the full signing public key and a reminder to set up checkpoint shipping. The production checklist in OPERATIONS.md has a tamper-evidence section.

### v2.4.5

- **Fixed — `reconcile_account` reported false discrepancies:** it summed `ledger_lines` with `WHERE account_id = … AND dr_cr = …`, which the SQL engine rejects, and turned the error into a computed balance of 0. Every account with a balance showed a discrepancy. It now asks the ledger to recompute the account from every journal entry with the same rules as `vledger reconcile`. Direct and network mode share one implementation (new `reconcile_account` evidence command on the TLS protocol), it follows the caller's tenant scope, and a failed scan is reported as an error instead of a zero balance.
- **Fixed — `explain_balance` showed no activity:** it used the same rejected queries, so its debit and credit totals were 0. It now reports totals from the full journal, the reconciliation result, and the account's most recent lines (`limit`, default 20, max 100).
- **Fixed — `summarize_period`, `audit_report`, and `find_policy_violations` reported a false all-clear:** their SQL used `AND`, comparison operators, or filters the SQL engine does not support, and each failed query was shown as zero or "none found". A period with posted entries showed 0 entries and 0 volume, and entries without an external reference were reported as "all posted entries have a reference". All three now run on the ledger from one scan of every entry (new `period_summary` and `policy_scan` evidence commands), follow the caller's tenant scope, and report failures as errors. Changes in results: debit volume is reported per currency instead of one sum across currencies; the pending check flags only entries posted more than `pending_days_threshold` days ago, as documented; each policy reports its full total, not just the first 50 matches.
- **Fixed — MCP amount formatting:** amounts used a comma as the decimal point in direct mode (`USD 10000,00`), and amounts between −1.00 and 0 lost their minus sign in both modes. All tools now print `USD -5,969,203.13`.
- **Evidence rules for agents:** the MCP system prompt tells agents to label every finding VERIFIED, EXCEPTION, UNVERIFIED, or INFORMATIONAL, to copy hashes and balances only from tool results, to treat accounting judgements as interpretation, and not to guess at causes. It adds a fixed evidence sequence for auditing one entry, so each tool is called once.
- **Clearer tool results:** `verify_chain`, `get_inclusion_proof`, and `reconcile_account` start with `Status: VERIFIED` or `Status: EXCEPTION`. `verify_chain` names the operation that ran, says `chain_tip` is the newest entry's chain hash (not a Merkle root), and states what a passing check does and does not establish. `get_inclusion_proof` gives the exact verification rule: BLAKE3, leaf = BLAKE3(0x00 ‖ content_hash), node = BLAKE3(0x01 ‖ left ‖ right), sibling order per step, odd nodes paired with themselves. `get_entry_status` says an empty `approved_by` means the entry was posted directly, not through the approval workflow.
- **Balance signs corrected in agent guidance:** balances are reported in each account's normal direction, so positive is normal for every account type. The prompt and `get_balance` previously said a negative Liability/Equity/Income balance was normal. A negative Asset or Expense balance is now described as an allowed overdraft, not an error.
- **Audit evidence engine (`investigate_entry`):** the server gathers everything about one entry, cross-checks the pieces (hashes recomputed, link to the previous entry, debits equal credits per currency, every account on the entry reconciled, the Merkle inclusion proof re-verified independently from the entry's own content hash, hash chain over the surrounding range and optionally the whole ledger, and an optional checkpoint), and returns findings labelled VERIFIED, EXCEPTION, UNVERIFIED, or INFORMATIONAL with the check that produced each. Agents report those findings instead of deciding whether checks passed. The agent prompt now routes single-entry audits to this tool.
- **Signed checkpoints (`vledger checkpoint create` / `verify`, `create_checkpoint` / `verify_checkpoint` tools):** a checkpoint is the newest sequence and its chain hash, signed with the database key. Kept outside the system, it lets anyone later confirm the ledger still extends that exact history. `verify` checks the signature, an optional trusted public key, the chain hash at the checkpoint's sequence, and the chain up to it. MCP now has 24 tools.
- **More local models:** `mcp-ollama.py` and `vledger sql --ask` also accept `deepseek-r1:7b`, `gemma4:e4b-8k`, `gpt-oss:20b-8k`, and `qwen3.5-16k:latest`.

### v2.4.0

- **Overdrafts post by default:** new accounts are created with `require_non_negative_balance = false`, so entries that take an account below zero are posted and the account shows a negative balance. The overdraft block (`InsufficientFunds`) is now opt-in per account and applies only to Asset and Expense accounts that set `require_non_negative_balance = true`.
- **Existing accounts keep their setting:** the flag is stored when an account is created. Accounts created under v2.3.5 or earlier still reject overdrafts after upgrading.
- **`vledger seed` never skips entries:** a rejected entry now stops the seed with the error, the entry number, and the RNG seed. The summary no longer has a `Skipped` line.

### v2.3.5

- **`vledger license` onboarding:** on an unlicensed node, `vledger license` now says to install licenses with `vledger license install` instead of copying `license.json` into the data directory. On a license with AgenticAI it shows this month's Agent Query usage, or `Agent Qs : ⚠ BLOCKED` with the install command when the signed counter is missing, which happens when `license.json` is copied in by hand. `vledger license install` uses the same output.
- **Release verification docs:** README, OPERATIONS, and SECURITY verify downloads with `sha256sum -c --ignore-missing` (Linux) or `shasum -a 256 -c --ignore-missing` (macOS). Manually published releases are not cosign-signed, and the docs no longer reference `.sig` files they do not include.
- **License setup docs:** README, OPERATIONS, the production checklist, and `deploy/systemd/README.md` say to install licenses with `vledger license install` or `vledger license sync`.

### v2.3.0

- **Pricing tiers:** the tiers are now Free, Growth ($2,499/mo), Enterprise ($9,999/mo), and Enterprise Plus ($14,999/mo). The Starter tier is retired: a `license.json` with `"tier": "starter"` is rejected with a message to request a replacement license, and the node runs as Free. Pgwire and agentic AI now start at Growth, and Free's agent-query fallback limit is Growth's (100).
- **Node limits:** the replication primary now enforces a per-tier replica cap (Growth 1, Enterprise 4, Enterprise Plus 9). The `multi_node` license feature is removed; licenses that still list it load normally.
- **MCP sessions:** `initialize` returns an `Mcp-Session-Id` header and every `tools/call` must send it back; calls without a valid session get error code `-32001`. Every `initialize` counts as one Agent Query (previously a repeat `initialize` within 30 minutes of the last one was free, server-wide). Sessions end after 30 minutes idle or 2 hours total.
- **`--ask` metering:** each successful `vledger sql --ask` translation counts as one Agent Query against the same monthly limit as MCP.
- **Evidence tools in network mode:** `get_inclusion_proof`, `run_compliance_check`, and `query_audit_log` now work when `vledger mcp` connects to a running server. The ledger server executes them (new `evidence` command on the TLS protocol) with its own ledger, audit log, license, and compliance evidence, under the same access rules as direct mode. Both modes share one implementation in `vledger_server::evidence`.
- **Corrections:** `request_correction` now requires a `reason` (10–1,000 characters). Approved corrections reverse the original through the ledger's linked-reversal path, so the original reads as `Reversed` and `reverses_entry_id` links back to it; both new entries carry `approved_by` and hash-protected correction metadata (original, reason, requester, agent session, approvers). Approval re-verifies the original's hashes and status and fails if it was reversed meanwhile. `approved_entry_posted` audit events record each entry's chain hash and the corrected entry ID. The SQL `metadata` column on `INSERT INTO ledger` is now stored instead of ignored.
- **Agents prepare, people approve:** `post_entry` and `execute_correction` are removed from MCP. `prepare_entry` and `request_correction` validate entries and queue them; an operator or admin who is not the requester approves them with the new `vledger approval` command. Agent entries at or above a configurable threshold (`approval_policy.json`, default 1,000,000 minor units) or on four-eyes accounts need two approvers. `request_correction` takes only the sequence and corrected amount and builds both entries from the ledger. New tool: `get_approval_status`.
- **Per-user MCP login:** `initialize` requires an `Authorization: Basic` header with the person's own credentials, and every tool runs as them. `vledger mcp` and `vledger-mcp` no longer take `--username` / `--password`. `mcp-ollama.py` prompts for or reads `VLEDGER_CLI_USER` / `VLEDGER_CLI_PASSWORD`.
- **Read-only agent SQL:** MCP `query_ledger` and `vledger sql --ask` refuse writes, and the server refuses SQL writes from agent connections.
- **Four-eyes accounts work again:** inserts touching a `require_four_eyes` account are queued for a second person instead of failing with `FourEyesRequired` (TLS server and direct-mode `vledger sql`; pgwire still returns the error). The approval queue is now wired into `vledger start`.
- **Approval audit events:** `approval_requested`, `approval_granted`, `approval_rejected`, and `approved_entry_posted` replace the unused `four_eyes_*` events and record the requester, agent session, and approvers.
- **Idempotency lookups fail closed:** a database error during the ledger's idempotency check is now an error instead of being treated as "no duplicate".
- **Signed Agent Query counter:** `mcp_queries.json` is now signed. On Growth, a missing or tampered file blocks Agent Queries. **Upgrade step:** run `vledger license install <license.json>` once after upgrading to create the signed counter; the old unsigned file is not accepted.

### v2.2.5

- **Agentic AI is local-only:** `vledger sql --ask` now translates questions with a model on the local Ollama server at `http://127.0.0.1:11434/v1`. The endpoint is fixed, proxy environment variables are ignored, and redirects are refused, so questions and schema context stay on the machine. `OPENAI_API_KEY`, `OPENAI_MODEL`, and `OPENAI_BASE_URL` are no longer read. A new `--model` flag accepts only `qwen3.5:9b` (default), `granite4.2:8b`, `gemma4:e4b`, or `gpt-oss:20b`.
- **MCP bridge:** added `mcp-ollama.py`, a standard-library bridge that connects an approved local Ollama model to the MCP server. Removed `mcp-grok.py` and `opencode.json`, and the `POST /sse` route on the MCP server.

### v2.1.0

- **Browser investigations are ledger-backed:** `index.html` no longer treats browser-entered answers as ledger evidence when served by `gateway/server.mjs`. The gateway now queries the entry, journal lines, account policy, `VERIFY_ENTRY`, `VERIFY_CHAIN`, and `MERKLE_ROOT`, and the UI runs R1–R11 on that response with ledger-derived fields locked. Missing evidence produces `STOP` instead of a guess. The gateway exposes the configured R5 threshold to the UI and uses ledger `require_four_eyes`, `approved_by`, and append-only reversal state instead of status-only proxies. Added `gateway/server.test.mjs` (run with `node --test gateway/server.test.mjs`) and extended `SELECT * FROM ledger` / `SELECT * FROM accounts` with the policy and lifecycle columns needed for this.

### v1.9.5

- **License automation:** `vledger start --pgwire` and `vledger mcp` now poll the signed license every five seconds and start or stop paid listeners automatically. Metadata-only renewals do not restart listeners.
- **Secure license delivery:** added `vledger license install` and `vledger license sync`, with signature/expiry verification, atomic installation, HTTPS enforcement, and token-file support.
- **Deployment:** added systemd units and an hourly license-sync timer under `deploy/systemd/`.
- **AgenticAI:** Starter, Growth, and Enterprise licenses now include `agentic_ai` for MCP and natural-language queries.
- **Replication:** entitlement remains startup-gated; restart the service after a subscription change that adds or removes replication.

### v1.9.0

- **SQL — multi-row `INSERT` is now refused:** the SQL parser previously accepted a multi-row `INSERT INTO ... VALUES (...), (...)` but silently stored only the first row while reporting success. Multi-row inserts are now rejected with a clear error. Use one `INSERT` per entry, or `vledger ingest` for bulk loads.

### v1.8.5

- **Fixed — the Python, Go and TypeScript clients could not log in:** release builds of the server require an `auth` frame first and a session token on every request, but none of the three SDKs sent either, so every query was refused. All three now accept `username`/`password` (Go: `Options.Username`/`Password`), authenticate on connect and on reconnect, and raise a distinct auth error (`VledgerAuthError`). Also fixed: Python `with VledgerClient.connect(...)` opened an extra TLS connection to the default host and port; the Go `TLSCACert` option was documented but never loaded; Go `Balance` failed on the string cells the server returns; `verify_chain` now includes the server's integrity-failure message. Go README example no longer passes a bool to the `*bool` `UseTLS` field.
- **Added `vledger export`:** exports accounts, balances, journal entries, and journal lines to CSV/JSONL with a BLAKE3 manifest. Works on every tier, verifies the hash chain first, and refuses to overwrite existing files. New `LedgerExported` audit event.
- **Added [DECOMMISSION.md](./DECOMMISSION.md):** step-by-step procedure for exporting, archiving, and removing a deployment, including the case of a lapsed license.
- **Fixed — backups made from a symlinked or relative data directory could not be restored:** archive entries were stored under the full absolute path, so `vledger restore` produced nested directories and an empty ledger. The data directory is now canonicalized before relative names are computed. Backups made with earlier versions from such a path should be re-taken; run `tar tf <archive>` and check that names look like `wal/…`, not `wal//…`.
- **Fixed — `sql_verify_chain_detects_tamper` and the self-test tamper phase:** the test-only tamper helper was blocked by the v1.8.0 append-only trigger. The helper now bypasses the trigger the way an attacker with raw file access would. No release-code behavior changed.
- **Dependencies:** `rusqlite` 0.31 → 0.43 (`libsqlite3-sys` 0.28 → 0.40), resolving RUSTSEC-2026-0459.
- **Docs:** documented what happens to data access when a license lapses.

### v1.8.0

- **Security — brute-force protection confirmed and documented:** A full audit of `crates/vledger-server` confirmed four independent, layered auth-protection mechanisms are active in the release binary: (1) per-IP token-bucket rate limiter (burst=10, refill=2/sec) at the TCP accept loop — excess connections are dropped before TLS or Argon2 work begins; (2) per-username account lockout after 5 consecutive failures with a 5-minute cooldown; (3) exponential back-off delay (200 ms → 3 000 ms, capped) inserted server-side after every failure outside the lock; (4) per-connection attempt cap of 5 — connection forcibly closed, requiring TCP reconnect and a new IP token. The pgwire server (port 5432) has its own matching per-IP token bucket. All mechanisms documented in `SECURITY.md` § 14.

- **Security advisory hygiene — `RUSTSEC-2026-0038` documented in `audit.toml`:** Added full rationale for the `rssn` JIT/CFFI code-injection advisory (CVE-2026-30960, CVSS 9.4 CRITICAL): `rssn` is not a direct or transitive dependency of VectorLedger (confirmed via `cargo tree`). Re-evaluation instructions included for any future scenario where `rssn` appears in `Cargo.lock`. Removed a duplicate `RUSTSEC-2025-0141` ignore entry.

- **Repository moved to VectorGuard Labs organisation:** Canonical URL is now `https://github.com/VectorGuard-Labs/VectorLedger`. All documentation, install scripts, cosign certificate identities, and the Go client module path updated. The previous URL redirects.

- **Banking connector framework — three new crates:** A vendor-agnostic banking connector framework ships with this release, enabling external banking data to flow into VectorLedger's cryptographic ledger engine.
  - `vledger-banking-core` — `CoreBankingConnector` trait, `NormalizedAccount`, `NormalizedTransaction`, `IngestRecord`, currency-aware `MinorUnits` decimal parser. 15 unit tests including correctness checks on amount parsing edge cases.
  - `vledger-banno-connector` — Jack Henry Banno Consumer API connector implementing `CoreBankingConnector`. Full OAuth 2.0 Authorization Code + PKCE flow, account and transaction fetch, field mapping from Jack Henry's JSON to normalized types. 21 unit tests including PKCE vector verification against Jack Henry's own test values.
  - `vledger-ingest` — Ingestion pipeline library powering the `vledger ingest` subcommand: account provisioning, `EXTERNAL_TRANSFER` contra-account management, double-entry posting with idempotency keys (safe to run on a schedule — no double-posting), BLAKE3 chain verification, Ed25519-signed Merkle audit package generation. 4 unit tests covering account setup idempotency and type mapping.

- **`vledger ingest` — first-class CLI subcommand:** The ingestion pipeline is now a subcommand of the main `vledger` binary alongside `vledger start` and `vledger mcp`. No separate binary needed. Token resolution order: `--token` flag → `BANNO_ACCESS_TOKEN` env var → interactive OAuth browser flow. This enables clean systemd deployments with a single binary and three unit files (`vledger.service`, `vledger-mcp.service`, `vledger-ingest.service`).

  ```bash
  # Scripted / systemd (token from env var)
  vledger ingest --data-dir ./vledger-data --source banno

  # Explicit token
  vledger ingest --data-dir ./vledger-data --token <tok> --user-id <uid>

  # Interactive OAuth (opens browser)
  vledger ingest --data-dir ./vledger-data --source banno --audit-package ./audit.json
  ```

- **Ingestion idempotency counter fix:** The pipeline's `Skipped` counter now correctly detects when `post_entry()` returns an existing sequence number due to an idempotency key match, using `entry_count()` before/after comparison. Previously re-runs reported `Posted: N / Skipped: 0` even though no new entries were written.

- **Jack Henry Garden integration validated end-to-end:** The pipeline was tested against Jack Henry's Banno Garden test institution. Two accounts (checking `x5107`, savings `x5115`) and two transactions (both `$1,000.00 FUNDING NEW ACCOUNT` deposits) were ingested, BLAKE3 chain verified, and an Ed25519-signed audit package produced. Idempotency confirmed across multiple runs — Merkle root identical on every subsequent run.

### v1.6.5

- **Security fix — `prove_entry()` stream error now propagates:** The same `.ok()` pattern fixed in `generate()` in v1.6.5 was also present in `prove_entry()`. A mid-stream SQLite read failure would silently truncate the Merkle tree, causing a misleading root-mismatch error instead of the true underlying failure. Both streaming paths in the audit evidence pipeline now propagate errors immediately via `?`, aborting rather than producing unreliable output.

- **Security fix — HSM AAD forwarded end-to-end:** The `aad` parameter in `KeyProvider::encrypt_data` / `decrypt_data` was accepted at the API level but silently dropped (`_aad`) before reaching the HSM daemon. An optional `aad` field (hex-encoded) has been added to `HsmRequest::Encrypt` and `HsmRequest::Decrypt` in the wire protocol and threaded through `HsmClient`, `Pkcs11Provider`, and all three HSM backends (SoftHSM, AWS CloudHSM, Azure HSM). Ciphertext context-binding is now enforced end-to-end.

- **Bug fix — Go client `UseTLS: false` now respected:** `Options.UseTLS` changed from `bool` to `*bool`. The previous `applyDefaults()` logic unconditionally forced TLS on, making plaintext connections impossible regardless of what the caller set. A `nil` pointer now means the default (TLS enabled); an explicit `false` is honoured. Added `BoolPtr()` convenience helper.

- **Bug fix — TypeScript client `rejectUnauthorized: false` now warns instead of throwing:** Operator precedence bug: `!resolved.rejectUnauthorized === false` was parsed as `(!rejectUnauthorized) === false`, making the warn-but-allow branch permanently dead code. Callers who explicitly set `rejectUnauthorized: false` were hitting the `throw` branch instead of receiving a warning. Fixed to `resolved.rejectUnauthorized === false` and the warn path now emits a visible console warning.

### v1.6.0

- **#38 Reconciliation evidence retention:** `vledger reconcile` now calls `reconcile_and_record()` instead of `reconcile()`. Every run persists an append-only `ReconciliationRecord` to the WAL (table_id=4) containing: run UUID, UTC timestamp, entries scanned, accounts checked, discrepancy count, full discrepancy JSON, ledger sequence at run time, and chain tip at run time. Records survive restarts (rebuilt from WAL replay) and are accessible via `LedgerStore::reconciliation_history()`. CLI output now includes `run_id` and `run_at` fields in both text and JSON formats.

- **#39 Retention policy scheduling:** The server background task scheduler now includes a daily retention evaluator (fires 5 minutes after startup, then every 24 hours). It reads `catalog/retention_policy.json`, calculates entries falling within the declared threshold, and writes a `RETENTION_EVAL` event to the WORM audit log. No data is deleted — the ledger is append-only WORM by design. This produces a durable compliance paper trail of every retention evaluation, supporting regulatory requirements that mandate documented data governance reviews.

- **#40 Snapshot isolation:** Three new public methods on `LedgerStore`: `current_snapshot() -> u64` (captures the last committed sequence with `SeqCst` ordering), `balance_at_snapshot(account_id, snapshot_seq)` (recomputes balance including only entries `<= snapshot_seq`), and `entries_at_snapshot(snapshot_seq)` (returns all entries up to the snapshot point). Callers can take a snapshot before a multi-step read and all subsequent reads see a consistent point-in-time view of the ledger regardless of concurrent writes.

- **#41 Database-enforced constraints + append-only triggers (SQLite schema v2):** Automatic schema migration 1→2 adds four CHECK constraints to the `entries` table: `sequence > 0`, `status IN (...)` (full enum), `length(content_hash) = 64`, `length(chain_hash) = 64`. Two `BEFORE` triggers prevent any UPDATE or DELETE on `entries` rows via any SQL path — `RAISE(ABORT, 'entries table is append-only')`. Fresh databases include all constraints and triggers from first open. Existing deployments migrate automatically on next start. Verify: `vledger sql --query "PRAGMA user_version"` should return `2`.

- **#42 Alert channels:** New `AlertChannel` trait in `vledger-server` with two implementations: `LogOnlyAlertChannel` (default, preserves existing `tracing::error!` behaviour) and `WebhookAlertChannel` (HTTP POST to Slack/PagerDuty/Teams/generic — auto-detected by URL host). `AlertRouter` fans out to all configured channels with per-source cooldown to prevent alert storms. Configured via `catalog/alerts.json` at server startup; falls back to log-only if the file is absent. The VERIFY_CHAIN scheduler and financial invariant monitor both now call `alert_router.critical(...)` in addition to existing log/audit paths.

- **musl release builds:** The release matrix now includes `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` targets. These produce fully statically linked binaries with no glibc dependency, suitable for Alpine Linux, distroless containers, and systems with non-standard or older glibc versions.

### v1.5.7

- **Hardening — dual-layer idempotency enforcement:** Added a `UNIQUE(idempotency_key)` constraint to the `entries` table in SQLite. Previously the only protection against duplicate `idempotency_key` values was the explicit `idempotency_key_exists()` check inside `post_entry()` running atomically under the exclusive `RwLock` write guard — correct within a single process, but not durable at the database layer and not effective against a hypothetical future multi-host deployment. The constraint is added via an automatic schema migration (schema version 0 → 1) using SQLite's standard rename-create-copy-drop pattern, wrapped in a single atomic transaction. The migration runs at every `LedgerStore::open()` — existing deployments upgrade silently on the next server start with no operator action required. `PRAGMA user_version` is used to track the schema level; the migration is fully idempotent and crash-safe.

- **`INSERT OR IGNORE` semantics corrected:** `EntryDb::insert()` now checks `rows_inserted > 0` before inserting the corresponding FTS5 metadata row. If the new UNIQUE constraint silently ignores a duplicate via `OR IGNORE`, the FTS table stays consistent. Previously the FTS insert ran unconditionally — with the new constraint, a silently-ignored duplicate would have produced a dangling FTS row with no corresponding `entries` row, corrupting full-text search results.

- **`LedgerStore::entry_db()` accessor:** New public method exposing `&EntryDb` for diagnostic and test use without requiring internal access to the store's private fields.

- **Two new concurrency tests** in `correction_concurrency_tests.rs`:
  - `schema_version_is_current` — opens a fresh `LedgerStore`, queries `PRAGMA user_version`, and asserts it equals `1`. Catches any future regression where the schema migration silently fails to run.
  - `database_unique_constraint_prevents_duplicate_without_app_layer_check` — bypasses `post_entry()` entirely and inserts two entries sharing the same `idempotency_key` via `EntryDb::insert()` directly, asserting only one row is retained. Proves the database-layer constraint fires independently of the application-layer check.

- **jemalloc global allocator** (`tikv-jemallocator`) added on Linux and macOS. During large WAL recovery (25M+ records), ptmalloc accumulates ~7 GB of RSS because it does not aggressively return freed memory to the OS. jemalloc eliminates this. No configuration change is required — it is the default allocator in the release binary.

- **Key rotation (`vledger rotate-keys`) enhanced for remote PyHSM (Model 2):** The rotate-keys command now fully supports `--pyhsm-endpoint` with mTLS (`--pyhsm-ca-cert`, `--pyhsm-client-cert`, `--pyhsm-client-key`), matching the Model 2 init path. Per-table encryption key IDs are discovered by scanning the `pages/` directory for `table_<id>_*` entries and are included in the rotation batch alongside `wal.signing` and `commit.signing` key slots. Every rotation records `KeyRotationStarted` and a `KeyRotated` event per key slot in the WORM audit log.

- **Backup subsystem hardened — plaintext backups structurally removed:** `create_backup()` and `create_backup_audited()` now unconditionally return `Err`. The only callable public paths are `create_backup_encrypted()` and `create_backup_encrypted_audited()`, both of which require a `&MasterKey`. A compile-time `#[deprecated]` attribute on the old functions surfaces the change at build time in any downstream code that still calls them. Per-backup encryption keys are derived from the master key via HKDF-SHA256 with a timestamp-scoped context and stored in a mode-0o600 `.tar.key` sidecar file — the archive cannot be decrypted without it.

- **Symlink traversal hardening in backup and restore:** `walkdir_safe()` now calls `canonicalize()` on every entry and rejects any resolved path that does not start with the canonical `data_dir` root. The restore path applies the same check using the canonical `target_dir` root. Symlinks pointing outside the data directory are silently skipped with a `warn!` log entry rather than followed.

- **Four-eyes queue file permissions fixed (Fix #8):** `FourEyesQueue` now creates `pending.jsonl`, `approved.jsonl`, `rejected.jsonl`, and `pending.jsonl.tmp` at mode 0o600 immediately on creation — before any content is written — eliminating the race window where a newly-created file could be readable by group or other users with the default umask. The atomic rename of `pending.jsonl.tmp` → `pending.jsonl` (used when removing an approved/rejected entry from the pending set) now also applies the permission before data is written to the temp file.

- **Approve idempotency guard (Fix #8):** `FourEyesQueue::approve()` now checks `approved.jsonl` for the `approval_id` before calling `post_fn`. If the record is already present (e.g., the process crashed after `post_fn` succeeded but before the pending-file rewrite completed), the already-approved record is returned immediately without re-posting. This makes crash recovery safe against double-posting without relying on the entry-level idempotency key check alone.

- **Self-test expanded to 7 concurrency tests:** The `vledger-ledger` correction concurrency suite (`cargo test --package vledger-ledger correction_concurrency`) now includes 7 tests (up from 5 in v1.5.6): the original 5 plus `schema_version_is_current` and `database_unique_constraint_prevents_duplicate_without_app_layer_check`.

### v1.5.6

- **Five new correction concurrency tests** formally document and enforce the `execute_correction` TOCTOU guarantee: `concurrent_correction_idempotency`, `correction_loser_receives_winner_result_not_error`, `partial_correction_recovery_only_missing_half_written`, `correction_does_not_disturb_unrelated_entries`, `high_concurrency_correction_stress_50_tasks`.
- **`execute_correction` TOCTOU investigation:** Community review identified that `execute_correction` does not hold a spanning lock across all four SQL operations (2 pre-flight reads + reversal + correction). The idempotency key mechanism prevents any duplicate entries — the losing concurrent caller silently receives the winner's result, not an error. No fix required; behaviour formally documented and test-covered.

### v1.5.5

- **MCP SQL injection fixes:** `validate_iso8601_timestamp()` added to all date/timestamp parameters in `summarize_period` and `audit_report`; `escape_like()` added to `resolve_account` LIKE queries; FTS5 operator characters (`*`, `^`, `-`) stripped before phrase-quoting in `search_metadata`. Affected tools in both embedded (`tools.rs`) and network (`network.rs`) MCP modes.

### v1.5.0

- **Feature gating fixed:** `require_feature()` now checks both the explicit `features` list and the tier's default features. Paid-tier licenses were incorrectly blocked from default features.
- **AgenticAI gate:** MCP server and `vledger sql --ask` gated behind `Feature::AgenticAi`. Monthly limits enforced: Starter 10, Growth 100, Enterprise unlimited.

### v1.4.5 — v1.4.8

- **`propose_correction` / `execute_correction`:** Both tools post through the normal `post_entry` pipeline, subject to RBAC and all 16 financial invariants. Neither can modify or delete existing entries.
- **`resolve_account` identity enforcement:** `NOT_FOUND` or `MULTIPLE_FOUND` halts the operation; mandatory identity gate before any write.

unique_constraint_prevents_duplicate_without_app_layer_check` (bypasses `post_entry` entirely and calls `EntryDb::insert()` directly with two entries sharing an `idempotency_key` — asserts the count stays at 1, proving the database constraint fires independently of the application-layer check). Total test count: 525 (523 pre-existing + 2 new).

### v1.5.6
- **Concurrency test suite:** Added 5 targeted tests in `crates/vledger-ledger/src/correction_concurrency_tests.rs` covering the `execute_correction` TOCTOU race condition identified in community review. Investigation confirmed that `execute_correction` (both embedded and network modes) makes 4 independent lock-acquire/release SQL calls with no spanning lock across the pre-flight read and the two writes. The only race protection is `post_entry`'s idempotency key check which executes atomically under `&mut LedgerStore`. Tests verify: (1) 20 concurrent callers through a Tokio barrier produce exactly 1 reversal + 1 correction entry, never duplicates; (2) the losing caller receives the winner's `(rev_seq, cor_seq)` — not an error — so the agent has no reason to retry; (3) crash-between-writes recovery posts only the missing half; (4) correction entries do not mutate `content_hash` or `chain_hash` of unrelated entries; (5) 50-task stress run holds all invariants. All 523 tests pass (518 pre-existing + 5 new). No concurrency bug was found — the idempotency gate holds — but the tests now formally document and enforce that guarantee.

### v1.5.5
- **Security fix:** MCP `tool_summarize_period` and `tool_audit_report` interpolated user-supplied `from`/`to` date strings into SQL `WHERE` clauses without validation, allowing filter-bypass via crafted date values. Fixed with a strict ISO-8601 whitelist validator (`validate_iso8601_timestamp`) applied in both `tools.rs` (embedded mode) and `network.rs` (network mode) — any character that is not a digit, hyphen, colon, `T`, `Z`, or `+` is rejected with an error before any SQL is constructed.
- **Security fix:** MCP `tool_resolve_account` (and the network-mode equivalent) used `LIKE '%{value}%'` with only single-quote escaping, leaving `%` and `_` wildcards unescaped. Fixed with an `escape_like()` helper that escapes `\`, `%`, and `_` and adds `ESCAPE '\'` to the SQL clause.
- **Security fix:** `search_metadata` in `entry_db.rs` wrapped user input in FTS5 double-quote phrase syntax but did not strip FTS5 operator characters (`*`, `^`, `-`). An attacker could inject FTS5 operators to manipulate which entries were returned. Fixed by filtering operator characters from the input before phrase-quoting.

### v1.5.4
- **Bug fix (v1.5.2/v1.5.3 regression):** Previous fixes patched `tools.rs` (the embedded/direct-access code path) but the production MCP server runs in network mode, which routes all tool calls through `network.rs` — a completely separate implementation of `execute_correction` that had no idempotency logic at all. Fixed `network.rs` with the same pre-flight `external_ref` check and deterministic idempotency keys.

### v1.5.0
- **Bug fix:** `require_feature()` was only checking the explicit `features` list, not the tier's default features. Licenses on paid tiers were incorrectly blocked from tier-default features.
- MCP server and `vledger sql --ask` gated behind `Feature::AgenticAi` (Starter, Growth, Enterprise)
- Monthly Agent Query limits enforced: Starter 10, Growth 100, Enterprise unlimited

### v1.4.5
- `propose_correction` and `execute_correction` MCP tools — structured two-step correction workflow with mandatory human confirmation

### v1.4.4
- `resolve_account` MCP tool — mandatory identity gate before any write involving named parties

### v1.4.1
- `vledger mcp` auto-detects running `vledger start` on port 5433 and switches to network mode

### v1.4.0
- Financial semantic layer: 5 new reasoning tools (`explain_balance`, `reconcile_account`, `find_policy_violations`, `summarize_period`, `audit_report`)
- `AGENT_SYSTEM_PROMPT` constant in `vledger-mcp`
- Richer `--ask` schema context with full financial domain knowledge

### v1.0.39
- **Bug fix:** Merkle root display was truncated to 32 hex characters at 3 display sites; now shows full 64-character hash

### v1.0.38
- **Bug fix:** Column projection (`SELECT specific, columns FROM ledger`) now works correctly for all 3 tables

### v1.0.37
- `MERKLE_ROOT()` now accepts a single argument (`to_seq` defaults to `from_seq`)

### v1.0.36
- `MERKLE_ROOT(from_seq, to_seq)` SQL function added

### v1.0.35
- **Bug fix:** pgwire `--with-proofs` flag was silently ignored; Merkle root now correctly delivered to pgwire clients

### v1.0.34
- Static analysis (`cargo clippy` with deny rules), mutation testing (`cargo-mutants`), 21 formal verification harnesses (Kani)
- `Amount` arithmetic operators now use checked arithmetic — silent overflow is a compile-time error

### v1.0.33
- 498 tests across 11 packages; 4 proptest properties; 12 fuzz targets total (6 added)

### v1.0.32
- **Security:** Fixed 3 fuzz-discovered bugs: WAL OOM on crafted `payload_len`, SQL planner panic on column/value mismatch, harness allocation cap
- `WalSyncMode::NoSync` compile-gated behind `--features dev-no-sync`

### v1.0.31
- Removed unsafe `SignedCommit::verify()` (self-consistency check); only `verify_against(trusted_key)` remains

---

## Further Reading

- **[OPERATIONS.md](./OPERATIONS.md)** — Installation, upgrade procedures, configuration reference, full CLI command reference, backup/restore, key rotation, replication, HSM integration, pgwire setup, MCP server setup, user management, license management, compliance reports, audit log management, self-test suite, security hardening checklist, performance tuning, failure modes and recovery, SQL syntax notes, and RPO/RTO objectives.
- **[DECOMMISSION.md](./DECOMMISSION.md)** — Exporting, archiving, and safely removing a VectorLedger deployment, including after a license lapses.
- **[SECURITY.md](./SECURITY.md)** — Security model, all cryptographic primitives and formulas, hash chain and Merkle commitment design, key management architecture, HSM support, four-eyes workflow, audit trail, compliance engine, authentication and session security, transport security, RBAC, threat model, secure release process, bug fixes and security advisories, known limitations, and fuzz-found vulnerabilities.
- **VectorGuard Labs:** https://vectorguardlabs.com
- **Security reports:** security@vectorguardlabs.com
- **License / sales:** pavon@vectorguardlabs.com
