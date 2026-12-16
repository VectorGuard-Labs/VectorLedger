# VectorLedger web gateway

Lets the browser UI (`../index.html`) read a running ledger. Browsers cannot open the raw TLS socket on port 5433, so this process holds that connection and exposes a small read-only HTTP API plus the UI on the same origin. No dependencies; Node 18 or newer.

## Run

```bash
# 1. start the ledger as usual
vledger start --data-dir ./vledger-data --bind 127.0.0.1:5433

# 2. in a second terminal, create an analyst account
#    (auditor can run VERIFY_* but cannot post)
vledger user create --username analyst1 --role auditor

# 3. start the gateway, pinning the ledger's certificate
VLEDGER_CA_CERT=./vledger-data/catalog/tls_cert.pem node gateway/server.mjs

# 4. open http://127.0.0.1:8088 and sign in with the ledger account
```

The UI is ledger-backed whenever it is served by this gateway: the gateway loads the entry, its journal lines and the referenced accounts from the ledger, and the 11 rules run against that response. Ledger-derived fields are locked in the browser; a fact that cannot be established is left empty and the rule engine returns `STOP` instead of guessing.

Opening `index.html` directly from disk still works, in offline rule-lab mode only (scenarios and self-tests, clearly labelled as not ledger evidence).

Run the gateway regression tests with:

```bash
node --test gateway/server.test.mjs
```

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `VLEDGER_HOST` / `VLEDGER_PORT` | `127.0.0.1` / `5433` | Ledger native protocol |
| `VLEDGER_CA_CERT` | none (required for loopback) | PEM used to verify the ledger certificate |
| `VLEDGER_TLS_SERVERNAME` | `localhost` when a CA is pinned and the host is an IP | Name checked against the certificate (the generated cert is valid for `localhost`) |
| `VLEDGER_TLS_INSECURE=1` | off | Skip certificate checks. Loopback ledger only |
| `GATEWAY_BIND` | `127.0.0.1:8088` | Listen address |
| `GATEWAY_TLS_CERT` / `GATEWAY_TLS_KEY` | none | Required when `GATEWAY_BIND` is not loopback |
| `COUNTERPARTY_ALLOWLIST` | none | JSON array of approved counterparty IDs, used for rule R6. Without it, the analyst must answer R6 manually because the ledger has no counterparty approval list |
| `R5_THRESHOLD_AMOUNT` | `5000000` | Rule R5 threshold in minor units ($50,000.00 at the default). Business policy, not a ledger invariant |
| `GATEWAY_INDEX_HTML` | `../index.html` | UI file to serve |
| `VERIFY_CHAIN_TIMEOUT_MS` | `1800000` (30 min) | How long to wait for a full `VERIFY_CHAIN()` or a Merkle request. Point lookups keep a 15 s limit |
| `MERKLE_MAX_RANGE` | `1000000` | Largest `/api/merkle` range. The ledger holds the whole range in memory (about 0.7 GB per million entries) |

## Large ledgers

Measured on this machine (release build, SSD): entry lookups and the per-entry checks take under 20 ms at 1M entries and do not grow with ledger size. A full `VERIFY_CHAIN()` takes about 1-1.4 s per million entries while the database is in the OS cache. It holds the ledger's read lock for its whole run, so new postings wait until it finishes. On a large production ledger, run the full check off-hours or use the server's scheduled check, and use per-entry investigation during the day.

The per-entry investigation is bounded: one entry lookup, `VERIFY_ENTRY`, a two-entry `VERIFY_CHAIN(N-1, N)`, the previous entry, the entry's journal lines, an `IN (...)` lookup for at most 256 referenced accounts, and `MERKLE_ROOT(N, N)`. Each account/line query is limited to the target entry; the gateway does not scan the ledger. The gateway asks for a Merkle proof on the entry lookup (`with_proof: true`), so the ledger does not need the server-wide `--with-proofs` flag; that flag is only for automatic proof notices on ordinary queries. `GET /api/health` probes only TLS reachability on a background timer and never authenticates or sends SQL.

## SQL projections the gateway relies on

The gateway needs these `SELECT *` columns, added to the SQL executor so investigations can distinguish ledger facts from policy:

- `ledger`: `effective_status`, `reverses_entry_id`, `reversed_by`, `approved_by`, `prev_hash` (in addition to the existing sequence/status/hash/metadata columns).
- `accounts`: `require_non_negative_balance`, `exposure_limit`, `require_four_eyes`, `legal_hold`, `parent_id`, `created_at` (in addition to the existing identity/balance columns).

`effective_status` is derived from the ledger's append-only settlement and reversal indexes, so a reversed entry reports `Reversed` without rewriting the stored row.

## API (all JSON, session cookie required except health and login)

| Endpoint | Ledger statements issued |
|---|---|
| `POST /api/login` `{username,password}` | native `auth` frame |
| `POST /api/logout`, `GET /api/me` | none |
| `GET /api/health` | TLS reachability probe only (no authentication, no SQL) |
| `GET /api/entries/:seq/investigation` | `SELECT * FROM ledger WHERE sequence = N` (with proof), `VERIFY_ENTRY(N)`, `VERIFY_CHAIN(N-1, N)`, previous entry, `ledger_lines` for N, `accounts` for the line accounts, `MERKLE_ROOT(N, N)` |
| `GET /api/verify-chain` | `SELECT VERIFY_CHAIN()` |
| `GET /api/merkle?from=&to=` | `SELECT MERKLE_ROOT(from, to)` |
| `GET /api/balance/:code` | `SELECT BALANCE('code')` |

## Security properties

- Users sign in with their own ledger account. The ledger's roles and WORM audit log apply per user. The gateway stores no passwords, only an in-memory session mapping a random cookie to the ledger token.
- Only the fixed statements above are sent. Sequence numbers must match `^[1-9][0-9]{0,14}$`; account codes must match `^[A-Za-z0-9_\-.:]{1,128}$`.
- Cookie is `HttpOnly; SameSite=Strict` (plus `Secure` over HTTPS). Login and logout also need `X-Requested-With: vl-ui` and a same-origin `Origin` header.
- 5 failed logins per client address in 5 minutes returns 429, on top of the ledger's own lockout. Sessions expire after 15 minutes idle or 55 minutes total.
- The gateway refuses to start on a non-loopback address without TLS, and never disables certificate checks for a non-loopback ledger.
- Health probes are rate-limited by a background timer, never authenticate, and never run SQL; they cannot be used to make the gateway open unbounded ledger connections.
- Account policy lookups are capped at 256 distinct accounts per entry. Exceeding the cap, malformed account IDs, or a missing account leaves four-eyes policy unknown and makes R1 stop instead of guessing.
- Ledger text (descriptions, metadata) is HTML-escaped before the page displays it.

## What the UI derives from the ledger, and what it does not

From the ledger: entry content/chain hashes and `VERIFY_ENTRY`, predecessor linkage through `VERIFY_CHAIN(N-1, N)` (plus direct `prev_hash`/`chain_hash` comparison when the predecessor is visible), timestamp order, amount (sum of debit lines, minor units), effective status, append-only reversal links, `approved_by`, per-account `require_four_eyes`/`exposure_limit`/legal-hold/balance, the entry's Merkle proof, and `MERKLE_ROOT(N, N)`.

For sequence 1 there is no predecessor: the gateway expects `prev_hash` to be the 32-byte zero hash. If the ledger does not expose `prev_hash` at all, the field is reported as unavailable and R1 stops; the gateway does not assume a first entry is valid just because no earlier row exists.

Not from the ledger: the R5 threshold (`R5_THRESHOLD_AMOUNT`), counterparty approval when `COUNTERPARTY_ALLOWLIST` is not configured, and the draft wording. The four-eyes Approve/Reject actions are deliberately not exposed by this read-only gateway; they belong to the ledger's four-eyes workflow. The Merkle result is computed and checked by the ledger process itself, so treat it as an internal consistency check. Hash-chain or proof failures are definite findings; missing evidence produces `STOP` rather than a synthetic answer.
