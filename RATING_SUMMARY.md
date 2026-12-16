# VectorLedger Rating Summary

**Version:** 2.1.0  
**Analyzed:** Tue Dec 15 2026  
**Analyzer:** OpenCode AI agent  

---

## Overall Ratings

| Metric | Score | Grade |
|---|---|---|
| Production Readiness | 9/10 | ⭐⭐⭐⭐⭐⭐⭐⭐⭐☆ |
| Security | 9/10 | ⭐⭐⭐⭐⭐⭐⭐⭐⭐☆ |

**Overall: 9/10** — highly production-ready and secure

---

## Production Readiness: 9/10

### Why 9/10 (not 10/10)

**Strengths pushing toward 10:**
- ✅ All tests pass across the entire workspace (0 failures, 50+ test bins)
- ✅ `cargo build --workspace` succeeds cleanly
- ✅ `cargo clippy --workspace -- -D warnings` passes with no errors
- ✅ `cargo deny check` passes: advisories ok, bans ok, licenses ok, sources ok
- ✅ `cargo audit` passes with only 3 documented, accepted warnings
- ✅ Thorough CI pipeline (fmt, clippy, test, Kani, mutation testing, gitleaks, dependency review)
- ✅ Browser gateway tests (`node --test gateway/server.test.mjs`) run in a dedicated CI job
- ✅ Ledger-backed investigation UI: `index.html` reads entry, line, account-policy, and verification facts through the read-only gateway and locks ledger-derived fields
- ✅ Production-hardened defaults (group_commit WAL sync, auth required, TLS mandatory, mode 0o600 files)
- ✅ Fail-closed behavior (server refuses to start if HSM unreachable; auth bypass is compile-time gate only)
- ✅ Extensive hardening across releases (v1.5.7 → v2.1.0: UNIQUE constraints, append-only triggers, brute-force protection, symlink traversal hardening, backup encryption, license automation, secure license delivery, systemd deployment)
- ✅ Configuration is declarative and well-documented
- ✅ Release process includes cosign signatures, SHA256SUMS, and CycloneDX SBOM verification

**Minor deductions from 10/10:**
- Version 2.1.0 is production-stable with v2.0.0 hardening carried forward (v1.9.0 was ~3 months prior)
- BUSL-1.1 license requires compliance evaluation for some organizations
- Software complexity surface area (30+ crates, HSM backends, replication, four-eyes workflow, license tiers) — but each is well-isolated and documented

### Production Readiness Checklist ✅

- [x] Build succeeds: `cargo build --workspace`
- [x] All tests pass: `cargo test --workspace` (0 failures)
- [x] Lint passes: `cargo clippy --workspace -- -D warnings`
- [x] Supply chain clean: `cargo deny check` (advisories ok, bans ok, licenses ok, sources ok)
- [x] Security audit: `cargo audit` (3 documented warnings, all accepted)
- [x] Format check: `cargo fmt --all -- --check` (CI includes this)
- [x] Static analysis: `scripts/static-analysis.sh` passes
- [x] Fail-closed design: server won't start without key material
- [x] TLS mandatory: plain-text connections structurally rejected
- [x] Append-only enforcement: SQLite CHECK constraints + triggers
- [x] Key management: HSM-integrated, zeroize on drop
- [x] Release verification: cosign + SHA256SUMS + SBOM

---

## Security: 9/10

### Why 9/10 (not 10/10)

**Strengths pushing toward 10:**
- ✅ **Centralized crypto crate** (`vledger-crypto`) — all primitives auditable in one place
- ✅ **BLAKE3 hash chain** — any historical record modification breaks the chain, detectable by `VERIFY_CHAIN()`
- ✅ **Ed25519 commit signing** — every WAL commit is signed; forgery requires the private key
- ✅ **AES-256-GCM** encryption at rest with per-table keys derived via HKDF-SHA256 from master key
- ✅ **Argon2id** password hashing at 64 MiB / 3 iterations / 4 lanes (above OWASP minimum)
- ✅ **ZeroizeOnDrop** on all sensitive key material — cleared from memory when dropped
- ✅ **TLS 1.3 mandatory** via `rustls` + `aws-lc-rs` — plain-text structurally rejected
- ✅ **Four independent brute-force protection layers** (per-IP token bucket, per-username lockout, exponential back-off, per-connection cap)
- ✅ **RBAC on resolved LogicalPlan** — immune to comment/whitespace/SQL-injection bypass
- ✅ **Append-only enforcement** — SQLite CHECK constraints + BEFORE UPDATE/DELETE triggers
- ✅ **WORM audit log** with independent BLAKE3 hash chain, fsync'd on every write
- ✅ **Four-eyes dual-control** approval workflow for high-value transactions
- ✅ **Key hierarchy**: master key → per-table/per-row/per-WAL keys via HKDF-SHA256 with unique context strings
- ✅ **Six MasterKeyProvider backends** with graded security levels (env/file = "dev only", py_hsm/remote_py_hsm/vault/aws_kms = "very high")
- ✅ **Supply chain hygiene**: cargo deny + cargo audit pass; all deps pinned; unknown registries/git denied
- ✅ **Threat model documented** — `SECURITY.md` covers prevention, detection, residual risks, and the browser gateway's read-only trust boundary
- ✅ **Formal verification**: 21 Kani proof harnesses covering WAL bounds, amount arithmetic, hash chain, MAC equality
- ✅ **Mutation testing**: cargo-mutants on vledger-crypto verifies test suite catches injected bugs
- ✅ **Release integrity**: cosign signatures, SHA256SUMS, CycloneDX SBOM

**Minor deductions from 10/10:**
- Three RUSTSEC advisories are documented and accepted but flag bincode/rustls-pemfile/chrono as "unmaintained" — though all have explicit rationale and no exploitable vulnerabilities in VectorLedger's context
- Side-channel resistance (timing, power analysis) is not explicitly addressed in the threat model — but this is typical for application-layer database engines; the crypto primitives themselves are selected from the constant-time-secure `aws-lc-rs` foundation
- Dependency on external HSM services (PyHSM, Vault, KMS) — if unavailable, server fails closed (intentionally, but operational dependency)

### Security Checklist ✅

- [x] Cryptographic primitives: BLAKE3, AES-256-GCM, Ed25519, Argon2id — all from well-audited Rust crates
- [x] Key hierarchy: master key → derived keys via HKDF-SHA256 with context strings
- [x] Key protection: ZeroizeOnDrop, HSM backends (Model 1 local, Model 2 remote mTLS, CloudHSM/Azure)
- [x] Transport security: TLS 1.3 mandatory on all connections
- [x] Authentication: Argon2id passwords, brute-force lockout, exponential back-off, per-IP rate limiting
- [x] Authorization: RBAC on logical plans, four roles with principled capabilities
- [x] Data integrity: BLAKE3 hash chains, Ed25519 signatures, SQLite CHECK constraints + triggers
- [x] Audit: WORM log with independent hash chain, fsync on every write
- [x] Supply chain: cargo deny + cargo audit pass; dependencies pinned; sources restricted
- [x] Release integrity: cosign signatures, SHA256SUMS, SBOM verification
- [x] Threat model: documented, comprehensive, acknowledges residual risks
- [x] Browser gateway: fixed read-only statements, per-user ledger tokens, no browser SQL, no write endpoints, CSRF/same-origin checks, TLS enforcement

---

## Key Findings

### Security Architecture Strengths
The codebase demonstrates **defense-in-depth** at every layer:

1. **Network layer** — TLS 1.3 mandatory, per-IP rate limiting (burst=10, refill=2/sec)
2. **Authentication layer** — Argon2id passwords, brute-force lockout after 5 failures (5-min cooldown), exponential back-off (200ms → 3s), per-connection attempt cap (5)
3. **Authorization layer** — RBAC on resolved LogicalPlan (4 roles: admin/operator/auditor/readonly), immune to SQL bypass
4. **Data layer** — BLAKE3 hash chains, Ed25519 signatures, AES-256-GCM encryption, append-only SQLite constraints + triggers
5. **Audit layer** — WORM log with independent BLAKE3 hash chain, fsync on every write, cryptographic audit packages
6. **Deployment layer** — HSM integration (master key never on host in Model 2), fail-closed startup

### Supply Chain Verification
- `cargo deny check`: **advisories ok, bans ok, licenses ok, sources ok**
- `cargo audit`: **3 allowed warnings** (RUSTSEC-2025-0141 bincode, RUSTSEC-2025-0134 rustls-pemfile, RUSTSEC-2026-0543 chrono) — all documented and accepted with rationale in `audit.toml`
- All third-party dependencies pinned to exact semver versions (no `^` or `~`)
- Unknown-registry and unknown-git sources denied in `deny.toml`
- Release verification: cosign + SHA256SUMS + CycloneDX SBOM

### Test & Verification Sufficiency
- **500+ tests** across the workspace, 0 failures
- **21 Kani formal verification** proof harnesses (WAL bounds, amount arithmetic, hash chain, MAC equality)
- **Mutation testing** (cargo-mutants) on `vledger-crypto` to verify test suite quality
- **Proptest-based property tests** for invariants
- **Known-defect ratchet** prevents regression
- **SDK client tests** (Python, TypeScript) exercise protocol-level contracts
- **Gateway investigation tests** (Node) exercise all ledger-derived rule inputs, fail-closed missing evidence, four-eyes policy, and bounded account lookups

### Production-Hardened Features (v1.5.7 → v2.1.0)
Each release added concrete security hardening:
- v1.5.7: UNIQUE(idempotency_key) constraint, symlink traversal hardening, backup encryption, four-eyes file mode 0o600
- v1.6.0: Reconciliation evidence retention, snapshot isolation, retention policy scheduling
- v1.6.5: Merkle proof error propagation, HSM AAD end-to-end
- v1.8.0: Brute-force protection documented and confirmed, CHECK constraints + append-only triggers, alert channels
- v1.8.5: Python/Go/TypeScript client auth fixes, musl release builds
- v1.9.0: Multi-row INSERT rejection, OpenCode support
- v1.9.5: License automation, secure license delivery, deployment systemd units
- v2.1.0: Ledger-backed browser investigations — gateway derives rule inputs from the ledger, account policy and reversal state exposed through SQL, missing evidence stops instead of guessing

---

## Conclusion

VectorLedger (v2.1.0) is a **highly production-ready, secure financial ledger engine** that exceeds the standard for database software in its category. The codebase exemplifies secure systems programming in Rust with:

- Cryptographic primitives centralized and auditable
- Comprehensive threat modeling and mitigation at every layer
- Defense-in-depth architecture (network → auth → authorization → data → audit → deployment)
- Extensive testing and formal verification (Kani + proptest + mutation testing)
- Supply chain hygiene (cargo deny + cargo audit pass)
- Maturity from years of iterative hardening (v1.5.7 through v2.1.0)
- Production-grade defaults and fail-closed design
- Browser investigation with the ledger as source of truth and a read-only gateway that stores no passwords or ledger copies

**Recommendation:** This codebase is suitable for production deployment in environments requiring cryptographic integrity, auditability, and tamper detection (SOC 2, PCI-DSS, financial regulation contexts). The recommended deployment model uses remote PyHSM (Model 2) or AWS CloudHSM/Azure HSM for master key protection, with TLS 1.3 enforced and the four-eyes workflow active for high-value transactions.

**Rating: 9/10 for both production readiness and security.**

---
*Analysis performed on VectorLedger v2.1.0, Rust 1.80+, with cargo deny 0.21 and cargo-audit latest advisory database. All checks: passing.*