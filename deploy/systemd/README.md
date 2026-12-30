# systemd deployment

These units keep the core ledger and MCP process running on every license tier.
`vledger start --pgwire` waits for its PgWire entitlement, and `vledger mcp`
waits for AgenticAI. Installing or renewing `license.json` activates the
listeners within five seconds; no service restart is required.

## Install

```bash
sudo install -d -m 0750 -o root -g vledger /etc/vledger
sudo install -m 0640 -o root -g vledger \
  deploy/systemd/vledger.env.example /etc/vledger/vledger.env
sudoedit /etc/vledger/vledger.env

# Create the API-token file with a text editor. The token comes from the
# license email. Keep this file at mode 0600 and owned by vledger.
sudo install -m 0600 -o vledger -g vledger /dev/null /etc/vledger/license-token
sudoedit /etc/vledger/license-token

sudo install -m 0644 deploy/systemd/vledger.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/vledger-mcp.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/vledger-license-sync.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/vledger-license-sync.timer /etc/systemd/system/

sudo systemctl daemon-reload
sudo systemctl enable --now vledger.service vledger-mcp.service
sudo systemctl enable --now vledger-license-sync.timer
```

The data directory must already exist and be writable by `vledger`. Initialize
it with `vledger init` before starting the units.

## Optional browser investigation gateway

The browser UI is not required for ledger operation. To run it, install the
repository's `gateway/` directory and `index.html` under `/opt/vledger`, then
create a `vledger-gateway.service` unit that runs:

```bash
/usr/bin/node /opt/vledger/gateway/server.mjs
```

Recommended environment for that unit:

```ini
Environment=VLEDGER_HOST=127.0.0.1
Environment=VLEDGER_PORT=5433
Environment=VLEDGER_CA_CERT=/opt/vledger/data/catalog/tls_cert.pem
Environment=GATEWAY_BIND=127.0.0.1:8088
Environment=R5_THRESHOLD_AMOUNT=5000000
# Optional: JSON array of approved counterparty IDs.
Environment=COUNTERPARTY_ALLOWLIST=/etc/vledger/counterparties.json
```

The gateway requests a proof for each entry lookup (`with_proof: true`), so the
server-wide `--with-proofs` flag is optional; R7 is evaluated from that proof.
The gateway is stateless, so restarting it does not affect the ledger. Keep port 8088 on loopback unless `GATEWAY_TLS_CERT` and
`GATEWAY_TLS_KEY` are configured. The unit should run as an unprivileged user
with read access to the certificate and no write access to the data directory.

```bash
sudo systemctl enable --now vledger-gateway
journalctl -u vledger-gateway -f
curl -s http://127.0.0.1:8088/api/health
```

## License operations

```bash
# Pull the current signed license immediately and install it atomically.
sudo systemctl start vledger-license-sync.service

# Or install a downloaded file after signature and expiry verification.
sudo -u vledger vledger --data-dir /opt/vledger/data \
  license install /path/to/license.json

# Inspect the active tier and entitlement checks.
sudo -u vledger vledger --data-dir /opt/vledger/data license

journalctl -u vledger -u vledger-mcp -u vledger-license-sync -f
```

Install licenses with `license install` or the sync service, not by copying
`license.json` into the data directory: installing also creates the signed
Agent Query counter, and without it agentic AI stays blocked on Growth.

The hourly timer is only for delivery. The running processes watch
`<data_dir>/license.json` themselves, so renewals do not restart listeners.
Downgrades stop the pgwire and MCP listeners while the core ledger stays up.

Replication is initialized once when `vledger start` launches. After a
subscription change that adds or removes replication, restart `vledger.service`
to apply that part of the entitlement.
