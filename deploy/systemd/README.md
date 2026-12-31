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

<a id="daily-signed-checkpoints"></a>

## Hourly signed checkpoints

`vledger-checkpoint.timer` signs a checkpoint every hour through the running
server and hands the file to `/etc/vledger/ship-checkpoint`, which copies it
off this machine. A checkpoint kept only on the server proves nothing against
someone who can rewrite the server; the shipped copies are the anchor.

Hourly is the default because anything posted since the last shipped
checkpoint is not yet anchored: recent entries are the cheapest to rewrite. Each
checkpoint is a few hundred bytes (about 8,760 files and a few MB a year). To
change the cadence:

```bash
sudo systemctl edit vledger-checkpoint.timer
# [Timer]
# OnCalendar=
# OnCalendar=daily          # or *:0/15 for every 15 minutes
```

```bash
# 1. An auditor account for the timer to log in as, and its password file.
sudo -u vledger vledger --data-dir /opt/vledger/data user create \
  --username checkpoint --role auditor
sudo install -m 0600 -o vledger -g vledger /dev/null /etc/vledger/checkpoint-password
sudoedit /etc/vledger/checkpoint-password   # the password you just set, one line

# 2. Where checkpoints go. Edit it: it fails until a destination is chosen.
sudo install -m 0755 -o root -g root deploy/systemd/ship-checkpoint.example \
  /etc/vledger/ship-checkpoint
sudoedit /etc/vledger/ship-checkpoint

# 3. The service and timer.
sudo install -m 0644 deploy/systemd/vledger-checkpoint.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/vledger-checkpoint.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vledger-checkpoint.timer

# Run one now and check it shipped.
sudo systemctl start vledger-checkpoint.service
journalctl -u vledger-checkpoint -n 30
```

Record the signing public key (printed by `vledger init`, and in every
checkpoint's `signing_pubkey`) with your auditor separately from the
checkpoints. To check the ledger against a shipped copy later:

```bash
sudo -u vledger vledger --data-dir /opt/vledger/data checkpoint verify \
  --file checkpoint-20270131T000412Z.json --trusted-pubkey <hex> \
  --username checkpoint --password-file /etc/vledger/checkpoint-password
```

Local copies stay in `/var/lib/vledger-checkpoints` and in the data
directory's `checkpoints/` folder; agents use the latter through
`stored_checkpoint`.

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
