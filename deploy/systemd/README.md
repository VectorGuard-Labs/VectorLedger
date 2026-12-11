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

The hourly timer is only for delivery. The running processes watch
`<data_dir>/license.json` themselves, so renewals do not restart listeners.
Downgrades stop the pgwire and MCP listeners while the core ledger stays up.

Replication is initialized once when `vledger start` launches. After a
subscription change that adds or removes replication, restart `vledger.service`
to apply that part of the entitlement.
