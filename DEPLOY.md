# PolicyLens portal

## Docker Compose (recommended)

Clone the repository or extract the project ZIP and open a terminal in the directory containing compose.yaml. Use Docker Desktop in Linux container mode or Docker Engine with Compose v2 or newer on a Linux VM. The first build downloads Node 24 Alpine and OpenSSL. No host Node installation is needed.

For local use the default URL is **https://127.0.0.1:8834**. For a VM, **before first launch**, create a file named `.env` beside compose.yaml. Substitute the VM's private management address for the example.

```ini
POLICYLENS_IP=192.168.56.20
POLICYLENS_PORT=8834
```

Restrict the published port to trusted clients using the VM network or upstream firewall. Do not expose it publicly. Start the portal and provision the first account from the Docker host.

```sh
docker compose up -d --build --wait
docker compose logs portal
docker compose exec portal node server.cjs add-user admin
```

Save the generated password in a password manager. Only the account command displays it. An empty portal has no working login. For the example VM open **https://192.168.56.20:8834**. Compare the certificate SHA-256 fingerprint in your browser with the one in the logs. The first start creates a self-signed certificate valid for 365 days. It persists across restarts. If the VM address changes or the certificate expires, replace /data/server.crt and /data/server.key together with a matching pair readable by the container's node user. Include the management IP and 127.0.0.1 in certificate SANs for the built-in health check. Restart and verify the new fingerprint.

| Task | Command |
| --- | --- |
| Status | `docker compose ps` |
| Stop and retain data | `docker compose stop` |
| Start again | `docker compose up -d --wait` |
| Rebuild after an update | `docker compose up -d --build --wait` |
| Add an analyst | `docker compose exec portal node server.cjs add-user analyst` |
| Reset password | `docker compose exec portal node server.cjs reset-user admin` |
| Clear sessions after reset | `docker compose restart portal` |

Compose stores the SQLite database and TLS key in the named portal-data volume. Do not use `docker compose down -v` unless you intend to erase the volume. For backup, stop the service, run `docker compose cp portal:/data/. ../private-backup` to an access-controlled location, then start it again. Keep backups outside the source repository. Docker starts the service after engine restarts unless it was stopped manually. The portal does not migrate data automatically from a previous standalone installation.

Static analysis runs in the browser. Saving sends sensitive report data to the VM. Use only sanitized configurations. Refer to the storage notes below for limitations.

## Ubuntu or Debian VM

Use a private management interface with a fixed IPv4 address. Prepare a systemd VM with OpenSSL, unzip and a system-wide Node.js 24 LTS installation accessible to service accounts. Verify that `sudo node --version` returns v24 or newer. No npm packages or database server are required. Restrict incoming TCP 8834 to trusted administrative clients. Choose a separate VM or port if another service already uses 8834.

Clone the repository or extract the project ZIP into a fresh directory. From that directory run the following with the VM's actual private address.

```bash
hostname -I
sudo bash install.sh 192.168.56.20
sudo systemctl status policylens
```

On first installation the terminal shows the generated admin password once. Store it privately. Open **https://192.168.56.20:8834** using the actual VM address. The installer creates a self-signed certificate for that IP valid for one year. Verify its SHA-256 fingerprint against the installer output before trusting it. For regular use replace /etc/policylens/server.crt and server.key with an internal CA certificate chain and matching key, keep permissions root:policylens 0640, and restart the service. Renew before expiry. Re-running the installer preserves existing certificates, even when the IP changes.

The installer writes application files to /opt/policylens, creates a dedicated policylens user, and enables policylens.service at boot. Run it again from a new extracted release to update. Check that a saved sample opens after a reboot and that the service is accessible only from the intended network. For troubleshooting use `sudo journalctl -u policylens -n 50`.

### Account management

The account named admin receives the administrator role during migration. Other existing accounts start as analysts. For an installation without an admin account, the host operator can grant the role to an existing account using `docker compose exec portal node server.cjs grant-admin USERNAME`, then restart the portal. Admins can provision users in Administration. The initial password is shown once. Role changes end affected sessions.

Each account has private saved reports, profiles, device records, application mappings and paths. Submitting a change shares a rule snapshot, audit label, identity and reason with reviewers and administrators. Do not include secrets in justifications. Reviewers cannot approve their own requests. Admins have role, account, connector and review interval controls. Analysts can manage their own data. Viewers cannot write to server storage. Local analysis and downloaded files remain under the user's control.

```bash
sudo -u policylens env POLICYLENS_DATA=/var/lib/policylens node /opt/policylens/server.cjs add-user auditor
sudo -u policylens env POLICYLENS_DATA=/var/lib/policylens node /opt/policylens/server.cjs reset-user auditor
sudo systemctl restart policylens
```

Restart after resetting a password to invalidate all existing sessions. Sessions expire after 30 minutes without authenticated API activity. Reading a report in the browser does not renew a session. Save promptly before a long review.

### Optional HTTPS integrations

All connectors start offline. Only a portal administrator can invoke them. Configure fixed, trusted HTTPS endpoints using the following variables in the host environment or a restricted Docker Compose .env file. Recreate the container after changes. Never commit credentials. For each URL an optional matching variable ending in _TOKEN instead of _URL provides a bearer token. Use a least-privilege account. Docker operators can inspect container environment variables.

| Variable | Contract |
| --- | --- |
| PL_SERVICENOW_URL | Incident creation URL, normally /api/now/table/incident. Accepts a JSON POST with short_description and description. |
| PL_SIEM_URL | JSON collector accepting an audit summary POST. Use a collector adapter when a vendor-specific envelope is required. |
| PL_WEBHOOK_URL | JSON summary POST with audit ID, format, rules, high, skipped and saved timestamp. |
| PL_FIREWALL_URL | Read-only GET of a sanitized supported CSV, ASA, FortiGate or PAN-OS export up to 100 MB. Use a gateway if the device returns an API envelope. |

Outbound summaries exclude raw configurations and rule text. Confirm the destination before sending. Delivery requires a manual action. Redirects are rejected. HTTP success confirms the response code only. Check the destination before retrying to avoid duplicate incidents. No active external system was used for the included mock tests. The application has no live firewall write transport.

### Storage and backup

Configuration parsing and analysis run in the browser. **Save audit** sends a client-generated report to the server. This includes rule data, source labels and warnings that may contain sensitive excerpts. These are user-supplied snapshots and do not provide tamper-proof evidence. Use sanitized inputs. The VM stores password hashes and reports in /var/lib/policylens/portal.sqlite. Use encrypted storage and restricted backups. Stop the service before copying the data directory and restart it after the copy. Deleting a report does not erase backups. Monitor free disk space.

The portal does not perform active network scans or scheduled collection. It is intended for trusted internal use. Never serve the working directory directly with a generic file server. The built-in server serves only an allowlist of assets.

## Windows local preview

Install Node.js 24+, extract the ZIP and double-click **Start-PolicyLens.cmd**. Store the generated password on first launch. Press a key to start the server, leave the window open and visit **http://127.0.0.1:8834**. Close with Ctrl+C. Run the launcher again to reopen the same history. This preview is loopback-only. Data is stored under %LOCALAPPDATA%\PolicyLens. To reset a forgotten password stop the preview and run in PowerShell from the extracted directory.

```powershell
$env:POLICYLENS_DATA = Join-Path $env:LOCALAPPDATA 'PolicyLens'
node server.cjs reset-user admin
```

## Verification

Run `node test.cjs` and `node portal-test.cjs` in the extracted directory. Optional Firefox integration tests use PLAYWRIGHT_CORE as described in [the test instructions](USER_GUIDE.md#tests). The portal test uses a separate temporary data directory.
