# PolicyLens deployment guide

## Device export paths

Register devices in the portal before connecting any sources. Inventory entries store metadata only. Manual uploads work with the default deployment. No management address entered in the browser becomes a network destination.

For on-demand gateway imports, an administrator can set PL_FIREWALL_URL to an approved HTTPS export gateway. The standalone Integrations action reads that fixed URL. For each registered device, add an explicit mapping in PL_DEVICE_PATHS. Get the numeric ID from **Device inventory → Details**. Use the exact account and device name. Example entries in a private Compose .env file follow.

```dotenv
PL_FIREWALL_URL=https://gateway.example.invalid/exports/default.conf
PL_DEVICE_PATHS='[{"owner":"admin","id":7,"name":"Branch","path":"/exports/branch.conf"}]'
```

Recreate the container after editing the environment. Paths must start with a single slash and contain only letters, digits, underscores, hyphens, periods and slashes. Use a single approved gateway origin. The existing PL_FIREWALL_TOKEN, when configured, is shared with that gateway. The device page offers **Import from configured gateway** to the owning administrator for valid mappings only. The gateway must return a supported sanitized policy file. Verify the gateway's association with the device and virtual scope before use. No automatic login to a firewall, device discovery or syslog reception occurs.

## Scheduled snapshot collection

Default Docker startup leaves collection and automatic delivery off. The optional overlay adds a read-only host directory. Place only approved, sanitized snapshots there, outside the project and outside version control. Only the designated existing portal administrator owns the resulting reports. Files must be readable by the container's node user. Directory access and write permission are privileged because anyone changing source definitions controls what is collected.

Create `sources.json` in that directory. For example, a directory with `branch.conf` and the following manifest will collect a single device.

```json
[{"key":"branch","device":"Branch","group":"West","owner":"admin","highThreshold":1,"expectLogs":false}]
```

Set `PL_SNAPSHOT_PATH` to the absolute host directory in the deployment environment. Start the optional service configuration with

```sh
docker compose -f compose.yaml -f compose.monitor.yaml up -d --build --wait
```

Use **Monitoring** to review status, acknowledge alerts, inspect trends or collect now. To disable the overlay, start again with only `compose.yaml`. Stored audits remain in the data volume.

- Use a unique key of letters, numbers, underscores or hyphens. Set device to a stable identifier. For FortiGate add vdom if needed. Use logDevice if log devname or devid differs. Each key must remain bound to one device and VDOM.
- Provide key.conf as a UTF-8 FortiGate, ASA or policy CSV export. Import PAN-OS XML interactively. Optionally provide key.csv as matching FortiGate evidence and key.log as a FortiGate log segment up to 32 MB. Use consistent files from one snapshot, publish atomically and remove stale optional files. If provided, localTime must be the device wall time for the snapshot, in YYYY-MM-DDTHH:mm format. A fixed manifest time must be updated for every new snapshot.
- Add registrationId to a source to associate the resulting audits with an inventory entry. Set device to the registered name and vdom to the virtual instance name, leaving vdom empty on a physical device. The owner, name, scope and policy format must match. A failed import keeps the previous snapshot. Interactive PAN-OS XML import requires a browser. Only FortiGate sources support native log segments.
- Setting remote to true reads a supported export from the administrator-configured HTTPS gateway. Registered sources require their own PL_DEVICE_PATHS entry. Unregistered sources use the fixed PL_FIREWALL_URL endpoint. Do not use an unrestricted proxy. No native device write API is used.
- PL_COLLECTION_MINUTES defaults to 60 and accepts 5 to 10080. One worker runs at a time. A changed input, profile revision or UTC review day generates a new audit. Monitor volume growth and back up or remove reports according to your retention policy. No automatic deletion runs. Failed collection keeps the prior audit. A successful reread does not establish the age of the source.
- Local alerts cover high findings, missing coverage, logging, expiry, collection errors, configuration changes and falling review ratios. Set expectLogs to true for a one-hour freshness check. Scheduled log reports retain aggregates only. The monitor shows the most recent 250 runs and alerts.
- Outbound summaries require both PL_ALLOW_SCHEDULED_WEBHOOK=1 and sendSummary set to true for the source. Use an approved PL_WEBHOOK_URL HTTPS destination and configure PL_WEBHOOK_TOKEN if needed. The payload includes the source key, audit ID, time, counts and ratios. Delivery failures create a local alert. Email requires separate explicit activation. An upstream log receiver is required for syslog.

## Choose an installation

| Use case | Installation | Default address |
| --- | --- | --- |
| Full portal on your computer | [Docker Compose](#install-with-docker) | [https://127.0.0.1:8834](https://127.0.0.1:8834) |
| Shared portal on a private VM | [Docker with a management IP](#configure-a-vm) | `https://<VM-IP>:8834` |
| Linux service without Docker | [Ubuntu or Debian with systemd](#ubuntu-or-debian-vm) | `https://<VM-IP>:8834` |
| Windows preview without Docker | [Windows launcher](#windows-local-preview) | [http://127.0.0.1:8834](http://127.0.0.1:8834) |
| Offline review without accounts or saved history | Open [index.html](index.html) from the extracted project folder | Local file |

**Already installed?** Start the existing portal and use your existing account. Each installation uses a separate database. Running the Windows launcher will not reset a Docker account.

## Install with Docker

### 1. Get the project

Install [Docker Desktop](https://docs.docker.com/desktop/) in Linux container mode or [Docker Engine](https://docs.docker.com/engine/install/) with the [Compose plugin](https://docs.docker.com/compose/install/linux/). Start Docker. The first build downloads Node.js, OpenSSL and the [standalone Codex service](CHAT.md) from the npm registry. The portal and Codex run in separate containers. Only the portal publishes a port or mounts the audit database.

Use Git to clone the project into a directory named `PolicyLens`. The repository name on GitHub starts with a hyphen.

```sh
git clone https://github.com/raju4199/-PolicyLens.git PolicyLens
cd PolicyLens
docker version
docker compose version
```

Alternatively, [download the source ZIP](https://github.com/raju4199/-PolicyLens/archive/refs/heads/main.zip), extract it and open a terminal in the folder containing `compose.yaml`. Run all Compose commands from that folder.

### 2. Choose where the portal listens

For local use, no configuration file is needed. Docker publishes the portal on the loopback address. For a shared VM, [configure the management IP](#configure-a-vm) **before the first start** so the generated certificate includes that IP.

### 3. Start and verify

```sh
docker compose config -q
docker compose up -d --build --wait
docker compose ps
docker compose logs --tail 20 portal
```

Look for `healthy` in the status and `Certificate SHA-256` in the logs. The [local health endpoint](https://127.0.0.1:8834/health) returns `{"ok":true}` when the service is running.

### 4. Create the first administrator

Run this **once on a new Docker installation**.

```sh
docker compose exec portal node server.cjs add-user admin
```

There is no shared default password. The command prints a generated password once. Store it in a password manager. If the account already exists, [reset its password](#reset-a-password) only if needed.

### 5. Sign in

Open [https://127.0.0.1:8834](https://127.0.0.1:8834) on the Docker host, or use the configured VM address. [Verify the HTTPS certificate](#verify-the-https-certificate) before entering your credentials. Enter `admin` and the generated password.

<img src="docs/sign-in.png" alt="PolicyLens sign-in screen with username and password fields" width="480">

## Configure a VM

Pick a fixed IPv4 address assigned to the VM's private management interface. Restrict incoming access to trusted administrative clients at the upstream firewall or VM network. Do not publish the portal on the public internet.

Create a file named `.env` beside `compose.yaml`. Replace the example address with your VM's actual address.

```ini
POLICYLENS_IP=192.168.56.20
POLICYLENS_PORT=8834
```

| Setting | Default | Purpose |
| --- | --- | --- |
| `POLICYLENS_IP` | `127.0.0.1` | IPv4 address on the Docker host |
| `POLICYLENS_PORT` | `8834` | Published host port. Set it to `9443` if 8834 is occupied. |

Apply the configuration with `docker compose up -d --build --wait`. A plain restart does not apply changes to these settings. With the example above, open **https://192.168.56.20:8834** from a trusted workstation. Continue with [administrator setup](#4-create-the-first-administrator) on a fresh installation.

### Verify the HTTPS certificate

The portal generates a self-signed certificate valid for one year. Your browser may display **Not secure** because it does not trust the issuer.

1. Run `docker compose logs --tail 20 portal` on the trusted Docker host.
2. Open the browser's certificate details and compare the **SHA-256 certificate fingerprint** with the value from the host. Confirm the IP address and validity dates as well.
3. If they do not match, stop and investigate. For shared deployments, use a certificate issued by your organization's trusted CA.

The certificate persists across restarts. Changing the management IP does not regenerate it. Replace the matching `/data/server.crt` and `/data/server.key` together. Include the management IP and `127.0.0.1` in the certificate's subject alternative names for the Docker health check. Keep the key private and readable by the container's `node` user. Restart the portal and verify the new fingerprint.

## Accounts and permissions

Administrators can open **Administration** in the sidebar, enter a username, select a role and choose **Create account**. Save the displayed password immediately and deliver it privately. Usernames are case-sensitive and accept 2–40 letters, digits, dots, underscores or hyphens.

| Role | Permissions |
| --- | --- |
| Viewer | Read personal saved data and analyze locally. Cannot write to server storage. |
| Analyst | Save audits, manage personal profiles and submit change requests. |
| Reviewer | Analyst capabilities plus decisions on other users' requests. |
| Admin | Reviewer capabilities plus account management, review interval settings and configured connectors. |

Saved audits and profiles belong to individual accounts. Submitting a request shares a rule snapshot, audit label, requester and justification with reviewers and administrators. Nobody can approve their own request. Changing a role ends that user's active sessions.

To create an analyst from the Docker host, replace `auditor` with the desired username.

```sh
docker compose exec portal node server.cjs add-user auditor
```

### Reset a password

For a Docker account, open a terminal on the Docker host in the project folder. Start the service if it is stopped. Replace `admin` with the exact username to reset a different account.

```sh
docker compose up -d --wait
docker compose exec portal node server.cjs reset-user admin
```

**Save the new password before closing the terminal.** The old password stops working for new sign-ins. The reset keeps the account, role, saved reports and profiles. Existing browser sessions remain active until they expire or the portal restarts.

Ask other users to save their work, then clear all active sessions and sign in again.

```sh
docker compose restart portal
docker compose ps
```

The reset command generates a new password. It cannot display the old one. Never delete the database or volume to recover a password.

### Recover administrator access

If a known account exists but no administrator can sign in, an authorized Docker host operator can grant that account the administrator role. Replace `auditor` with the intended account.

```sh
docker compose exec portal node server.cjs grant-admin auditor
docker compose restart portal
```

Granting the role leaves the password unchanged. Use the reset procedure above if the password is also lost.

## Daily operations and updates

| Task | Command |
| --- | --- |
| Check the portal | `docker compose ps` |
| Follow logs | `docker compose logs -f portal` |
| Stop while retaining data | `docker compose stop` |
| Start again | `docker compose up -d --wait` |
| Restart and end all sessions | `docker compose restart portal` |

### Back up and restore

Docker stores the SQLite database and TLS key in the `portal-data` volume at `/data`. Treat the backup as sensitive. Use a new, private destination outside the repository. Schedule downtime and ask everyone to save their work first.

```sh
docker compose stop portal
docker compose cp portal:/data/. ../policylens-backup
docker compose start portal
docker compose ps
```

Check the backup for `portal.sqlite`, `server.crt` and `server.key`. Protect the separate `.env` file as well. **Do not run `docker compose down -v`** during upgrades or recovery. It can remove the data volume.

To restore, use a **fresh, isolated Docker host** with the matching project version and an empty volume. Put the backup next to the project folder. The following commands copy only the backed-up database into a new volume and preserve the new host's certificate. Verify permissions and the fingerprint before sign-in.

```sh
docker compose build portal
docker compose run --rm --no-deps -v ../policylens-backup:/restore:ro portal node -e "const fs=require('node:fs');fs.copyFileSync('/restore/portal.sqlite','/data/portal.sqlite',fs.constants.COPYFILE_EXCL)"
docker compose up -d --wait
docker compose ps
```

The copy refuses to overwrite an existing database. Ensure the container's `node` user can read the backup. Check that a known saved audit reopens before switching users to the restored instance. Accounts and passwords reflect the backup date.

### Update an existing installation

Back up first. For a Git checkout, run the following from the project folder.

```sh
git pull --ff-only
docker compose up -d --build --wait
docker compose ps
```

For a ZIP installation, extract the updated source, bring over your private `.env` if used and rebuild with the same Compose project and volume. Confirm your existing audit history before creating any new accounts.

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

### Linux account recovery

To reset the administrator password, run the command as the service account using the same data directory. Save the generated password and restart the service.

```bash
sudo -u policylens env POLICYLENS_DATA=/var/lib/policylens node /opt/policylens/server.cjs reset-user admin
sudo systemctl restart policylens
```

Use `sudo journalctl -u policylens -n 50 --no-pager` to inspect startup errors.

Restart after resetting a password to invalidate all existing sessions. Sessions expire after 30 minutes without authenticated API activity. Reading a report in the browser does not renew a session. Save promptly before a long review.

## Optional HTTPS integrations

All connectors start offline. Only a portal administrator can invoke them. Configure fixed, trusted HTTPS endpoints using the following variables in the host environment or a restricted Docker Compose .env file. Recreate the container after changes. Never commit credentials. For each URL an optional matching variable ending in _TOKEN instead of _URL provides a bearer token. Use a least-privilege account. Docker operators can inspect container environment variables.

| Variable | Contract |
| --- | --- |
| PL_SERVICENOW_URL | Incident creation URL, normally /api/now/table/incident. Accepts a JSON POST with short_description and description. |
| PL_SIEM_URL | JSON collector accepting an audit summary POST. Use a collector adapter when a vendor-specific envelope is required. |
| PL_WEBHOOK_URL | JSON summary POST with audit ID, format, rules, high, skipped and saved timestamp. |
| PL_FIREWALL_URL | Read-only GET of a sanitized supported CSV, ASA, FortiGate or PAN-OS export up to 100 MB. Use a gateway if the device returns an API envelope. |

Outbound summaries exclude raw configurations and rule text. Confirm the destination before sending. Delivery requires a manual action unless you explicitly enable scheduled webhook summaries for a source. Redirects are rejected. HTTP success confirms the response code only. Check the destination before retrying to avoid duplicate incidents. No active external system was used for the included mock tests. The application has no live firewall write transport.

## Storage and backup

Interactive imports run in the browser. **Save audit** sends a client-generated report to the server. Optional scheduled collection parses approved snapshots in a server worker and saves reports automatically. Reports include rule data, source labels and warnings that may contain sensitive excerpts. These are user-supplied snapshots and do not provide tamper-proof evidence. Use sanitized inputs. The VM stores password hashes and reports in /var/lib/policylens/portal.sqlite. Use encrypted storage and restricted backups. Stop the service before copying the data directory and restart it after the copy. Deleting a report does not erase backups. Monitor free disk space.

The portal does not perform active network scans. Scheduled collection is off by default. The portal is intended for trusted internal use. Never serve the working directory directly with a generic file server. The built-in server serves only an allowlist of assets.

## Windows local preview

Install Node.js 24+, extract the ZIP and double-click **Start-PolicyLens.cmd**. Store the generated password on first launch. Press a key to start the server, leave the window open and visit **http://127.0.0.1:8834**. Close with Ctrl+C. Run the launcher again to reopen the same history. This preview is loopback-only. Data is stored under %LOCALAPPDATA%\PolicyLens. To reset a forgotten password stop the preview and run in PowerShell from the extracted directory.

```powershell
$env:POLICYLENS_DATA = Join-Path $env:LOCALAPPDATA 'PolicyLens'
node server.cjs reset-user admin
```

Save the password and reopen **Start-PolicyLens.cmd**.

## Live traffic and daily reports

Follow the [operations guide](OPERATIONS.md) to provision optional HTTPS relays, retention and report delivery. Keep credentials, raw logs, device snapshots and database backups outside the source directory. Default Compose starts with these feeds off.

## Verification

Run `node test.cjs` and `node portal-test.cjs` in the extracted directory. Optional Firefox integration tests use PLAYWRIGHT_CORE as described in [the test instructions](USER_GUIDE.md#tests). The portal test uses a separate temporary data directory.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Docker cannot connect | Start Docker Desktop or the Docker Engine service. Verify that `docker version` shows a server. |
| Compose cannot find a configuration file | Open the directory containing `compose.yaml`. |
| Port already in use | Change `POLICYLENS_PORT` in `.env`, recreate the container and open the new port. |
| Browser shows Not secure | [Verify the certificate](#verify-the-https-certificate) and use a trusted CA for shared access. |
| Incorrect username or password | Check the username's case, deployment type and database. Use the matching reset command. |
| Check username and command | `add-user` requires a new name. `reset-user` requires an existing one. |
| Too many sign-in attempts | Wait five minutes after repeated failures from the same IP. |
| Session expired | Sign in again. Sessions expire after 30 minutes without authenticated API activity. Save before long reviews. |
| Missing sidebar or history | Verify you opened the portal URL rather than the standalone HTML file. Confirm the same account and data volume. |
| Remote workstation cannot connect | Check the VM management address, certificate, published port and network access rules. Loopback on a workstation points to that workstation. |
