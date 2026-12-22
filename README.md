# PolicyLens

**Firewall configuration review and rule analysis for security teams.** Import an ordered IPv4 policy, inspect the rules behind a finding, compare changes and save a review for follow-up. PolicyLens can run on a laptop or a private VM. It does not push changes to a firewall.

[Install with Docker](#install-with-docker) · [Configure a VM](#configure-a-vm) · [Reset a password](#reset-a-password) · [First audit](#run-your-first-audit) · [Troubleshooting](#troubleshooting) · [User guide](USER_GUIDE.md)

![PolicyLens reviewing the nine-rule sample. The selected temporary access rule allows all sources, destinations and services.](docs/policy-review.png)

## What you can review

- Find broad access, duplicate matches, redundant rules and rules covered by a combination of earlier entries.
- Define approved zone-to-zone traffic, custom checks, severities and expiring exceptions.
- Compare snapshots, review observed traffic, and simulate a connection across manually defined hops.
- Map rules to business applications, request an independent review and validate an approved change against a later snapshot.
- Export CSV, JSON or printable reports with evidence for selected security controls.

PolicyLens accepts **CSV, FortiGate CLI, Cisco ASA extended ACLs and PAN-OS security XML** within [documented parser limits](USER_GUIDE.md#input-formats). Always compare the analyzed count with your export. Unsupported conditions can change the result. Evidence mappings support manual assessments and do not certify compliance.

## Choose an installation

| Use case | Installation | Default address |
| --- | --- | --- |
| Full portal on your computer | [Docker Compose](#install-with-docker) | [https://127.0.0.1:8834](https://127.0.0.1:8834) |
| Shared portal on a private VM | [Docker with a management IP](#configure-a-vm) | `https://<VM-IP>:8834` |
| Linux service without Docker | [Ubuntu or Debian with systemd](#linux-without-docker) | `https://<VM-IP>:8834` |
| Windows preview without Docker | [Windows launcher](#windows-without-docker) | [http://127.0.0.1:8834](http://127.0.0.1:8834) |
| Offline review without accounts or saved history | Open [index.html](index.html) from the extracted project folder | Local file |

**Already installed?** Start the existing portal and use your existing account. Each installation uses a separate database. Running the Windows launcher will not reset a Docker account.

## Install with Docker

### 1. Get the project

Install [Docker Desktop](https://docs.docker.com/desktop/) in Linux container mode or [Docker Engine](https://docs.docker.com/engine/install/) with the [Compose plugin](https://docs.docker.com/compose/install/linux/). Start Docker. The first build downloads the base image and OpenSSL. Node.js and SQLite are included in the image.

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

## Run your first audit

1. Sign in and choose **Explore sample** with the **Standard** profile active.
2. Confirm **9 analyzed rules**, **1 critical**, **4 high** and **3 order & overlap**. These counts overlap.
3. Select record 8, **Temporary access**, and inspect why the unrestricted allow hides record 9.
4. Enter a name, choose **Save audit**, then reopen it from **My audits** to verify persistence.
5. For your own file, choose **New audit**, select a sanitized export and click **Analyze rules**. Review skipped records and coverage before interpreting the results.

To customize checks, open **Audit profiles** or **Rule management**, clone Standard, edit the ports, severities or zone matrix and choose **Save and activate**. Choose **Reassess** to apply the profile to an existing review. Save the new result separately.

[Sample CSV](sample.csv) · [Expected results](accuracy/EXPECTED.md) · [User guide](USER_GUIDE.md) · [Optional integrations](DEPLOY.md#optional-https-integrations)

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

## Linux without Docker

Use Ubuntu or Debian with systemd, OpenSSL and a system-wide [Node.js 24](https://nodejs.org/en/download) installation accessible to service accounts. From the extracted project directory, verify Node and replace the example management IP.

```bash
sudo node --version
hostname -I
sudo bash install.sh 192.168.56.20
sudo systemctl status policylens
```

The first installation prints the admin credentials and certificate fingerprint. Open the HTTPS address printed by the installer. The service starts on boot. Files live in `/opt/policylens`, data in `/var/lib/policylens` and TLS files in `/etc/policylens`.

To reset the administrator password, run the command as the service account using the same data directory. Save the generated password and restart the service.

```bash
sudo -u policylens env POLICYLENS_DATA=/var/lib/policylens node /opt/policylens/server.cjs reset-user admin
sudo systemctl restart policylens
```

Use `sudo journalctl -u policylens -n 50 --no-pager` to inspect startup errors.

## Windows without Docker

Install [Node.js 24](https://nodejs.org/en/download), extract the project and double-click **Start-PolicyLens.cmd**. Save the generated admin password on first launch. Press a key, leave the window open and visit [http://127.0.0.1:8834](http://127.0.0.1:8834). This preview uses local HTTP. Stop any other service using the same port first.

To reset the password, stop the launcher with **Ctrl+C**. Open PowerShell in the project folder under the same Windows account.

```powershell
$env:POLICYLENS_DATA = Join-Path $env:LOCALAPPDATA 'PolicyLens'
node server.cjs reset-user admin
```

Save the new password and reopen **Start-PolicyLens.cmd**. This command targets the Windows preview database only.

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

## Data handling

Policy analysis runs in the browser. **Save audit** sends the report, including rule details and evidence, to the portal. Remove passwords, keys and other secrets from exports before importing. Keep reports, backups, private keys and connector tokens out of Git. Use [the deployment guide](DEPLOY.md) for connector settings and [the user guide](USER_GUIDE.md) for supported scenarios and tests.
