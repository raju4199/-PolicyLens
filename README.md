# PolicyLens

Open **My audits → Ask** to discuss a saved report. **Ask PolicyLens** also works during a new review. [Connect ChatGPT or the Claude API inside the portal](CHAT.md). Local answers work without model credentials. External MCP clients are optional.

[Operations and evidence](OPERATIONS.md) covers policy context, device history, multiple VDOMs, live telemetry, scheduled reporting and known limitations.

PolicyLens reviews firewall rules and explains which traffic they allow or block. It flags overly broad access, duplicate rules and rules that never take effect. You can review the evidence and export a report without changing your firewall.

**Supported exports** include CSV, FortiGate CLI, Cisco ASA extended ACLs and PAN-OS security XML. [Check format support](USER_GUIDE.md#input-formats).

In the portal, choose **Add device** to register a firewall or router before importing. Select a vendor, physical or virtual scope and optional group. Choose **Add and import rules** for a first review. Use **Device inventory** for future audits and **Bulk import CSV** for multiple devices. [Device setup and platform support](USER_GUIDE.md#add-a-device).

Open **Policy overview** to reconcile configured and modeled counts. Select a signal to inspect individual records, or use **Inventory** for objects, VIP mappings and schedules. **Optimization**, **Impact** and **Traffic analytics** support review before making a change. See the [review guide](USER_GUIDE.md#policy-overview-and-analysis) and [optional collection setup](DEPLOY.md#scheduled-snapshot-collection).

## Start locally with Docker

Install [Docker Desktop](https://docs.docker.com/desktop/) or Docker Engine with Compose. Start Docker and open a terminal. For a shared VM, [set the private IP before starting](DEPLOY.md#configure-a-vm).

**1. Download and start PolicyLens**

```sh
git clone https://github.com/raju4199/-PolicyLens.git PolicyLens
cd PolicyLens
docker compose up -d --build --wait
```

Without Git, [download the ZIP](https://github.com/raju4199/-PolicyLens/archive/refs/heads/main.zip), extract it and run the last command in the folder containing `compose.yaml`.

**2. Create your first admin account**

```sh
docker compose exec portal node server.cjs add-user admin
```

Save the password printed in the terminal. It appears only once. If you already have an account, skip this step.

**3. Sign in**

Open **[https://127.0.0.1:8834](https://127.0.0.1:8834)** on the same computer. Sign in with `admin` and the generated password.

> The portal creates a self-signed certificate. If your browser shows **Not secure**, [verify the certificate](DEPLOY.md#verify-the-https-certificate) before entering your password.

<img src="docs/sign-in.png" alt="PolicyLens sign-in screen with username and password fields" width="480">

## Try your first audit

Choose **Explore sample** with the **Standard** profile. You should see **9 rules**, including **1 critical** and **4 high**.

Open **Temporary access** (record 8). It allows all remaining traffic. Because the first matching rule wins, **Default block** (record 9) never runs. This is called **shadowing**.

![PolicyLens sample audit with Temporary access selected](docs/policy-review.png)

For your own review, remove secrets from the export, then choose **New audit → Import rules → Analyze rules**. Check for skipped records before relying on the results. **Save audit** stores the report on your portal.

## Review compliance evidence

Open **Compliance → Frameworks** and select the frameworks you need. In the sample, **NIST AU-2** fails because records 2 and 8 have logging disabled. Select **Download CSV** to export the evidence.

![Frameworks showing the failed logging check and affected records 2 and 8](docs/frameworks.png)

For a versioned checklist, open **Compliance → Evidence → Benchmark library**. The [benchmark guide](USER_GUIDE.md#device-benchmarks) lists supported editions and explains which checks require manual review. Results cover only the checks shown.

## Manage users

As an administrator, open **Operations → Administration**. Enter a username, choose a [role](DEPLOY.md#accounts-and-permissions) and select **Create account**. Save the generated password immediately. You can also set the review interval for new requests.

![Administration showing account creation, user roles and a 90-day review interval](docs/administration.png)

## Reset a password

For Docker, run this in the project folder while the portal is running. Replace `admin` with the exact username if needed.

```sh
docker compose exec portal node server.cjs reset-user admin
```

Save the new password. Your reports and settings stay intact. To sign everyone out, ask users to save their work first, then run `docker compose restart portal`.

## More help

| I want to… | Guide |
| --- | --- |
| Install without Docker | [Windows](DEPLOY.md#windows-local-preview) · [Ubuntu or Debian](DEPLOY.md#ubuntu-or-debian-vm) |
| Manage users or restore admin access | [Accounts and permissions](DEPLOY.md#accounts-and-permissions) |
| Customize checks or understand findings | [Rule management](USER_GUIDE.md#rule-management) · [Interpreting results](USER_GUIDE.md#interpreting-the-review) |
| Review device settings or import a checklist | [Device benchmarks](USER_GUIDE.md#device-benchmarks) |
| Maintain the portal | [Backups and updates](DEPLOY.md#daily-operations-and-updates) · [Troubleshooting](DEPLOY.md#troubleshooting) |
