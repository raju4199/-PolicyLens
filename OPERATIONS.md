# PolicyLens operations and evidence

## Review a new export

1. Go to **Device inventory → Add device**. Choose the vendor, platform and scope. A registration connects saved history to the device. The management address alone supplies no logs, routes or counters.
2. Start **New audit**, select the registration and load a sanitized export. Enter the actual capture time in UTC if known. Schedule evaluation uses the firewall's local wall time. For a wrapped FortiGate export, choose **Review all VDOMs** on the physical device or an unregistered audit. Export the summary or open each domain separately. Matching registered children keep their own history. Other domains open as one-time audits. Attach evidence to one domain at a time.
3. Compare configured, modeled and settings-only counts. Use **Configuration checks and coverage → Download missing evidence CSV** for unresolved dependencies. Supply verified values from the same snapshot. Multiple causes can apply to one record. Check DNS, wildcard cache, external feeds, schedule state and Internet Service Database coverage before drawing conclusions. Missing evidence can affect the first matching rule.
4. Use **Policy context** to inspect identity and security profile references, address groups, schedules, HA mode, configured routes, SD-WAN, central translation rules, source pools and overlap differences. Profile references show configuration intent. Confirm the profile contents and effective inspection on the device. A static prefix lookup lists candidates, including less-specific routes.
5. Use **Inventory → NAT mappings** for static VIP previews. Verify actual session translations in **Traffic analytics → Events** or **Live traffic**. Dynamic allocation, routing decisions and authentication cannot be reconstructed from policy text alone.
6. **Review IPv6 addresses** in the import dialog accepts dedicated policy6 exports and IPv6 references on unified policies. Use hexadecimal IPv6 literals. The lookup handles prefixes, explicit ranges and nested groups. Unknowns include unresolved objects, excluded members, negation and VIPs. A candidate means the two addresses fit. Check the other conditions separately. IPv6 results have a separate CSV and do not increase the IPv4 comparison count.
7. Save the review. Go to **Device inventory → Details → Review trends** and enter an optional rule ID or UUID. The last 12 saves show totals, coverage, check results and overlap counts. Use comparable profiles and prefer UUIDs because numeric IDs may be reused. A save time records the snapshot, not the original modification time.

## Activity metadata and evidence

Use the optional CSV fields `owner`, `justification`, `criticality` (Low, Moderate, High or Critical), `changedby`, `modified`, `firsthit`, `lasthit` and `reset`. The last four take UTC timestamps such as `2026-05-01T12:00:00Z`. Supply both hits and observation days. Leave missing counters empty. A reset inside the observation window, a conflicting hit timestamp or insufficient capture evidence can invalidate a counter. Inspect **Policy context → Ownership and activity** for the reported values and reason.

Zero-hit and ordering reviews need comparable data. Check for collection gaps, logging scope, seasonal use, uptime, HA transitions and counter resets. Log events can include several updates for one session. Never interpret a missing event as an unused rule.

Reviewers can require a second independent decision by selecting two distinct reviewers in order when submitting the request. The first approval leaves it pending. A rejection ends the review. Record the owner, campaign, justification, rollback notes and implementation reference. A new matching audit is required for validation of an approved change. Approvals do not write rules to firewalls. Retain external change records when immutable audit history is required.

Reports support CSV, JSON, Excel XLSX, legacy Excel XML and browser Print / PDF. The XLSX contains overview, review, control evidence and optimization. Export the complete JSON for long evidence. Treat all exports as confidential.

## Optional live traffic and health

Default Compose starts without connected data sources. Use **Traffic analytics** to review an exported FortiGate log locally. Use **Monitoring** for scheduled file or approved HTTPS snapshot imports described in [DEPLOY.md](DEPLOY.md#scheduled-snapshot-collection). Optional `collectedUTC` and `localTime` on a snapshot source must describe the actual export and be refreshed with each new capture.

For an ongoing stream, provision one administrator-owned FortiGate registration per device and VDOM. See its numeric ID under **Device inventory → Details**. An upstream log receiver supplies a sanitized UTF-8 log file with one FortiGate key=value event per line. A separate trusted metrics exporter can supply interface counters. The relay reads those files and submits HTTPS batches. It has no firewall credentials and opens no listener.

Place `telemetry.json` in a dedicated, access-restricted folder outside the source checkout. This example uses a placeholder token that must be replaced with an independent random secret of 32 to 100 characters for each registration. Set `logDevice` to the exact log devname or devid and `domain` to the vd field. Each key, token and registration must be unique.

```json
[
  {
    "key": "east",
    "owner": "admin",
    "registrationId": 7,
    "logDevice": "BR1",
    "domain": "root",
    "token": "REPLACE-ME",
    "keepDays": 30,
    "retainRaw": false,
    "cloudApps": ["Example"]
  }
]
```

Set `PL_SNAPSHOT_PATH` to that folder in the Compose environment. The optional overlay mounts it read-only. Keep other files out of that directory except explicitly configured snapshots. A separate `sources.json` is optional for telemetry-only operation.

```sh
docker compose -f compose.yaml -f compose.monitor.yaml up -d --build --wait
```

On each trusted relay, use Node.js 24 and set these variables in the private service environment. Run `node relay.cjs` under the service manager. Each source needs an independent persistent cursor. Remote relays require a reachable, approved private HTTPS endpoint. Default loopback binding is local only. Configure a trusted certificate and, when applicable, the private CA using `NODE_EXTRA_CA_CERTS`.

| Variable | Purpose |
| --- | --- |
| PL_LOG_FILE | Path to the sanitized append-only log |
| PL_CURSOR | Private writable state file, for example east.cursor |
| PL_INGEST_URL | https://portal.example.invalid:8834/api/ingest/east with the actual trusted host and key |
| PL_INGEST_TOKEN | Matching per-source secret |
| PL_HEALTH_FILE | Optional path to a JSON metrics sample, published atomically |

Example health input follows. Update observedUTC on each sample, using the actual measurement time. Set speedMbps to the link capacity.

```json
{"observedUTC":"2026-05-08T23:58:00Z","cpuPct":12,"memoryPct":32,"uptimeSec":3000,"haRole":"primary","interfaces":[{"name":"wan1","up":true,"rxBytes":120000,"txBytes":65000,"speedMbps":1000}]}
```

The relay reads up to 1,000 complete lines and 480 KB per five-second cycle. The API accepts up to 2,000 lines and 2 MB per batch. Duplicate batch IDs are ignored within retention. Check rejected counts in relay output. File rotation can lose unread lines or replay copies. Use a durable upstream collector and monitor lag for high-volume deployments.

**Live traffic** refreshes every ten seconds. Search applies to event charts, groups and the paged archive. The summary covers all received records in the selected time window. Groupings include applications, users, VPN events, source and destination countries, security events, translated addresses and explicitly listed cloud apps. Missing timestamps use receipt time and are counted separately. UUID comparison uses timestamped traffic only and the latest saved audit for the registration. Confirm its configuration period before relying on a match.

Rates need two up samples with equal link speeds and increasing counters within ten minutes. Resets, restarts, link transitions and stale samples suppress rates. The latest sample becomes stale after five minutes.

Structured fields include IPs, names and application metadata. Raw search requires `retainRaw: true` and already sanitized logs. Lowering retention or turning raw storage off affects subsequent hourly cleanup. Event, health and deduplication data expire after 1 to 365 configured days. Daily summaries remain for 31 UTC days. Backups have their own retention. Use restricted encrypted storage and monitor free space.

## Delivery, backup and recovery

Daily summaries cover received events for the previous UTC day. The hourly task runs at startup too. No automatic backfill is performed. Delivery stays local unless the source includes an approved `email` recipient, `PL_ALLOW_REPORT_EMAIL=1` and an approved HTTPS `PL_REPORT_URL` are configured. The optional `PL_REPORT_TOKEN` authorizes the gateway. It receives a JSON POST with to, subject and report fields. Gateway acceptance does not confirm mailbox delivery. Review pending or failed deliveries manually. ServiceNow, SIEM and scheduled webhooks use separate controls in DEPLOY.md.

Use `docker compose exec portal node server.cjs backup` for an integrity-checked SQLite copy. The command prints its path in /data/private-backup. Transfer a protected copy to a separate recovery system and rotate local copies under the organization's retention policy. Protect certificates, manifests and relay cursors separately. The database contains confidential reports, logs and user account records.

For recovery, isolate the old writer, restore the verified copy as portal.sqlite on an empty private volume under the service account and start one instance of the same release with outbound integrations off. Verify account access, registration history, latest saved audit and requests before restoring feeds. Reconcile relay offsets and report delivery against the backup time. Never run two writers against a shared SQLite file. This is manual recovery. Automatic failover, replicated storage and reliable queues require additional infrastructure.

## Acceptance checks

Run `node operations-test.cjs`, `node portal-test.cjs`, `node test.cjs`, `node workspace-test.cjs`, `node insights-test.cjs`, `node accuracy/check.cjs` and `node scale-test.cjs`. Set PLAYWRIGHT_CORE to a local Playwright installation for Firefox checks. The test suite uses temporary data and mock deliveries. Validate production sources with known measurements before relying on usage reports.
