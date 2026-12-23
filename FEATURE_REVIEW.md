# PolicyLens feature review

## Decision

PolicyLens supports offline policy review and optional collection from approved sources. It still needs further development and operational validation before replacing ManageEngine Firewall Analyzer for continuous monitoring or automated policy administration. There is no measured basis for claiming higher accuracy. Compare identical device, VDOM, export time, enabled rules and log window when evaluating the two products.

The distinction between a registered device and a working data source matters. ManageEngine also documents separate [manual registration and log forwarding](https://www.manageengine.com/uk/products/firewall/help/manually-add-device-wo-syslog.html). Its [cleanup FAQ](https://www.manageengine.com/products/firewall/rule-cleanup-faq.html) describes combining rules and observed logs. A single static export cannot establish an observation window or prove that an enabled rule is unused.

## Rule management

| Area | Available in this release | Remaining work or evidence |
| --- | --- | --- |
| Overview | Device and virtual scope, drill-down inventory, original ID, settings, modeled values, counts and coverage | A score covers eligible tests only. Verify skipped conditions and compare equivalent populations with the [ManageEngine overview](https://www.manageengine.com/products/firewall/help/firewall-policy-overview-reports.html). |
| Optimization | Ordered IPv4 coverage, multiple blockers, duplicate, redundant and shadow reviews, partial overlap, processing differences, complexity and adjacent grouping | No proof of complete equivalence across NAT, identities and inspection. Full reachable and unreachable traffic partitions need additional reporting. |
| Cleanup | Disabled, expired, zero measured hits, repeated object definitions, empty groups and references | A missing reference in the model cannot prove an object or interface is unused across all sections. Seasonal analysis needs longer history. |
| Reorder | Review of adjacent disjoint address spans with comparable counters on complete imports | No performance forecast or automatic reorder. [ManageEngine documents more extensive reorder analysis](https://www.manageengine.com/products/firewall/rule-reorder-recommendation.html). |
| Impact | Insert or replace a modeled match, preview changes, compare findings, test explicit paths | No complete application, identity, NAT or dynamically routed path simulation. |
| Administration | Personal storage, analyst, viewer, reviewer and admin roles, independent ordered approvals, campaign, owner, justification, rollback, due date and validation | No device writeback or immutable external change journal. |
| Tracking | Saved snapshot comparison and per-device trends covering up to 12 snapshots. Search history by ID or UUID | Change author and modification time require source metadata. Snapshot time alone cannot identify an actor. |
| Expiry | Configured expiry and exception dates, review windows and scheduled snapshot notices | No inferred expiry dates. Notification delivery requires configured recipients and infrastructure. |
| Risk | Enabled checks, severity distribution, business context, device baseline, mapped control evidence | No vendor-equivalent regulatory score or assurance of compliance. |
| Alerts | Collection, coverage, expiry and risk notices, acknowledgements and opt-in outbound summaries | No guaranteed message delivery, incident synchronization or automatic remediation. |

## Traffic, reporting and operations

| Requirement | Status and scope |
| --- | --- |
| Real-time traffic, bandwidth and interface utilization | Optional near-live dashboard. Five-second file relay and ten-second dashboard refresh. Rates use externally sampled byte counters and link capacity. |
| Applications, users and cloud apps | FortiGate log dimensions, with operator-configured cloud classifications. No independent cloud catalog. |
| VPN and security events | Logged tunnel and security events. No active tunnel polling or authoritative session inventory. |
| Geography | Country rankings from recorded country fields. No map or implicit geolocation enrichment. |
| Search and central archiving | Time-windowed structured search and configurable retention in SQLite. Sanitized raw lines require explicit opt-in. No write-once archive. |
| Device health | CPU, memory, uptime, HA role and interface samples from a trusted exporter. No bundled SNMP poller. |
| Scheduled reporting and email | Previous UTC day summaries. Optional HTTPS mail gateway. No direct SMTP client, arbitrary calendar scheduler or scheduled PDF attachments. |
| Formats | CSV, JSON, native XLSX, legacy Excel XML and browser Print / PDF. |
| ServiceNow and SIEM | Configured HTTPS summary exports. ServiceNow supports incident submission. No bidirectional ticket state or guaranteed event delivery. |
| Distributed collectors | Separate HTTPS file relays with per-source configuration, cursors and batch deduplication. Upstream log collection and service supervision required. |
| High availability | Online SQLite backup with integrity check and manual recovery. Multi-node replication, fencing and automatic failover remain open. |

## FortiGate scope

| Component | Status and verification |
| --- | --- |
| IPv4 policies, objects, nested groups, negation, multiple interfaces | Supported within the documented IPv4 model. Inspect unresolved definitions, exclusions and limits. |
| Custom services and service groups | Supported combinations include TCP, UDP, SCTP, paired source and destination ports, and ICMP type and code. Vendor-specific service definitions require verification. |
| Static DNS, wildcard DNS cache, external feeds and Internet Service Database | Verified snapshots can supply memberships and supported service combinations. No current membership is inferred from object names. |
| VIP, DNAT, SNAT, IP pools and central NAT | Static VIP previews, pool links, central rule inventory and observed log translations. Dynamic mappings require additional session and routing evidence. Compare the [Fortinet central NAT fields](https://docs.fortinet.com/document/fortigate/7.4.0/cli-reference/307620/config-firewall-central-snat-map) and [traffic log fields](https://docs.fortinet.com/document/fortigate/7.6.0/fortios-log-message-reference/357866/log-message-fields). |
| Multiple VDOMs | Independent batch summaries and individual scoped audits. Provide separate evidence per domain. Verify global settings separately. |
| IPv6 | Address membership for IPv6 prefixes, ranges, groups and policy references. Full ordered IPv6 comparison is outstanding. |
| Routing and SD-WAN | Configured route, policy route, SD-WAN and member inventory with static IPv4 prefix lookup. Active selection requires forwarding, health and SLA evidence. |
| Users, groups and identity | Explicit references are visible. Effective membership and authenticated policy matches remain outside the traffic model. |
| Schedules | Supported schedules at a supplied local time or by snapshot state. A scheduled job needs refreshed local time from the source. |
| Application control, IPS, antivirus, web filtering and SSL | Review of activation and linked profile definitions, including groups. Full inspection settings and runtime effectiveness need separate verification. |
| HA inventory and automatic synchronization | Configured cluster fields and reported role, scheduled file or approved HTTPS imports. Automatic cluster discovery and native vendor-specific polling are outstanding. |

## Verification priorities

1. Compare each known rule with an independently labeled fixture. Reconcile configured counts, enabled status, action, original order, source and destination expansions and service intervals. Record wrong matches separately from excluded rules.
2. Test rule relationships against representative traffic decisions in the same domain and time window. Keep runtime-dependent conditions unresolved until supporting evidence is available.
3. Compare dashboard event counts against the upstream receiver. Exercise log rotation, clock skew, duplicate batches, HA transitions and counter resets. Check queue lag and retained volume at expected peak throughput.
4. Verify role separation, recovery time, backup freshness and external delivery in an approved staging environment. The automated tests exercise local fixtures and simulated external services.

See [OPERATIONS.md](OPERATIONS.md) for setup, recovery and the commands used for local verification.
