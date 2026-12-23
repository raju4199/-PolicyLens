# PolicyLens user guide

For installation, login and account recovery, see the [README](README.md). For server settings, see [Deployment](DEPLOY.md).

Open **index.html** in a modern browser. The dashboard starts with sample data. Select **Import rules**, choose a UTF-8 file or paste text, and select **Analyze rules**. The source line shows the current input. If an import fails, the previous review stays on screen.

Select a row to read the evidence and recommendations. Search by name, address, policy, port or finding. Severity filters use each rule's highest priority. The order and overlap count can include rules also counted under High or Critical. Expand **Configuration checks and coverage** for skipped records, missing explicit catch-all denies and unknown logging settings. **Export JSON** saves the full review including skipped-record warnings, regardless of filters.

Standalone processing runs locally. Use sanitized policy sections without credentials. Reports include addresses and policy names. Treat them as sensitive. The app makes no device changes.

## Add a device

In the signed-in portal, choose **Add device** on the dashboard or sidebar. Each account has its own inventory. Viewers can inspect existing entries. Registration works before the first audit.

1. Select **Firewall** or **Router**, then the vendor and platform. Enter a unique device name and a management IPv4 or IPv6 address. Site, model and group are optional. The IP is inventory metadata. Ordered policy analysis covers IPv4. The FortiGate IPv6 address lookup is available separately.
2. For a virtual device, register the root first. Select the same type and platform, choose **Yes** under virtual device, then choose its root and enter the exact virtual instance name. The IP comes from the parent.
3. Choose **Add and import rules**, or choose **Add device** to register now and upload later. Import a sanitized export from the selected device. Verify its identity and collection time. File format validation alone cannot prove device identity.
4. Inspect the coverage and select **Save audit**. For subsequent imports choose **Device inventory → New audit** on the device row or choose the device from **New audit**. **Details** shows the registration ID, recent snapshots and access to the full history. Filter inventory by group, platform or search term.
5. **Edit details** updates management IP, model, site and group. Register a new device for a different identity or scope. The portal preserves registrations with saved audits or dependent virtual devices. Older standalone reports and manual snapshot mappings remain separate. To bind an older export, import it again under its device.

| Selection | Rule input | Virtual scope |
| --- | --- | --- |
| Fortinet FortiGate | FortiOS CLI with matching definitions and optional evidence CSV | Selects the named VDOM in a wrapped export |
| Cisco ASA | Extended IPv4 ACLs | Export one security context separately |
| Palo Alto Networks PAN-OS | Security rules XML | Selects the named virtual system in a VSYS wrapper |
| Other firewall or router | [Normalized policy CSV](sample.csv) with a vendor name in the registration | Export a single instance separately |

Check the source yourself for exports that omit a virtual wrapper. The selected device fixes the expected format. Unsupported vendor controls stay unavailable. For a standalone file or an ad hoc review use **One-time import** and choose an explicit format or automatic detection. Device checks depend on the actual settings and version supplied in the export. The model field is informational.

### Bulk registration

Choose **Add device → Bulk import CSV → Download device template**. Replace the examples with your own records, keeping the columns in order. Use Firewall or Router for kind. Use FortiGate, Cisco ASA, PAN-OS or CSV for platform. For CSV, specify the manufacturer in vendor. Leave vendor blank for native platforms. For virtual rows fill both parent and domain and leave ip blank. Parents may be existing registrations or rows in the same batch. Preview the rows, then choose **Register devices**. The server rechecks the entire batch and saves it together. A duplicate or invalid entry leaves the inventory unchanged. Device CSVs contain management addresses and should be kept private. Never include credentials.

For optional administrator-managed HTTPS imports and scheduled collection, see [device export paths](DEPLOY.md#device-export-paths). Adding a device alone does not enable collection or log forwarding.

## Review coverage and optional FortiGate evidence

The coverage panel shows the fraction of policies modeled and the availability of logging, owner and counter data among modeled enabled rules. Review exclusions before drawing conclusions. The audit CSV includes excluded records with their first diagnostic. A zero count applies only to the modeled scope. N/A indicates missing eligible data or a disabled check.

1. Choose one FortiGate configuration. Open **FortiGate evidence** and select **Download evidence template**. Keep this local CSV private. It contains object names and policy references.
2. Keep the generated kind, key and reference unchanged. Use evidence from the same device, VDOM and snapshot. Confirm policy identity yourself, especially where the export lacks UUIDs. Delete irrelevant rows or leave their last three columns empty.
3. For each verified static DNS name enter the full set of observed IPv4 addresses in value, separated by spaces. Leave days empty. Do not use partial DNS answers. For wildcard objects supply the complete firewall cache for that object at the observation time. An ordinary DNS lookup cannot replace this cache.
4. For each measured policy enter the nonnegative hit count in value and the positive number of observation days in days. Leave unmeasured counters empty. Enter the same observation time in observed_utc for all populated rows, for example 2026-01-01T12:00:00Z.
5. Attach the completed CSV and analyze. Inspect coverage and record evidence. DNS results describe that snapshot only. The tool performs no live DNS queries. Unresolved conditions remain excluded. Generate a fresh template for each new configuration.

### Resolve missing context

Expand **Configuration checks and coverage** in a fresh report. **Missing snapshot data** ranks evidence types by the number of affected policies. A policy referencing three missing DNS objects counts once in the DNS row. The same policy can also appear in a different row if it needs another type of evidence. **Download missing evidence CSV** lists the unresolved references used by policies, without optional hit counters. Use the same column layout and timestamp as the full template. Include any earlier completed rows from the same snapshot when reimporting. Do not combine different observation times.

- For schedule rows, enter active or inactive as observed on the firewall at the snapshot time. Inactive policies stay outside traffic comparison.
- For an address feed, enter its complete IPv4 set as space-separated hosts, CIDRs or ranges.
- For ISDB rows, enter the full IPv4 set followed by a vertical bar and services common to every address, for example `192.0.2.0/24|tcp/443 udp/53`. Leave the row empty if address ranges have different services. No automatic FortiGuard lookup runs.
- VIP mappings and port translations appear as configured observations. Destination NAT and actual forwarding require separate verification. Identical configured conditions are review candidates only.

## Policy overview and analysis

Reimport the original configuration after updating. Reassessing an older report only reruns checks on fields already stored. For a FortiGate VDOM wrapper, enter one VDOM name or select **Review all VDOMs**. The batch summary opens each domain independently. Use stable device labels. A VDOM slice excludes global device settings, so review device-wide checks against a separate complete system export.

**Policy overview** reconciles settings across all imported records. Enabled action counts omit disabled rules. The **Configured allow** and **Configured deny** inventory filters include them. Settings-only rows can include disabled rules, so do not add those counts together. ANY service includes explicit ALL references in settings-only rows and normalized any-protocol matches in modeled rules. A scoped sensitive service appears in the inventory even if it does not trigger the broad-source risk check.

The first ratio shows the share of modeled enabled rules without active High or Critical findings. Device baseline and mapped control ratios divide passing tests by passing plus failing tests, excluding unknowns. Mapped tests cover AC-4, AU-2 and SC-7(5) evidence. No ratio establishes compliance or independently measured accuracy. Compare the evidence coverage and profile revision alongside each result.

- **Inventory** supports category and text filters, IPv4 host lookup in modeled intervals, column selection and filtered CSV export. Select the external interfaces to classify directions for this review. Unselected named interfaces count as internal. Reverse pairs match swapped configured address spans and interfaces with identical services. They do not establish return-path behavior.
- **NAT mappings** shows configured VIPs, groups and source NAT settings. Preview a static IPv4 destination translation with equal-sized address and port ranges. This preview does not choose a VIP, determine forwarding, process central NAT or verify routing.
- **Optimization** lists coverage relationships, complexity, upcoming expiries, exceptions and cleanup candidates. Grouping considers adjacent modeled records with common settings. Order review considers adjacent disjoint address spans with comparable observation days. Verify equivalent time windows, ownership and inspection effects. Suggestions cannot write to a device.
- **Impact** simulates one IPv4 match or insertion in a complete snapshot. Compare affected modeled records against the original. Replacing the match clears recorded usage. A preview does not establish application availability.
- **Changes** compares shared modeled records when coverage is incomplete and withholds additions and removals. A position change means relative order changed among surviving records. Object and VIP differences are shown separately. **Traffic test** can proceed on a partial FortiGate audit only when each exclusion is demonstrably out of scope, inactive or disabled. Use the correct interface names and supply source port or ICMP type and code when required.
- **Traffic analytics** accepts a FortiGate key-value syslog segment up to 32 MB. Group by application, device, VDOM, policy, user, VPN, interface, country, hour or endpoint. UTC times require eventtime or date, time and offset. The parser limits distinct keys to 5,000 per grouping and searchable events to the first 10,000. Local file analysis is ephemeral. Confirm identity and counter reset history before correlating IDs.
- **Risk register** uses the linked applications of a saved audit. A high or critical business impact raises active review priority by one level, capped at critical. Original findings and severity stay intact. **Monitoring** compares saved snapshots and shows the status and alerts of configured sources.
- **Excel XLSX** exports four worksheets in a native workbook. **Excel XML** exports an Excel 2003 XML workbook with overview, review, control evidence and optimization sheets. Long cells are truncated to 32,767 characters. Use JSON for full details. Treat every report and evidence template as confidential.

### Schedule context

Enter the firewall's local wall time for the observed snapshot to evaluate explicit one-time windows and recurring weekday intervals, including overnight intervals. Start is inclusive and end exclusive at minute precision. Use the device's own offset at that instant. Check daylight saving and calendar exceptions. Unknown or incomplete schedules require evidence. If both the CSV and local time supply a schedule state, they must agree. This describes new policy evaluation at one instant, not established session expiry.

## Rule management

### Portal workspace

Sign in to the Docker or Node portal for the sidebar. Opening index.html directly retains the offline analyzer. Open a report or use Explore sample for analysis views. Save it first for inventory, application links, routing scenarios or approvals.

- **Device inventory** lists registered devices and their saved audits. **Manual snapshot mappings** and **Applications** link existing reports to descriptive metadata or business services. Application record numbers refer to the first column in the rule explorer. Deleting an audit can leave unresolved manual links.
- **Object analysis** lists imported FortiGate object definitions, nesting, cyclic or depth-limited dependencies and counts of resolved active and disabled policy references. Always check NAT, VPN and skipped sections separately.
- **Traffic logs** accepts the CSV rule headers with individual IPv4 hosts, a single destination port, protocol and observed action per row. Include exact policy and zone names for scoped rules. Try accuracy/traffic-log.csv against the demo. Expect two matching HTTPS observations and one disagreement on RDP. Results show observed tuples for review. The logs stay in the browser. An incomplete observation window cannot justify removing access.
- **Network topology** shows configured logical zone connections. **NAT & paths** chains up to 20 saved snapshots. Enter one packet and manually specify each hop's policy, zones, optional host or port translations and whether to match before or after translation. The model stops on deny or unknown. It cannot discover routes, bind VPNs or infer dynamic translations.
- **Policy governance** provides recertification, disable, deny and enable-logging requests. Select a saved report and record, preview the impact and submit for a different reviewer. After approval, the author can export a machine-readable plan and generate a proposed snapshot with recalculated findings. After a separately authorized implementation, save a new audit and select it for validation. The workflow compares the targeted stable ID, policy, match fields, action, enabled state and logging. Verify device identity separately. Snapshot validation does not prove a live deployment.
- **Reports** offers an executive summary, technical exports, remediation and compliance CSVs, printing and PDF through the browser. **Frameworks** can combine several evidence mappings and private custom controls in a CSV. Specify a CDE zone to scope PCI inbound and outbound observations. Results apply to individual tests only.

The crosswalk contains selected supporting references to [PCI DSS](https://www.pcisecuritystandards.org/document_library/), [ISO/IEC 27001](https://www.iso.org/standard/27001), [NIST 800-171 Rev. 3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171r3.pdf), [CIS FortiGate 7.4.x v1.0.1](https://www.tenable.com/audits/items/CIS_FortiGate_7.4.x_v1.0.1_L1.audit%3A29deab13365eac06f1ef5aea138acc56) and [DISA Firewall SRG](https://www.stigviewer.com/stigs/firewall_security_requirements_guide/2024-12-04/finding/V-206694). Verify each mapping against the edition and audit scope in use. Run `node workspace-test.cjs` for simulations and mocked integrations. See [DEPLOY.md](DEPLOY.md) for roles and connector setup.

### Segmentation, risk and cleanup

Use **Rule management → Zone matrix** to define up to 100 directed zone pairs per profile. Choose Deny, Allow, TCP or UDP. A TCP or UDP requirement allows only the specified destination ports on that protocol. Add the reverse direction separately if required. These tests use the remaining first-match traffic after earlier policies in the same rule list. They require explicit from/to values. In CSV, a literal any is a wildcard, while blank or missing zone columns provide insufficient evidence. ASA ACL names alone do not identify interfaces. Older reports without zone metadata need reimport.

Unlisted pairs remain unassessed. A matrix pass is limited to the modeled allow traffic for the named pair. No observed allow does not establish a default deny. An approved finding remains visible for exception review. Select a matrix cell to inspect matching rules, violations or exceptions.

**Rule management → Risk library** provides ten optional templates. Each becomes an editable custom check. These look at configured service exposure, including shadowed rules. A port number is only a hint about the service. Review actual application, direction and reachability before changing access.

The **Cleanup** tab groups configured checks for redundant, duplicate, shadowed, expired, disabled and zero-hit rules. Each row is a reason for review. The observation window must satisfy both the profile minimum and the cleanup filter. No traffic counters are inferred. Export the queue to CSV and verify logging, owner approval, counter resets, seasonal use and disaster recovery paths before any changes.

**Compliance** produces a limited evidence crosswalk to [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). The checks reference [AC-4](https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-4/) for directed flows, [AU-2](https://csf.tools/reference/nist-sp-800-53/r5/au/au-2/) for event logging evidence and [SC-7(5)](https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-7/sc-7-5/) for explicit fallback rules. A result applies only to the local test named in the report. The checks cannot certify a framework, verify event delivery, establish business authorization or resolve device defaults. Local FortiOS checks remain separate. Export evidence to CSV or use Print / PDF.

For a worked example import **accuracy/segmentation-profile.json** using the profile editor, save and activate it, then load **accuracy/segmentation.csv** as a new audit. See accuracy/EXPECTED.md for known answers.

Open **Rule management** from My audits or a review. The portal stores up to 20 organization profiles per account in SQLite. Profiles are private to the account. Export a profile as JSON to transfer it to a different account. Standalone mode retains edits in memory until reload.

1. Choose **New baseline** for defaults or **Clone** for a copy without exceptions. Replace the name with the client or organization. Choose one profile per device when exceptions must be device-specific.
2. Adjust the sensitive TCP port list (for example 22,443,3389,8000-8090) and minimum days for zero-hit findings. Review built-in toggles and severities. The three optional data quality findings are disabled initially. Missing global deny appears in coverage and JSON, separately from the per-rule severity totals.
3. Under **Custom checks**, add a finding title, action, protocol, source, destination, ports, optional policy and zone filters, severity and recommendation. Conditions are combined with AND. Use * for no filter. Address value any requires an unrestricted rule address. An IPv4 or CIDR matches any intersection, including broader rules. Protocol and port filters include broader services. Policy and zone fields are exact, case-sensitive labels. Custom checks examine configured enabled rules, including shadowed ones. They do not prove traffic reachability. The limit is 50 custom checks per profile.
4. Choose **Save and activate**. All drafts in the editor are saved together. Each save increments the account library revision. Existing audits retain their original profile snapshot. **Reassess** creates an unsaved review from the normalized records with the active profile and today's UTC date. Reimport the original file to retry skipped records.
5. In the rule details choose **Except** for a specific finding. Add justification and an inclusive UTC expiry. Save and reassess. The exception applies to that profile, check and matching rule attributes across imports, including matching device and VDOM labels, UUID, schedule and inspection fields when available. Unlabeled snapshots may share exceptions across devices. Recheck exceptions after upgrading. Editing the rule match or changing the check severity requires renewed approval. Exceptions remain visible in rule details, audit checks and reports. Expired entries stop suppressing findings. Remove them in the profile editor. Exceptions never alter device rules or simulated traffic.

Treat exported profiles as sensitive. They can contain IP addresses, organization names, approvals and rule identifiers. Review imported settings before activation. A Clear result can reflect disabled checks or approved exceptions. Check the profile, coverage and skipped records before relying on it.

### Reproducible profile test

Clone Standard, name it Lab, add 443 to the sensitive TCP ports and mark PL-005 Critical. Disable PL-002. Save and run the demo. Record 1 should be Critical for TCP 443. Except that finding, save and reassess. Record 1 should have no remaining active finding, with the exception visible. The traffic test should still allow HTTPS to 10.20.1.5. Reactivate Standard and reassess to restore the original result.

## Input formats

Use up to 100 MB and 100,000 records in evaluation order. Large, heavily overlapping policies can still hit exact-comparison safety limits. Saved audit JSON is limited to 256 MB. The analyzer detects the format automatically.

- **CSV** follows [sample.csv](sample.csv). Required columns are source, destination, protocol, port and action. Optional columns are id, name, policy, from, to, enabled, logging, hits, days, owner, expires, criticality, justification, modified, changedby, firsthit, lasthit and reset. See [activity metadata and evidence](OPERATIONS.md). Use one IPv4 address, an inclusive IPv4 range such as 192.0.2.1-192.0.2.15, an aligned CIDR network or any per address. Destination port accepts any or a TCP/UDP number or inclusive range such as 8000-8080. Protocol accepts tcp, udp, sctp, icmp or any. Action accepts allow or deny. Use yes or no for enabled and logging. Omitted enabled defaults to yes. Omitted logging is unknown. Use policy for independent lists, and from and to for zone names (default any).
- **FortiGate** accepts one VDOM with a single config firewall policy section. Include address, addrgrp, service custom and service group definitions. Supported cases include subnets, IPv4 ranges, nested address and service groups, address exclusions, policy address negation, custom TCP/UDP/SCTP destination ranges, paired source and destination ports, ICMP with optional type and code, and multiple members. Multiple named incoming and outgoing interfaces are supported. Non-default schedules require device local time or verified snapshot evidence. Built-ins include ALL, HTTP, HTTPS, SSH, FTP, SMTP, TELNET, RDP and DNS. Verify device-specific service definitions. Unsupported match qualifiers, unresolved references, cycles and dynamic objects without verified evidence are excluded from exact comparison. Affected policies are skipped with diagnostics. The analyzer allows up to 500,000 normalized regions per policy and stores up to 500,000 active regions per review. NAT pool and port settings are accepted for pre-translation policy matching. VIPs, external feeds and Internet Service Database entries require separate context. Expand Configuration checks and coverage to see excluded policies grouped by the first unresolved condition. Exact comparisons have no fixed work or fragment limit. Complex overlaps can take longer and use more memory.
- **Cisco ASA** accepts access-list NAME extended permit/deny lines with ip, tcp, udp or icmp, IPv4 host, network with subnet mask, any or any4 and optional destination eq or range. Separate ACL names are independent. Input order controls evaluation even if line numbers are present. Object groups, source ports and time ranges are unsupported. Only access-list lines are considered.
- **Palo Alto PAN-OS** accepts one security rules section or a rules XML root with entry elements. Use single from, to, source, destination, application and service members. Application must be any. Services supported are any, service-http and service-https using standard ports. Use literal IPv4 addresses or any. Named objects, application-default, specific applications and multiple rulebases are unsupported.

## Try the audit workflows

1. Open **Audit checks** and select **Missing owner** to see the affected enabled rules. Use **Show all rules** to clear this filter. These checks are local review criteria and provide no formal compliance certification.
2. Under **Rule usage**, set the minimum to 90 days and choose **Zero hits**. The sample lists records 2 and 5. Enter a nonnegative integer hit count and its positive observation period in days together. Leave both blank for unknown activity. An observation of 180 days stays a 180-day total even with a 90-day minimum. Check counter resets and maintenance windows before requesting removal. Optional owner is free text. Optional expires is a YYYY-MM-DD date valid through that UTC day. Expiry flags records for review without changing the modeled action.
3. In **Traffic test**, try 10.30.0.8 to 10.20.2.4 over TCP port 3389. Record 2 allows the connection before the deny at record 3. Specify exact zone names for scoped policies. The test evaluates one ordered policy with no routing or NAT model. An unmatched flow has unknown disposition.
4. In **Changes**, choose [baseline.csv](baseline.csv) as the earlier file with the sample loaded. Look for a modified remote desktop rule and added temporary access. The default block retains its relative order. Matching uses policy plus CSV or FortiGate ID, PAN-OS name, or a fallback tuple of addresses, zones, protocol and port. A changed fallback tuple appears as removal and addition. Duplicate keys stop comparison. Activity counters are excluded. Each position is relative to one policy. Only normalized fields are compared. See the scoped review rules above for incomplete imports.
5. **Export CSV** includes each finding and all reviewed rules. **Print / PDF** prints the entire policy review using the browser print dialog. **Export changes** saves the comparison separately. Protect all exports like the source configuration.

## Product research and scope

| Reference workflow | PolicyLens implementation | Outside this version |
| --- | --- | --- |
| [FireMon usage controls](https://docs.firemon.com/feature/Content/ADMINISTRATION/COMPLIANCE/Controls/Types/Rule_Usage.htm) and [ManageEngine usage reports](https://www.manageengine.com/products/firewall/help/inventory-used-rules.html) | Review exported counters, log segments, ownership and expiry. Route requests to a second reviewer. | Continuous inbound syslog collection and native firewall enforcement |
| [Tufin SecureTrack+](https://www.tufin.com/tufin-orchestration-suite/securetrack) | Compare manual or scheduled snapshots and inspect changed fields | Automatic attribution of device changes to operators |
| [AlgoSec traffic simulation](https://techdocs.algosec.com/en/asms/a30.10/PDFs/FirewallAnalyzer-UserGuide.pdf#page=162) | Evaluate one IPv4 flow or a manually specified sequence of hops | Automatic route and topology discovery |

## Interpreting the review

For each ordered IPv4 rule, PolicyLens subtracts preceding first-match regions across source, destination, protocol, destination port and the two zone dimensions within a policy. A union of earlier rules can cover a later rule. Evidence lists only entries that actually claim part of the later match. Mixed-action coverage is flagged under Shadowed rule. The relationship field distinguishes broader later exceptions (Generalized) from other conflicting overlaps (Correlated). Match redundancy does not establish that logging, inspection or other effects are interchangeable. No device changes are made.

Critical marks any-to-any allows across all protocols within a scope. High includes conflicting shadowed rules, unrestricted services and selected sensitive TCP ports from any source. Medium includes broad address matches and overlap concerns. Low marks explicit logging gaps. These priorities are heuristics for manual review.

Only supported policy records are evaluated. Check record counts against the original export. Unsupported sections and non-policy settings may be ignored. An incomplete review can produce false positives or miss issues. Verify implicit defaults, interface bindings, zone reachability, NAT, schedules, object definitions, inspection profiles, device management settings and business requirements separately. An any source does not establish internet exposure. A missing explicit deny may be covered by device defaults.

## Operations and evidence

[Operations guide](OPERATIONS.md) covers live traffic, privacy, device health, scheduled reports, approvals, history, IPv6 and the limits of each analysis.

## Tests

Run `node test.cjs` for core regression tests and `node insights-test.cjs` for packaging, review, log and collection checks. To include Firefox tests, set PLAYWRIGHT_CORE to the path of an installed playwright-core package with its matching Firefox binary available.

## References

[NIST firewall policy guidance](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-41r1.pdf) · [FortiGate firewall policies](https://docs.fortinet.com/document/fortigate/7.6.3/administration-guide/656084/firewall-policy) · [Cisco ASA ACL reference](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/A-H/asa-command-ref-A-H/aa-ac-commands.html) · [PAN-OS security policy order](https://docs.paloaltonetworks.com/ngfw/help/11-2/policies/policies-security/security-policy-overview)

## Accuracy and device evidence

Open [combined.csv](accuracy/combined.csv). Record 3 must identify both earlier /25 records, while record 4 is redundant. The [nested FortiGate example](accuracy/nested-fortigate.txt) also exercises TCP and UDP groups, object lines, an excluded address range and the Device checks tab. JSON preserves rule evidence and device assessments. Rule CSV includes coverage relationships, provenance and confidence. Print includes device controls.

**Modeled** indicates evidence within the supported ordered IPv4 projection. **Provisional** means skipped policy records may affect conclusions. Neither implies live reachability. Configured access findings describe the configured match, even if earlier rules exclude part of it. CLI coverage lists line numbers outside policy parsing, including sections independently evaluated by device checks. This is not complete device coverage. XML scope is restricted to a selected security rulebase. No external DNS or directory queries run. Sanitize exports before importing. Policy labels, names and network information are retained in saved reports.

Run **node accuracy/sets.cjs** to compare 200 seeded synthetic rule lists over a small exhaustively enumerated TCP/UDP packet universe. The independent reference uses direct field comparisons. It checks first-match decisions, effective blockers and precision/recall for four relationships. It does not validate vendor parsing or device parity. Run **node accuracy/check.cjs** with Firefox and PLAYWRIGHT_CORE for browser imports.

## Device benchmarks

Import a sanitized configuration containing at least one supported policy rule. Choose **Device checks** for evidence and **Compliance** for benchmark review. Older saved audits need a fresh configuration import to collect the new settings.

| Export | Recognized OS families | Local checks | Version source |
| --- | --- | --- | --- |
| FortiGate | 7.4, 7.6 | 14 checks covering management access, password policy, logging, SNMP, NTP and cryptography | Single `#config-version=FGT60F-7.4.3-...` header |
| Cisco ASA | 9.18, 9.20 | 10 checks covering management grants, SSH, authentication, timeouts, logging, password length and NTP | Single `ASA Version 9.18(3)11` header |
| PAN-OS | 10.2, 11.1, 11.2 | 7 checks covering management protocols, idle timeout, account lockout and NTP | Root `<config version="11.1.3">` and one device entry |

The version identifies the export format. Confirm the actual running software separately. Unsupported versions produce **Unable to Determine**. Rules-only files omit most device evidence. Local checks use explicit values and can produce multiple observations per control. A configured NTP source does not establish clock accuracy or trust. Verify management profiles, inherited settings, vendor defaults and live state separately.

### Choose a public checklist

Open **Compliance → Benchmark library** after analyzing an export. Choose a source, select a checklist and click **Load selected checklist**. Confirm the scope before replacing a review. Save each review as a separate audit. The portal loads a bundled snapshot offline. Opening a publisher link is optional.

| Source | Available choices | How results are produced |
| --- | --- | --- |
| PolicyLens | Local checks for supported versions | Existing device observations are evaluated automatically |
| CIS · selected checks | Benchmark name and mapped edition for the detected OS | Selected local evidence only |
| [NIST SP 800-53](https://github.com/usnistgov/oscal-content/blob/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json) | Revision 5.2.0, 20 families including active enhancements | Manual review with selected related local observations |
| DISA [Cisco ASA](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_Cisco_ASA_Y26M07_STIG.zip) and [Palo Alto](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_PAN_Y26M07_STIG.zip) | July 2026 STIG packages, four ASA and three PAN inventories filtered by export vendor | Manual review. Verify release and platform applicability against the publisher's full text |
| [CIS](https://www.cisecurity.org/cis-benchmarks) | Official vendor download pages | Use an authorized standalone XCCDF file or mapped PolicyLens JSON. PDF and ZIP files cannot be loaded directly |

Public inventories include control identifiers and titles. Check the full publication for procedures, scope, exceptions and updates. Manual controls start unresolved. A related observation is supporting evidence only. CSV and unrecognized versions allow manual reviews. For updated inventories, import an extracted standalone XCCDF file or rebuild the bundled snapshot with Python 3.10+ from the three reviewed source files in this order.

```sh
python accuracy/catalog.py NIST_SP-800-53_rev5_catalog.json U_Cisco_ASA_Y26M07_STIG.zip U_PAN_Y26M07_STIG.zip
```

### Save a checklist by name and version

1. Open **Compliance → Benchmark library → Import a file from CIS or another publisher**. Choose a standalone XCCDF XML, PolicyLens JSON or OSCAL catalog JSON file.
2. Review the title, version, optional DISA release number, target and control counts. The filename is ignored. Missing required metadata blocks import. The version identifies the publication, independently of the firewall firmware.
3. Choose **Add to My checklists** to keep a reusable copy or **Load checklist** to use it immediately. In the portal, saved definitions are private to your account. In standalone mode they last until the page closes or reloads.
4. In another audit with the same vendor and OS family, select **My checklists** and the desired version. Choose **Load selected checklist**. An identical name, version, release and target cannot be added twice. Removing a definition leaves saved audit results intact.

Definitions contain control IDs, titles and local mappings. Save the audit separately to keep decisions and evidence. XML and OSCAL catalog controls are manual. Their target comes from the open audit, so verify scope against the original publication. OSCAL imports include nested controls as supplied, without profile selection or withdrawn-control filtering. Use only material you may store in the portal.

### Review a checklist

1. Import [the FortiGate sample](accuracy/nested-fortigate.txt). Open **Compliance → Import a file from CIS or another publisher** and load [the example checklist](accuracy/device-checklist.json).
2. Expect one pass, one failure and two unresolved controls. Record a decision with a sanitized evidence reference for A4. Use **Not Applicable** only with a reason.
3. Save a new audit to retain the latest decisions or export the compliance CSV for review. **Download mapping template** exports the checklist without manual decisions.
4. To use your own JSON, set `vendor`, `family`, `title`, `version` and unique control IDs as in the example. Each control's `checks` must list applicable local IDs from Device checks. Leave it empty for manual review. A failed observation takes priority. All observations must pass for an automatic pass. All inapplicable observations give Not Applicable. Other combinations remain unresolved.

For an authorized [CIS benchmark](https://www.cisecurity.org/cis-benchmarks), import a standalone [XCCDF](https://csrc.nist.gov/pubs/ir/7275/r4/upd1/final) 1.1 or 1.2 Benchmark with title, version and titled Rule entries. This inventories every Rule, including unselected rules. Review profile scope, OS applicability and benchmarks manually before accepting the target. No external references, OVAL checks, tailoring, scoring or scripts execute. Use the mapping template to associate equivalent local checks after verifying their criteria. Importing replaces the current checklist. Save prior work first. Limits are 20 MB and 5,000 controls. Protect exports and share benchmark content only as permitted.

### Selected CIS references

Choose **CIS · selected checks** to see the exact edition used by the mappings. For example, FortiOS 7.4.3 is the firmware, v1.0.1 is the mapped FortiGate benchmark edition and local v2 is the separate PolicyLens baseline revision. The publisher may offer newer editions.

Only six local checks have built-in CIS evidence links. A result describes the local criterion. Neither the count nor a fully reviewed checklist establishes certification or complete coverage of an official benchmark.

- FortiGate 7.4.x v1.0.1 covers [2.4.4 idle timeout](https://www.tenable.com/audits/items/CIS_FortiGate_7.4.x_v1.0.1_L1.audit%3A29deab13365eac06f1ef5aea138acc56) and [2.1.9 encryption](https://www.tenable.com/audits/items/CIS_FortiGate_7.4.x_v1.0.1_L2.audit%3A4a3347be27ea2f41b96a746294a0ac65).
- ASA 9.x v1.1.0 covers [1.6.2 SSH](https://www.tenable.com/audits/items/CIS_Cisco_ASA_9.x_Firewall_v1.1.0_L1.audit%3A7cfbba21ab0be6c0984c95f8b2029e9e), [1.10.1 logging](https://www.tenable.com/audits/items/CIS_Cisco_ASA_9.x_Firewall_v1.1.0_L1.audit%3Aba76b664d26dd1371a50dfd79a12f5d0) and [1.10.6 timestamps](https://www.tenable.com/audits/items/CIS_Cisco_ASA_9.x_Firewall_v1.1.0_L1.audit%3A590e1e6f435f13b3d15065e44d97cc90).
- Palo Alto Firewall 11 v1.2.0 covers [1.4.1 idle timeout](https://www.tenable.com/audits/items/CIS_Palo_Alto_Firewall_11_Benchmark_v1.2.0_L1.audit%3A5c90eff15a8d6fc4203497aecc3c00cb).
