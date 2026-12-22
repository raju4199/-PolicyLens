# PolicyLens firewall policy review

For the authenticated Docker portal run `docker compose up -d --build --wait` and create your first account with `docker compose exec portal node server.cjs add-user admin`. Open https://127.0.0.1:8834. For VM address setup, certificate verification, storage and alternative installation methods see [Deployment](DEPLOY.md). The instructions below describe standalone mode.

Open **index.html** in a modern browser. The dashboard starts with sample data. Select **Import rules**, choose a UTF-8 file or paste text, and select **Analyze rules**. The source line shows the current input. If an import fails, the previous review stays on screen.

Select a row to read the evidence and recommendations. Search by name, address, policy, port or finding. Severity filters use each rule's highest priority. The order and overlap count can include rules also counted under High or Critical. Expand **Configuration checks and coverage** for skipped records, missing explicit catch-all denies and unknown logging settings. **Export JSON** saves the full review including skipped-record warnings, regardless of filters.

Standalone processing runs locally. Use sanitized policy sections without credentials. Reports include addresses and policy names. Treat them as sensitive. The app makes no device changes.

## Rule management

### Portal workspace

Sign in to the Docker or Node portal for the sidebar. Opening index.html directly retains the offline analyzer. Open a report or use Explore sample for analysis views. Save it first for inventory, application links, routing scenarios or approvals.

- **Device inventory and Applications** link named devices, sites, models, services and owners to specific saved snapshots. Application record numbers refer to the first column in the rule explorer. Links are manual. Deleting an audit can leave unresolved links.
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
5. In the rule details choose **Except** for a specific finding. Add justification and an inclusive UTC expiry. Save and reassess. The exception applies to that profile, check and matching rule attributes across imports, including other devices using the same profile. Editing the rule match or changing the check severity requires renewed approval. Exceptions remain visible in rule details, audit checks and reports. Expired entries stop suppressing findings. Remove them in the profile editor. Exceptions never alter device rules or simulated traffic.

Treat exported profiles as sensitive. They can contain IP addresses, organization names, approvals and rule identifiers. Review imported settings before activation. A Clear result can reflect disabled checks or approved exceptions. Check the profile, coverage and skipped records before relying on it.

### Reproducible profile test

Clone Standard, name it Lab, add 443 to the sensitive TCP ports and mark PL-005 Critical. Disable PL-002. Save and run the demo. Record 1 should be Critical for TCP 443. Except that finding, save and reassess. Record 1 should have no remaining active finding, with the exception visible. The traffic test should still allow HTTPS to 10.20.1.5. Reactivate Standard and reassess to restore the original result.

## Input formats

Use up to 100 MB and 100,000 records in evaluation order. Large, heavily overlapping policies can still hit exact-comparison safety limits. Saved audit JSON is limited to 256 MB. The analyzer detects the format automatically.

- **CSV** follows [sample.csv](sample.csv). Required columns are source, destination, protocol, port and action. Optional columns are id, name, policy, from, to, enabled, logging, hits, days, owner and expires. Use one IPv4 address, an inclusive IPv4 range such as 192.0.2.1-192.0.2.15, an aligned CIDR network or any per address. Destination port accepts any or a TCP/UDP number or inclusive range such as 8000-8080. Protocol accepts tcp, udp, icmp or any. Action accepts allow or deny. Use yes or no for enabled and logging. Omitted enabled defaults to yes. Omitted logging is unknown. Use policy for independent lists, and from and to for zone names (default any).
- **FortiGate** accepts one VDOM with a single config firewall policy section. Include address, addrgrp, service custom and service group definitions. Supported cases include subnets, IPv4 ranges, nested address and service groups, address exclusions, policy address negation, custom TCP/UDP destination ranges, and multiple members. One incoming and one outgoing interface and the always schedule are required. Built-ins include ALL, HTTP, HTTPS, SSH, FTP, SMTP, TELNET, RDP and DNS. Verify device-specific service definitions. Unsupported match qualifiers, unresolved references, cycles, FQDNs and dynamic objects cannot be safely expanded. Affected policies are skipped with diagnostics. The analyzer limits each policy to 4,096 normalized regions and rejects comparisons exceeding its work budget.
- **Cisco ASA** accepts access-list NAME extended permit/deny lines with ip, tcp, udp or icmp, IPv4 host, network with subnet mask, any or any4 and optional destination eq or range. Separate ACL names are independent. Input order controls evaluation even if line numbers are present. Object groups, source ports and time ranges are unsupported. Only access-list lines are considered.
- **Palo Alto PAN-OS** accepts one security rules section or a rules XML root with entry elements. Use single from, to, source, destination, application and service members. Application must be any. Services supported are any, service-http and service-https using standard ports. Use literal IPv4 addresses or any. Named objects, application-default, specific applications and multiple rulebases are unsupported.

## Try the audit workflows

1. Open **Audit checks** and select **Missing owner** to see the affected enabled rules. Use **Show all rules** to clear this filter. These checks are local review criteria and provide no formal compliance certification.
2. Under **Rule usage**, set the minimum to 90 days and choose **Zero hits**. The sample lists records 2 and 5. Enter a nonnegative integer hit count and its positive observation period in days together. Leave both blank for unknown activity. An observation of 180 days stays a 180-day total even with a 90-day minimum. Check counter resets and maintenance windows before requesting removal. Optional owner is free text. Optional expires is a YYYY-MM-DD date valid through that UTC day. Expiry flags records for review without changing the modeled action.
3. In **Traffic test**, try 10.30.0.8 to 10.20.2.4 over TCP port 3389. Record 2 allows the connection before the deny at record 3. Specify exact zone names for scoped policies. The test evaluates one ordered policy with no routing or NAT model. An unmatched flow has unknown disposition.
4. In **Changes**, choose [baseline.csv](baseline.csv) as the earlier file with the sample loaded. Look for a modified remote desktop rule, added temporary access and a shifted default block. Matching uses policy plus CSV or FortiGate ID, PAN-OS name, or a fallback tuple of addresses, zones, protocol and port. A changed fallback tuple appears as removal and addition. Duplicate keys stop comparison. Activity counters are excluded. Each position is relative to one policy. Only normalized fields are compared. Neither traffic checks nor comparisons run when parsing reports skipped records.
5. **Export CSV** includes each finding and all reviewed rules. **Print / PDF** prints the entire policy review using the browser print dialog. **Export changes** saves the comparison separately. Protect all exports like the source configuration.

## Product research and scope

| Reference workflow | PolicyLens implementation | Outside this version |
| --- | --- | --- |
| [FireMon usage controls](https://docs.firemon.com/feature/Content/ADMINISTRATION/COMPLIANCE/Controls/Types/Rule_Usage.htm) and [ManageEngine usage reports](https://www.manageengine.com/products/firewall/help/inventory-used-rules.html) | Review exported counters, ownership and expiry | Log collection, live monitoring and approval routing |
| [Tufin SecureTrack+](https://www.tufin.com/tufin-orchestration-suite/securetrack) | Compare two manually supplied exports and inspect changed fields | Automatic revision collection and attribution |
| [AlgoSec traffic simulation](https://techdocs.algosec.com/en/asms/a30.10/PDFs/FirewallAnalyzer-UserGuide.pdf#page=162) | Evaluate a single IPv4 flow in one policy | End-to-end network paths and topology discovery |

## Interpreting the review

For each ordered IPv4 rule, PolicyLens subtracts preceding first-match regions across source, destination, protocol, destination port and the two zone dimensions within a policy. A union of earlier rules can cover a later rule. Evidence lists only entries that actually claim part of the later match. Mixed-action coverage is flagged under Shadowed rule. The relationship field distinguishes broader later exceptions (Generalized) from other conflicting overlaps (Correlated). Match redundancy does not establish that logging, inspection or other effects are interchangeable. No device changes are made.

Critical marks any-to-any allows across all protocols within a scope. High includes conflicting shadowed rules, unrestricted services and selected sensitive TCP ports from any source. Medium includes broad address matches and overlap concerns. Low marks explicit logging gaps. These priorities are heuristics for manual review.

Only supported policy records are evaluated. Check record counts against the original export. Unsupported sections and non-policy settings may be ignored. An incomplete review can produce false positives or miss issues. Verify implicit defaults, interface bindings, zone reachability, NAT, schedules, object definitions, inspection profiles, device management settings and business requirements separately. An any source does not establish internet exposure. A missing explicit deny may be covered by device defaults.

## Tests

Run `node test.cjs` for core regression tests. To include Firefox tests, set PLAYWRIGHT_CORE to the path of an installed playwright-core package with its matching Firefox binary available.

## References

[NIST firewall policy guidance](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-41r1.pdf) · [FortiGate firewall policies](https://docs.fortinet.com/document/fortigate/7.6.3/administration-guide/656084/firewall-policy) · [Cisco ASA ACL reference](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/A-H/asa-command-ref-A-H/aa-ac-commands.html) · [PAN-OS security policy order](https://docs.paloaltonetworks.com/ngfw/help/11-2/policies/policies-security/security-policy-overview)

## Accuracy and device evidence

Open [combined.csv](accuracy/combined.csv). Record 3 must identify both earlier /25 records, while record 4 is redundant. The [nested FortiGate example](accuracy/nested-fortigate.txt) also exercises TCP and UDP groups, object lines, an excluded address range and the Device checks tab. JSON preserves rule evidence and device assessments. Rule CSV includes coverage relationships, provenance and confidence. Print includes device controls.

**Modeled** indicates evidence within the supported ordered IPv4 projection. **Provisional** means skipped policy records may affect conclusions. Neither implies live reachability. Configured access findings describe the configured match, even if earlier rules exclude part of it. CLI coverage lists line numbers outside policy parsing, including sections independently evaluated by device checks. This is not complete device coverage. XML scope is restricted to a selected security rulebase. No external DNS or directory queries run. Sanitize exports before importing. Policy labels, names and network information are retained in saved reports.

PolicyLens FortiOS 7.4 local baseline v1 requires a recognized 7.4.x config-version header in a single-VDOM policy export. It evaluates explicit timeout, strong-crypto, NTP, primary syslog, management protocol and SNMP community settings, and records when manual validation of custom NTP endpoints is needed. The 15-minute timeout is a local threshold. Unsupported versions, missing evidence and unmodeled defaults are marked Unable to Determine. These are local checks, not a CIS assessment. References include [Fortinet idle timeout](https://docs.fortinet.com/document/fortigate/7.4.2/administration-guide/215451/setting-the-idle-timeout-time), [NTP](https://docs.fortinet.com/document/fortigate/7.4.2/cli-reference/112620) and [syslog](https://docs.fortinet.com/document/fortigate/7.4.2/cli-reference/414620/config-log-syslogd-setting).

Run **node accuracy/sets.cjs** to compare 200 seeded synthetic rule lists over a small exhaustively enumerated TCP/UDP packet universe. The independent reference uses direct field comparisons. It checks first-match decisions, effective blockers and precision/recall for four relationships. It does not validate vendor parsing or device parity. Run **node accuracy/check.cjs** with Firefox and PLAYWRIGHT_CORE for browser imports.
