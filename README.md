# PolicyLens firewall policy review

Open **index.html** in a modern browser. The dashboard starts with sample data. Select **Import rules**, choose a UTF-8 file or paste text, and select **Analyze rules**. The source line shows the current input. If an import fails, the previous review stays on screen.

Select a row to read the evidence and recommendations. Search by name, address, policy, port or finding. Severity filters use each rule's highest priority. The order and overlap count can include rules also counted under High or Critical. Expand **Configuration checks and coverage** for skipped records, missing explicit catch-all denies and unknown logging settings. **Export JSON** saves the full review including skipped-record warnings, regardless of filters.

Processing runs locally. Use sanitized policy sections without credentials. Reports include addresses and policy names. Treat them as sensitive. The app makes no device changes.

## Input formats

Use up to 5 MB and 5,000 records in evaluation order. The analyzer detects the format automatically.

- **CSV** follows [sample.csv](sample.csv). Required columns are source, destination, protocol, port and action. Optional columns are id, name, policy, from, to, enabled and logging. Use one IPv4 address, aligned CIDR network or any per address. Protocol accepts tcp, udp, icmp or any. Destination port accepts any or a TCP/UDP number or inclusive range such as 8000-8080. Action accepts allow or deny. Use yes or no for enabled and logging. Omitted enabled defaults to yes. Omitted logging is unknown. Use policy for independent lists, and from and to for zone names (default any).
- **FortiGate** accepts one standard indented config firewall policy section and optional config firewall address subnet entries from one VDOM. Use one source and destination interface, one address per side, always schedule and one service. ALL means any protocol. SSH, HTTP, HTTPS, RDP, FTP, TELNET and SMTP use conventional TCP ports. Verify service definitions. Groups, custom services and additional conditions can cause skipped records.
- **Cisco ASA** accepts access-list NAME extended permit/deny lines with ip, tcp, udp or icmp, IPv4 host, network with subnet mask, any or any4 and optional destination eq or range. Separate ACL names are independent. Input order controls evaluation even if line numbers are present. Object groups, source ports and time ranges are unsupported. Only access-list lines are considered.
- **Palo Alto PAN-OS** accepts one security rules section or a rules XML root with entry elements. Use single from, to, source, destination, application and service members. Application must be any. Services supported are any, service-http and service-https using standard ports. Use literal IPv4 addresses or any. Named objects, application-default, specific applications and multiple rulebases are unsupported.

## Interpreting the review

The model compares IPv4 rules in file order. A single earlier active rule covering an entire later match can cause shadowing, redundancy or duplication. Matching is based on policy, zones, addresses, protocol and destination ports. A duplicate match may still have different logging or inspection settings. Partial overlap identifies one earlier opposite action, excluding broad deny fallbacks. Multiple earlier rules jointly covering a later rule can go undetected. Disabled and fully covered rules do not receive broad-access checks.

Critical marks any-to-any allows across all protocols within a scope. High includes conflicting shadowed rules, unrestricted services and selected sensitive TCP ports from any source. Medium includes broad address matches and overlap concerns. Low marks explicit logging gaps. These priorities are heuristics for manual review.

Only supported policy records are evaluated. Check record counts against the original export. Unsupported sections and non-policy settings may be ignored. An incomplete review can produce false positives or miss issues. Verify implicit defaults, interface bindings, zone reachability, NAT, schedules, object definitions, inspection profiles, device management settings and business requirements separately. An any source does not establish internet exposure. A missing explicit deny may be covered by device defaults.

## Tests

Run `node test.cjs` for core regression tests. To include Firefox tests, set PLAYWRIGHT_CORE to the path of an installed playwright-core package with its matching Firefox binary available.

## References

[NIST firewall policy guidance](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-41r1.pdf) · [FortiGate firewall policies](https://docs.fortinet.com/document/fortigate/7.6.3/administration-guide/656084/firewall-policy) · [Cisco ASA ACL reference](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/A-H/asa-command-ref-A-H/aa-ac-commands.html) · [PAN-OS security policy order](https://docs.paloaltonetworks.com/ngfw/help/11-2/policies/policies-security/security-policy-overview)
