# PolicyLens accuracy checks

## Zone matrix and compliance example

From Rule management use Import as new profile to select segmentation-profile.json. Save and activate, then import segmentation.csv as a new audit. Use the Standard profile again for other samples.

- **Guest → Servers** should fail only at record 4 (TCP 3389). Record 1 blocks Guest HTTPS before the wildcard allow in record 3. Disabled record 5 cannot contribute.
- **Office → Servers** should pass the TCP 443 constraint with record 2.
- **Cleanup** at 90 days includes record 4 for its 120 days of zero hits and record 5 for disabled status.
- **Compliance** should identify explicit logging disabled on record 4 and a reachable fallback deny in record 6. These are configuration observations only.

Use New audit to load one extracted file at a time. All data is synthetic. Files are for offline analysis only. Do not apply them to a firewall.

## Built-in demo

Choose Explore sample or upload sample.csv. Expect 9 rules, 1 Critical, 4 High and 3 Order & overlap. These counts overlap. In order the highest severities are Medium, High, High, Clear, High, Medium, Info, Critical and High. Record 8 allows all traffic that reaches it and shadows record 9.

With a 90-day minimum, Rule usage → Zero hits should list records 2 and 5. Record 3 has only 30 days of data. For Changes select baseline.csv as the earlier snapshot. Expect record 2 modified, record 8 added and the default block shifted from 8 to 9.

## Three equivalent vendor extracts

Upload cisco-asa.txt, fortigate.txt and pan-os.xml separately. All three should analyze 6 records, skip 0, and show 0 Critical, 1 High and 2 Order & overlap.

| Record | Highest severity | Expected finding |
| --- | --- | --- |
| 1 | Clear | Office HTTPS allow |
| 2 | Medium | Duplicate match of record 1 |
| 3 | High | Shadowed rule because record 1 already allows this host |
| 4 | Medium | Any source |
| 5 | Info | Disabled rule |
| 6 | Clear | Fallback deny |

In Traffic test use TCP to 198.51.100.10. Choose LAB for ASA and Default for the others. For FortiGate and PAN-OS set From zone to lan and To zone to dmz. The fallback deny is zone-specific in these two extracts, so the global catch-all coverage note can differ from ASA.

| Source | Port | Expected first decision |
| --- | --- | --- |
| 192.0.2.7 | 443 | Allow by record 1 |
| 203.0.113.8 | 443 | Allow by record 4 |
| 192.0.2.7 | 80 | Deny by record 6 |

## Controls

- clean.csv should show 3 Clear records and no rule findings. Missing owner and insufficient usage data may still appear in Audit checks.
- incomplete.csv should show only record 3, with two skipped records and an incomplete review warning. Traffic testing should be unavailable. Record 1 has an invalid IP and record 2 has an invalid port.

The samples test specific scenarios. They cannot establish an overall detection rate or confirm actual firewall behavior. Compare representative sanitized exports against independent manual reviews before relying on results.

## Combined coverage

Upload combined.csv. The two /25 records fully shadow record 3 and make record 4 redundant. Neither earlier record is enough on its own.

Upload nested-fortigate.txt. Two rules jointly shadow the third. Check lan to dmz, destination 198.51.100.10. TCP 443 from 192.0.2.11 should match rule 2. TCP 8081 from that source has no explicit match. From 192.0.2.10, TCP 8081 and UDP 5353 match rule 1. TCP 5353 does not. Device checks show 2 Pass, 3 Fail, 8 Unable to Determine and 1 Not Applicable.
