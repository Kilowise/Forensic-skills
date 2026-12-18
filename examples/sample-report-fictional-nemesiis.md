# SAMPLE – Forensic Investigation Report (fictional NemesIIS case)

2026-12-18 · Kilowise

> **FICTIONAL EXAMPLE.** This report shows the output format of the forensic-report-writer skill. The organisation, people, hosts, records and events are invented. IP addresses use documentation ranges (RFC 5737). Public vulnerability facts (CVE dates, behaviours) come from vendor reporting.

**PRIVILEGED & CONFIDENTIAL – Prepared at the request of legal counsel for the purpose of providing legal advice**

## 1. Document control

| Field | Value |
| --- | --- |
| Case ID | HAH-2026-001 |
| Report version / status | v0.9 DRAFT for counsel review |
| Prepared by | J. Rivera (DFIR analyst), assisted by an AI agent using the forensic-report-writer skill |
| Prepared for | Harbourview Allied Health Pty Ltd (fictional), via external legal counsel |
| Report date (UTC) | 2026-12-18T09:00:00Z |
| Evidence cut-off (UTC) | 2026-12-17T23:59:59Z |
| Distribution | Counsel; CEO; Privacy Officer. Not for onward distribution. |
| Vulnerabilities assessed | CVE-2026-142748 (NemesIIS), CVE-2026-105519 (IIS Forms-auth bypass), CVE-2026-145705 (IIS2Bleed) |

## 2. Executive summary

The patient portal server HAH-WEB01 was compromised through CVE-2026-142748 (NemesIIS) on 2026-12-09, and a set of about 500 patient contact records was highly likely taken. The server was isolated 2 days 5 hours after the first malicious activity, then patched, cleaned and returned to service.

| Question | Answer | Confidence |
| --- | --- | --- |
| Was the system compromised? | Yes, via CVE-2026-142748 (NemesIIS). No evidence that CVE-2026-105519 or CVE-2026-145705 was exploited. | Confirmed |
| How? | An unauthenticated request exploited the unpatched .NET Framework and ran attacker code as the portal’s IIS application pool. | Confirmed |
| When? | First malicious activity 2026-12-09T19:02:11Z. Detected 2026-12-11T23:15:00Z. Isolated 2026-12-12T00:02:00Z. | Confirmed |
| What was accessed? | The portal’s configuration secrets (database connection string, ASP.NET machine key) and the Patients database table. | Highly likely (secrets); Confirmed (table queried) |
| Was data taken? | A 500-row extract (names, dates of birth, phone numbers, email addresses, Medicare numbers) was archived and downloaded by the attacker. The archive was deleted and could not be recovered, so exactly which 500 patients is not known. | Highly likely |
| Is it contained? | Yes. Host patched and rebooted, webshell removed, machine key and database password rotated, no further attacker activity seen to the evidence cut-off. | Confirmed |

**Most important gaps**

- The downloaded archive was deleted. Which 500 patients it held cannot be determined.
- SQL Server auditing was off, so database queries beyond those logged on the web server cannot be ruled out.
- No memory was captured before the reboot.

**Outstanding actions**

- Counsel to assess notification obligations using Sections 9 to 11.
- Rotate the remaining secrets listed in Section 13 (SMTP account, referral-system API key).
- Enable SQL Server auditing and central log retention of 90 days or more.

## 3. Scope, engagement and methodology

The investigation answered five questions for HAH-WEB01: was it vulnerable, was it attacked, was it compromised, what was accessed or taken, and is it contained.

- **Engaged:** 2026-12-12T00:30:00Z by external counsel, after a Microsoft Defender alert on 2026-12-11T23:15:00Z.
- **Period examined:** 2026-12-01T00:00:00Z to 2026-12-17T23:59:59Z. IIS logs on the host reach back to 2026-11-14, which allowed earlier activity to be ruled out.
- **In scope:** HAH-WEB01. Network logs and SQL Server logs for HAH-SQL01 as they relate to HAH-WEB01.
- **Out of scope:** forensic examination of HAH-SQL01 itself, other servers, and user workstations.
- **Collection:** a VM snapshot (disk only) at 2026-12-12T00:41:00Z, before any change. The read-only `Invoke-IISDec2026Triage.ps1` v2.1.0 ran at 2026-12-12T00:52:10Z. Microsoft Defender XDR alert and hunt exports. Firewall and SQL Server error logs supplied by the IT provider. Each item was hashed with SHA-256 on collection (Appendix A).
- **Analysis:** IIS W3C and HTTPERR logs, Sysmon and Security event logs, PowerShell script-block logs, NTFS USN journal, file system review, Defender alerts.
- **Time standard:** all times are UTC (ISO 8601). IIS logs record UTC natively. Event logs were exported in UTC. The host clock was 2 seconds ahead of a trusted source when checked, which is within tolerance and not corrected.

**Confidence scale used in this report**

| Term | Meaning |
| --- | --- |
| Confirmed | Directly observed in primary evidence |
| Highly likely | Two or more independent artifacts agree, and no credible alternative explanation exists |
| Likely | Evidence points this way, but an alternative explanation remains |
| Possible | The attacker had the capability and opportunity, but no artifact shows it happened |
| Unlikely | Complete, relevant evidence was available and shows nothing |
| No evidence found | Searched and nothing found, but coverage was incomplete |
| Not determined | Could not be assessed |

## 4. Systems and data in scope

| Host | Role | OS / software | Internet-facing | Service identity | Data reachable |
| --- | --- | --- | --- | --- | --- |
| HAH-WEB01 | Patient portal “PatientConnect” (classic ASP.NET Web Forms, Forms authentication) | Windows Server 2019, IIS 10, .NET Framework 4.8 (System.Web.dll 4.8.4795.0, unpatched) | Yes, HTTPS 443 with HTTP/2 enabled (default) | IIS AppPool\\PatientPortal (virtual account, not an administrator) | Web root including Uploads folder (3,214 referral PDFs); web.config secrets; SQL login `portal_app` |
| HAH-SQL01 | SQL Server 2019, database `PatientConnect` | Windows Server 2019 | No | `portal_app` has db\_datareader and db\_datawriter on `PatientConnect` | Patients table, 41,812 rows: name, date of birth, address, phone, email, Medicare number, referral reason, clinical notes |

## 5. Root cause

The compromise was caused by CVE-2026-142748 (NemesIIS), an unauthenticated remote code execution flaw in ASP.NET runtime compilation. It was exploitable because the 2026-12-08 .NET Framework update (KB5137289) had not been installed. \[E-002\] \[E-004\]

Contributing factors:

- **Patch not installed until four days after release.** Monthly patching was scheduled for 2026-12-15. \[E-014\]
- **Exploitable configuration.** The portal’s web.config set no `httpRuntime targetFramework` and did not disable legacy path handling, which matches Microsoft’s “potentially exploitable” criteria. \[E-004\]
- **Secrets stored in clear text.** The SQL connection string and machine key in web.config were not encrypted. \[E-004\]
- **No edge filtering.** No WAF sat in front of the portal.

Per-CVE assessment:

| CVE | Vulnerable at the time? | Attacked? | Compromised? |
| --- | --- | --- | --- |
| CVE-2026-142748 (NemesIIS) | Yes \[E-002\] | Yes, 14 exploit requests from 2 IPs \[E-003\] | Confirmed \[E-005\] \[E-006\] |
| CVE-2026-105519 (Forms-auth bypass) | Yes: Forms auth with config rules on /Staff/, OOB update missing \[E-002\] \[E-004\] | No evidence found. No bypass candidates or anonymous 200s on protected paths \[E-003\] | No evidence found |
| CVE-2026-145705 (IIS2Bleed) | Yes: HTTP/2 enabled, December CU missing \[E-002\] | No evidence found. No short-name probe followed by 206 responses \[E-003\] | No evidence found. This flaw leaves few traces, so the machine key was rotated regardless. |

## 6. Attack narrative

1. **Exploitation.** At 2026-12-09T19:02:11Z, 203.0.113.45 sent a NemesIIS request to the portal. It used the WinSxS `aspnet_webadmin` carrier path, the `/(X(A))/` cookieless token and injected VB code. IIS returned HTTP 500. \[E-003\] **Confirmed.**
2. **Code execution.** One second later, `w3wp.exe` (PatientPortal pool) started `vbc.exe` and compiled `App_Web_k3j2x9qz.dll`. Then `cmd.exe /c whoami > C:\Windows\TEMP\o_a8f3k2.txt` ran. \[E-005\] \[E-006\] \[E-007\] **Confirmed.**
3. **Reconnaissance.** Between 19:02:41Z and 19:03:20Z the attacker ran `ipconfig`, `net user`, `netstat -ano` and `tasklist` through the same channel. \[E-005\] **Confirmed.**
4. **Secret harvesting.** At 19:05:33Z the attacker ran `findstr /s /i "machineKey connectionString" C:\inetpub\wwwroot\*.config`. The output file was later deleted, but web.config holds both values. \[E-005\] \[E-010\] **Highly likely** that both secrets were read.
5. **Persistence.** At 19:11:08Z the webshell `C:\inetpub\wwwroot\aspnet_client\_vti_4c1e9a.aspx` was written by `w3wp.exe`. \[E-008\] \[E-010\] **Confirmed.**
6. **Database access.** On 2026-12-10, from 198.51.100.23 through the webshell, PowerShell queried `PatientConnect` using the harvested `portal_app` credentials. At 02:49:02Z it ran a row count. At 02:53:40Z it ran `SELECT TOP 500 FirstName, LastName, DOB, Phone, Email, MedicareNo FROM Patients` and exported the result to `C:\Windows\Temp\p.csv`. \[E-009\] \[E-010\] **Confirmed.**
7. **Staging and exfiltration.** At 02:55:12Z `p.csv` was compressed into `C:\inetpub\wwwroot\aspnet_client\u.zip`. At 02:56:05Z 198.51.100.23 downloaded `/aspnet_client/u.zip` (HTTP 200, 184,233 bytes). At 02:57:02Z both files were deleted. \[E-003\] \[E-009\] \[E-010\] **Highly likely.**
8. **Detection.** At 2026-12-11T23:15:00Z Microsoft Defender raised “Possible IIS web shell” on `_vti_4c1e9a.aspx`. \[E-011\] **Confirmed.**
9. **No further activity.** There were no attacker requests after 2026-12-10T03:04:51Z and no lateral movement in Sysmon network events. \[E-003\] \[E-005\] **No evidence found.**

## 7. Timeline (UTC)

| Time (UTC) | Source | Event | Evidence | Confidence |
| --- | --- | --- | --- | --- |
| 2026-12-08 | External context | Microsoft releases the .NET fix for CVE-2026-142748 | Public advisory | n/a |
| 2026-12-09 | External context | Full write-up and PoC public; CISA KEV listing; mass exploitation begins | Public advisory | n/a |
| 2026-12-09T19:02:11Z | IIS log | First NemesIIS exploit request from 203.0.113.45 (HTTP 500) | E-003 | Confirmed |
| 2026-12-09T19:02:12Z | Sysmon 1 | `w3wp.exe` spawns `vbc.exe` | E-005 | Confirmed |
| 2026-12-09T19:02:13Z | File system | `App_Web_k3j2x9qz.dll` created | E-006 | Confirmed |
| 2026-12-09T19:02:14Z | Sysmon 1 | `cmd.exe /c whoami > ...\o_a8f3k2.txt` | E-005, E-007 | Confirmed |
| 2026-12-09T19:02:41Z–19:03:20Z | Sysmon 1 | Recon: ipconfig, net user, netstat -ano, tasklist | E-005 | Confirmed |
| 2026-12-09T19:05:33Z | Sysmon 1 | `findstr` for machineKey and connectionString in web root configs | E-005 | Confirmed |
| 2026-12-09T19:11:08Z | Sysmon 11, USN | Webshell `_vti_4c1e9a.aspx` created | E-008, E-010 | Confirmed |
| 2026-12-10T02:47:19Z | IIS log | First webshell POST from 198.51.100.23 | E-003 | Confirmed |
| 2026-12-10T02:49:02Z | PowerShell 4104 | Row count on Patients table | E-009 | Confirmed |
| 2026-12-10T02:53:40Z | PowerShell 4104, USN | 500-row SELECT exported to `p.csv` | E-009, E-010 | Confirmed |
| 2026-12-10T02:55:12Z | PowerShell 4104, USN | `u.zip` created in aspnet\_client | E-009, E-010 | Confirmed |
| 2026-12-10T02:56:05Z | IIS log | GET `/aspnet_client/u.zip` 200, 184,233 bytes to 198.51.100.23 | E-003 | Confirmed |
| 2026-12-10T02:57:02Z | USN | `u.zip` and `p.csv` deleted | E-010 | Confirmed |
| 2026-12-10T03:04:51Z | IIS log | Last attacker request | E-003 | Confirmed |
| 2026-12-11T23:15:00Z | Defender | Alert “Possible IIS web shell” | E-011 | Confirmed |
| 2026-12-12T00:02:00Z | Containment log | Host network-isolated through Defender | E-012 | Confirmed |
| 2026-12-12T04:41:27Z | System log 6005 | Reboot after KB5137289, KB5143582 and the December CU | E-013 | Confirmed |

## 8. Dwell time

| Measure | Start (UTC) | End (UTC) | Duration |
| --- | --- | --- | --- |
| To detection | 2026-12-09T19:02:11Z \[E-003\] | 2026-12-11T23:15:00Z \[E-011\] | 2 d 4 h 12 m 49 s |
| To containment | 2026-12-09T19:02:11Z \[E-003\] | 2026-12-12T00:02:00Z \[E-012\] | 2 d 4 h 59 m 49 s |
| Exposure window | 2026-12-08T00:00:00Z (patch release date; time not published) | 2026-12-12T04:41:27Z \[E-013\] | 4 d 4 h 41 m 27 s |

IIS logs from 2026-11-14 contain no exploit patterns before 2026-12-09T19:02:11Z \[E-003\], so earlier compromise through these CVEs is **Unlikely**.

## 9. Items accessed

The attacker ran commands as `IIS AppPool\PatientPortal` and, through the harvested SQL login, read from the `PatientConnect` database. No privilege escalation was observed. \[E-005\]

| Data store | Data categories | Approx. records | Accessed | Key evidence | Evidence not available |
| --- | --- | --- | --- | --- | --- |
| web.config (connection string, machine key) | Credentials and cryptographic keys | 2 secrets | Highly likely | `findstr` targeting both values \[E-005\]; values present in the file \[E-004\] | Search output (deleted); no file-read auditing (4663) |
| Patients table: 500-row extract | Name, date of birth, phone, email, Medicare number | 500 | Confirmed | SELECT and export in script-block log \[E-009\]; `p.csv` created \[E-010\] | Which 500 rows (no ORDER BY clause; file deleted) |
| Patients table: remaining rows and columns | As above, plus address, referral reason, clinical notes | 41,312 rows; all rows for unselected columns | Possible | Attacker held valid credentials with read access \[E-004\] | SQL Server audit was off; queries outside PowerShell logging are not visible |
| Uploads folder (referral PDFs) | Referral letters with health information | 3,214 files | Possible | Readable by the pool identity; no commands touched the folder \[E-005\] \[E-009\] | No file-read auditing |
| Other hosts / Active Directory | Unknown | n/a | No evidence found | Sysmon 3 shows only HAH-SQL01:1433 and attacker IPs \[E-005\] | HAH-SQL01 not forensically examined |

## 10. Items exfiltrated / likelihood of exfiltration

The 500-row extract was **highly likely** exfiltrated. The attacker exported it, compressed it into `u.zip` in a web-reachable folder, downloaded it, then deleted it.

| Data store | Exfiltrated | Reasoning |
| --- | --- | --- |
| 500-row Patients extract | Highly likely | Export, archive, a 184,233-byte download by the attacker IP, then deletion, all within 4 m 22 s \[E-003\] \[E-009\] \[E-010\]. The size fits 500 compressed rows of six fields. |
| web.config secrets | Likely | Searched for by the attacker \[E-005\]. Command output channels allow retrieval, but the retrieval itself was not logged. |
| Remaining Patients data | Unlikely through the web server; Not determined for other channels | All 41 attacker requests total 191,402 response bytes \[E-003\], too little for the full table. Firewall logs show no other outbound sessions from HAH-WEB01 to non-Microsoft hosts \[E-015\]. With the stolen SQL credentials, direct access to HAH-SQL01 from outside is blocked by the firewall \[E-015\], but SQL-side logs are not available. |
| Uploads folder | Unlikely | No requests for Uploads paths from attacker IPs, and response bytes are accounted for \[E-003\]. |

**Evidence available:** IIS logs with `sc-bytes` for the full period; firewall session logs, without byte counts, 2026-12-09 to 2026-12-12; Sysmon network events; PowerShell script-block logs.\
**Evidence not available:** packet capture, firewall byte counts, SQL Server audit logs, the deleted archive.

## 11. Personal information impact facts

Facts only, for counsel’s assessment. No legal conclusion is expressed.

- **Individuals affected (highly likely exfiltrated):** about 500 patients. Which patients is not determined. The query had no ORDER BY clause, so the rows were most likely the first 500 in the table’s storage order, but this cannot be confirmed.
- **Data fields in that set:** first name, last name, date of birth, phone, email, Medicare number. No clinical fields were in the query. \[E-009\]
- **Data at possible-access level:** all 41,812 patient records including address, referral reason and clinical notes, plus 3,214 referral PDFs.
- **Encryption at rest:** the database uses TDE, which does not protect data read through a valid SQL login. The extract was plaintext CSV inside a ZIP with no password. \[E-009\]
- **Jurisdiction:** the client reports all patients are Australian residents (client statement, E-016).
- **Credentials exposed:** SQL login `portal_app` (rotated 2026-12-12T06:25:00Z) and the ASP.NET machine key (rotated 2026-12-12T06:10:00Z). \[E-012\]
- **Attacker:** unattributed. The infrastructure and behaviour match automated mass-exploitation clusters seen publicly from 2026-12-09. No ransom note or extortion contact has been received (client statement, E-016).

## 12. Containment actions taken

| Time (UTC) | Action | Performed by | Result | Evidence |
| --- | --- | --- | --- | --- |
| 2026-12-12T00:02:00Z | Host network-isolated through Defender | IT provider (M. Chen) | Success | E-012 |
| 2026-12-12T00:41:00Z | VM disk snapshot taken (no memory) | IT provider (M. Chen) | Success | E-001 |
| 2026-12-12T00:52:10Z | Read-only triage script run | J. Rivera | Success, 63 findings | E-002 |
| 2026-12-12T02:15:00Z | Edge firewall blocks 203.0.113.45 and 198.51.100.23 | IT provider | Success | E-012 |
| 2026-12-12T03:40:00Z | Webshell copied to evidence and deleted; Temporary ASP.NET Files cleared | J. Rivera | Success | E-008, E-012 |
| 2026-12-12T04:20:00Z | Installed KB5137289 (.NET), KB5143582 (IIS OOB), KB5134640 (December CU) | IT provider | Success | E-013 |
| 2026-12-12T04:41:27Z | Full reboot | IT provider | Success | E-013 |
| 2026-12-12T06:10:00Z | New explicit machine key deployed | J. Rivera | Success; sign-in tested | E-012 |
| 2026-12-12T06:25:00Z | SQL login `portal_app` password rotated | DBA (S. Patel) | Success | E-012 |
| 2026-12-12T07:05:00Z | Remediation check script: all PASS except SMTP and API secrets (WARN) | J. Rivera | See Section 13 | E-014 |
| 2026-12-12T08:00:00Z | Isolation lifted; WAF rules applied in front of portal | IT provider | Success | E-012 |

## 13. Remediation

| Item | Status | Owner | Date (UTC) | Verification |
| --- | --- | --- | --- | --- |
| All three December updates installed and rebooted | Done | IT provider | 2026-12-12 | E-014 |
| Webshell removed; no other persistence found | Done | J. Rivera | 2026-12-12 | Triage re-run, E-014 |
| Machine key rotated (fingerprint changed from baseline) | Done | J. Rivera | 2026-12-12 | E-014 |
| SQL login password rotated | Done | S. Patel | 2026-12-12 | DBA confirmation, E-016 |
| SMTP account password and referral-system API key in web.config rotated | Outstanding | Client IT | Due 2026-12-20 | n/a |
| `targetFramework` set to 4.8; secrets moved to protected configuration | Outstanding | Portal vendor | Due 2027-01-15 | n/a |
| SQL Server auditing enabled for the PatientConnect database | Outstanding | S. Patel | Due 2026-12-22 | n/a |

## 14. Forensic gaps and limitations

| Gap | Impact on conclusions |
| --- | --- |
| `u.zip` and `p.csv` deleted; clusters overwritten | Which 500 patients were taken cannot be determined |
| SQL Server auditing not enabled | Other queries with the stolen login cannot be excluded; remaining Patients data rated Possible for access |
| No file-read auditing (4663) | Reads of web.config and Uploads cannot be proven or excluded directly |
| No memory capture before reboot | In-memory-only tooling cannot be excluded. Mitigated: no unexplained processes or connections were seen before the reboot. |
| Firewall logs lack byte counts | Volume of any non-web outbound transfer cannot be measured |
| IIS does not log request headers or protocol version | Header-based command channels and HTTP/2 range requests (CVE-2026-145705) are not visible |
| HAH-SQL01 not forensically examined | Out of scope by client decision (E-016) |

## 15. Indicators of compromise observed

| Type | Value (defanged) | First seen (UTC) | ATT&CK technique | Evidence |
| --- | --- | --- | --- | --- |
| IP | 203.0.113\[.\]45 | 2026-12-09T19:02:11Z | T1190 | E-003 |
| IP | 198.51.100\[.\]23 | 2026-12-10T02:47:19Z | T1505.003 | E-003 |
| File | `C:\inetpub\wwwroot\aspnet_client\_vti_4c1e9a.aspx` (SHA-256 in Appendix A) | 2026-12-09T19:11:08Z | T1505.003 | E-008 |
| File | `C:\Windows\TEMP\o_a8f3k2.txt` | 2026-12-09T19:02:14Z | T1059.003 | E-007 |
| File | `App_Web_k3j2x9qz.dll` | 2026-12-09T19:02:13Z | T1190 | E-006 |
| Command | `findstr /s /i "machineKey connectionString"` | 2026-12-09T19:05:33Z | T1552.001 | E-005 |
| File | `u.zip` in aspnet\_client (deleted) | 2026-12-10T02:55:12Z | T1560.001, T1041 | E-010 |

## 16. Recommendations

1. Patch internet-facing servers within 48 hours of a critical, exploited advisory, with an emergency change path.
2. Put a WAF in front of the portal permanently.
3. Encrypt web.config secrets and use least-privilege SQL logins, with read access limited to the columns the portal needs.
4. Enable SQL Server auditing and forward IIS, Sysmon and firewall logs to central storage for at least 90 days.
5. Enable byte counts on firewall session logs.
6. Capture memory before rebooting a compromised server in future incidents.

## 17. Disclaimers

- This report reflects the evidence available up to 2026-12-17T23:59:59Z. New evidence may change the findings.
- Findings carry confidence levels. “No evidence found” does not mean an event did not happen.
- This report is not legal advice and makes no finding on notification or other legal obligations. Those decisions rest with the client and its legal advisers.
- An AI agent assisted the analysis under a documented procedure, and J. Rivera reviewed every finding. Evidence IDs let each finding be checked independently.
- Vulnerability background comes from third-party public sources (Appendix D) and was not independently verified.
- The investigation was limited to the scope in Section 3.

## Appendix A. Evidence register

Hashes below are shortened and illustrative for this sample. A real report lists the full SHA-256 values.

| ID | Description | Source | Collected (UTC) | Original time zone | SHA-256 |
| --- | --- | --- | --- | --- | --- |
| E-001 | VM disk snapshot of HAH-WEB01 | Hypervisor | 2026-12-12T00:41:00Z | UTC | 4b1e…9a07 |
| E-002 | Triage output: summary.json, findings.csv, patch-install-times.csv | Invoke-IISDec2026Triage.ps1 v2.1.0 | 2026-12-12T01:06:44Z | UTC | 7c3d…11f2 |
| E-003 | IIS W3C and HTTPERR logs, 2026-11-14 to 2026-12-12, with iis-log-hits.csv and both CVE candidate files | HAH-WEB01 | 2026-12-12T01:06:44Z | UTC (IIS native) | e08a…3b5c |
| E-004 | web.config files and aspnet-mitigation-state.csv (secret values redacted in working copy) | HAH-WEB01 | 2026-12-12T01:06:44Z | UTC | 52f9…c8d1 |
| E-005 | Sysmon Operational log export | HAH-WEB01 | 2026-12-12T01:06:44Z | UTC | a91c…0e64 |
| E-006 | Temporary ASP.NET Files listing and App\_Web\_k3j2x9qz.dll | HAH-WEB01 | 2026-12-12T01:06:44Z | UTC (NTFS) | 3d77…f915 |
| E-007 | C:\\Windows\\TEMP\\o\_a8f3k2.txt | HAH-WEB01 | 2026-12-12T01:06:44Z | UTC (NTFS) | 8e02…4a3b |
| E-008 | Webshell \_vti\_4c1e9a.aspx | HAH-WEB01 | 2026-12-12T03:38:12Z | UTC (NTFS) | c5b4…27e0 |
| E-009 | PowerShell Operational log (4104) | HAH-WEB01 | 2026-12-12T01:06:44Z | UTC | 19fa…d6c2 |
| E-010 | NTFS $UsnJrnl and $MFT parsed timeline | E-001 snapshot | 2026-12-13T02:10:00Z | UTC (NTFS) | 6ad0…b871 |
| E-011 | Defender alert export “Possible IIS web shell” | Defender XDR portal | 2026-12-12T00:35:00Z | UTC | f2e1…90ab |
| E-012 | Containment log (containment-log.csv) | Analyst / IT provider | 2026-12-12T08:15:00Z | UTC | 0b6e…5f43 |
| E-013 | System event log export (6005, 19, 1074) | HAH-WEB01 | 2026-12-12T05:02:00Z | UTC | 9c48…a2d7 |
| E-014 | Remediation check output and triage re-run | Test-IISDec2026Remediation.ps1 | 2026-12-12T07:05:00Z | UTC | d317…c06e |
| E-015 | Edge firewall session logs, 2026-12-09 to 2026-12-12 | IT provider | 2026-12-12T09:30:00Z | Converted from AEST (UTC+10) | 2f8b…71d4 |
| E-016 | Client statements (CEO, Privacy Officer, DBA), meeting notes | Interview | 2026-12-13T00:00:00Z | n/a | 5e90…3c1a |

## Appendix B. Chain of custody

Each item was copied to an encrypted evidence drive (serial ED-7731) on collection and hashed. Transfers: drive to the analyst’s forensic workstation on 2026-12-12T09:45:00Z by J. Rivera. No other transfers. The custody log is held with the evidence.

## Appendix C. Query and script output

Raw script output (findings.csv, iis-log-hits.csv, events-of-interest.csv) and Defender hunt exports are held in the evidence set under their evidence IDs. They are available to counsel on request.

## Appendix D. Public references

- [Microsoft Security blog, 2026-12-11: Critical ASP.NET and IIS vulnerabilities](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)
- [Unit 42: NemesIIS](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/)
- [Tenable: NemesIIS FAQ](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework)
- [Huntress: Exploitation of NemesIIS](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)

## Appendix E. Glossary

| Term | Meaning |
| --- | --- |
| Dwell time | Time between the attacker’s first malicious action and its detection or containment |
| Exfiltration | Data moved out of the organisation’s control by an unauthorised party |
| Machine key | ASP.NET secret that signs and encrypts session and form data. Whoever holds it can forge them. |
| Webshell | A web page planted by an attacker that runs commands on the server |
| UTC | Coordinated Universal Time. Brisbane time is UTC+10. |
