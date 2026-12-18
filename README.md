# Kilowise Forensic Analyst Skills

Investigation skills for AI agents (Claude and ChatGPT) that help a qualified analyst
work out whether a server was compromised by a specific vulnerability, contain it step
by step, and produce an evidence-based report a legal team can use for a privacy
assessment.

Each vulnerability set is sold separately. Shared skills (evidence handling, report
writing) come with every set.

## Available sets

### Microsoft IIS – December 2026 (MS-IIS-2026-12)

Covers three related vulnerabilities on Windows IIS / ASP.NET servers:

| CVE | Name | Impact |
|---|---|---|
| CVE-2026-142748 | NemesIIS | Unauthenticated remote code execution in ASP.NET (actively exploited) |
| CVE-2026-105519 | – | IIS Forms-authentication access bypass (actively exploited) |
| CVE-2026-145705 | IIS2Bleed | HTTP.sys memory disclosure that can leak machine keys |

What you get:

- **Compromise assessment skill.** Guided intake, then a read-only PowerShell triage
  script that checks patch and reboot state, scans IIS, HTTPERR and WAF logs for all
  three CVEs, correlates compilation and process telemetry, hunts webshells,
  persistence, worm and ransomware artifacts, matches IOC hashes, and fingerprints
  machine keys. It gives a verdict for each CVE with confidence levels.
- **Containment skill.** Step-by-step isolation, scoping, eradication, patching,
  machine-key and secret rotation, verification and monitoring. Every action is logged
  in UTC for the report. Includes a remediation-check script.
- **Defender XDR / Sentinel hunts** that follow Microsoft's published guidance.
- **Report writer (shared).** Root cause, attack narrative, UTC timeline, dwell time,
  items accessed, exfiltration likelihood, personal-information facts for counsel,
  forensic gaps, IOCs with ATT&CK mapping, and disclaimers. Every finding cites evidence.
- **Evidence handling (shared).** Order of volatility, hashing, chain of custody and
  time normalisation.

See a full [sample report](examples/sample-report-fictional-nemesiis.md) (fictional case).

**Get it:** [Buy on Polar](https://buy.polar.sh/polar_cl_J8RvTsaOXOXrwdHFjjBgfLHJrr0CIFO6ea5OO262Oyt)

### Microsoft Exchange OWA – 2026 (MS-EXCH-OWA-2026)

Covers the two exploited Outlook on the web zero-days in on-premises Exchange:

| CVE | Name | Impact |
|---|---|---|
| CVE-2026-145693 | – | OWA cross-site scripting from a crafted email: read and send mail as the user (actively exploited, no fix as of 2026-12-18) |
| CVE-2026-42897 | OWAReaper campaign | OWA cross-site scripting used for persistent mailbox access and mail theft (actively exploited) |

What you get:

- **Compromise assessment skill.** Two read-only PowerShell collectors: one for the
  Exchange servers (build and mitigation history, IE-mode users, OWA/EWS log hunts,
  lure emails, the "Default = Owner" folder backdoor, rules, forwarding, delegates,
  add-ins, audit logs, itemised sent and forwarded mail) and one for users' browsers
  (implant storage, poisoned offline cache, C2 traffic). Verdict per CVE and per mailbox.
- **Containment skill.** Mitigation, C2 blocking, mailbox and browser clean-up,
  credential and token rotation, patching and a read-only verification script, all
  logged in UTC.
- **Defender XDR / Sentinel hunts**, plus the shared **report writer** (items accessed
  and exfiltration likelihood per mailbox) and **evidence-handling** skills.

**Get it:** [Buy on Polar](https://buy.polar.sh/polar_cl_VNbeqZtWA6z9ruf8BSWjUm5kVMOKCpuNr5LWp3tdUcM)

## Install

Every skill is a folder with a `SKILL.md` (Agent Skills format), so the same files work
in Claude and ChatGPT. Upload each skill's zip in the Skills settings of your agent
(Claude: Settings → Capabilities → Skills; ChatGPT: Skills). For Claude Code, copy the
folders to `~/.claude/skills/`.

## Important

- Use only on systems you own or are authorised in writing to investigate.
- The skills help a qualified analyst. They are not legal advice and do not replace
  professional incident response. See [TERMS.md](TERMS.md).
- © 2026 Kilowise (ABN 11 501 233 997). Licensed, not sold: see [LICENSE.md](LICENSE.md).
  Contact: accounts@kilowise.com.au
