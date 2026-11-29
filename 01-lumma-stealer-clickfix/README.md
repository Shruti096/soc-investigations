# SOC338: Lumma Stealer via ClickFix Phishing

> Simulated case from the LetsDefend SOC platform. Written as a lab exercise, not a real incident.

## Summary
A phishing email titled "Upgrade your system to Windows 11 Pro for FREE"
was delivered to dylan@letsdefend.io from update@windows-update[.]site.
The email imitated a Microsoft page and told the user to press Win+R,
paste a command, and press Enter, which is the ClickFix technique used
to deliver Lumma Stealer. About 13 hours after delivery, the proxy log
shows Dylan's host connecting to 132.232.40.201 (the same IP that sent
the email) over HTTPS and receiving HTTP 200 OK. The alert was classified
as a **True Positive** and the host was contained. Whether data was
actually stolen could not be confirmed from the available evidence
and needs further review.

**Verdict:** True Positive | **Severity:** Critical | **Type:** Data Leakage

## Alert Details
| Field | Value |
|---|---|
| Rule | SOC338 - Lumma Stealer - DLL Side-Loading via Click Fix Phishing |
| Alert time | 2025-03-13 09:44 (+03:00) |
| Victim user | dylan@letsdefend.io |
| Victim host | Dylan (172.16.17.216, Windows 10) |
| Mail server | 172.16.20.3 |
| Sender | update@windows-update[.]site |
| Sender IP | 132.232.40.201 |
| Email subject | Upgrade your system to Windows 11 Pro for FREE |
| Email action | Allowed (delivered) |
| Trigger reason | Redirected site contains a ClickFix-type script for Lumma Stealer distribution |

## MITRE ATT&CK Mapping
| Tactic | Technique | ID | Link to this case |
|---|---|---|---|
| Initial Access | Phishing: Spearphishing Link | T1566.002 | Email with a link to windows-update[.]site |
| Execution | User Execution: Malicious Link | T1204.001 | User was lured to open the link |
| Execution | User Execution: Malicious Copy and Paste | T1204.004 | Email told the user to press Win+R, paste with Ctrl+V, and press Enter (screenshot 02) |
| Execution | Command and Scripting Interpreter: PowerShell | T1059.001 | Script run through the Win+R dialog (from alert mapping) |
| Defense Evasion | Obfuscated Files or Information | T1027 | From alert mapping |
| Persistence / Defense Evasion | Hijack Execution Flow: DLL Side-Loading | T1574.002 | Stealer loading method named in the rule |
| Command and Control | Ingress Tool Transfer | T1105 | Payload download, from alert mapping |

## Timeline
| Time | Event | Source |
|---|---|---|
| 2025-03-13 09:44 (+03:00) | SOC338 alert triggered | SIEM alert |
| 2025-03-13 12:14:00 | Phishing email dated and marked "Allowed" | Email Security (screenshot 01) |
| 2025-03-13 12:14:32 | Mail server 172.16.20.3 received the email from 132.232.40.201 on port 25 | Exchange log (screenshot 03) |
| 2025-03-14 01:56:08 | Host 172.16.17.216 connected to 132.232.40.201 on port 443, HTTP 200 OK | Proxy log (screenshots 04, 05) |
| Not recorded | Host contained | Endpoint Security (screenshot 06) |

Note: the alert time is earlier than the email delivery time. The platform's timestamps are inconsistent here (possibly a timezone offset in the simulation), so I list the times as shown without adjusting them.


## Evidence
Screenshots are in this folder, numbered 01 to 07.

