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

## Investigation

### 1. Email analysis
A phishing email titled "Upgrade your system to Windows 11 Pro for FREE" was sent to dylan@letsdefend.io from update@windows-update[.]site. It looked like a Microsoft page and was linked to a fake Windows update site. The email contains the instructions that tells the user to press Win+R, then Ctrl+V, then Enter
(screenshot 02). This is the ClickFix technique: Normally the page puts a malicious command in the clipboard and the user runs it without knowing. If the user followed these steps, Lumma Stealer could be installed and the data on the device would be at risk.

### 2. Was the email delivered?
Yes. The Exchange log shows the mail server received the email on 2025-03-13 at 12:14:32, and it was "Allowed" by Email security (screenshots 01, 03).
On 2025-03-14 at 01:56:08, the proxy log shows Dylan's host (172.16.17.216) connected to 132.232.40.201 on port 443 and got HTTP 200 OK (screenshots 04, 05). This is the same IP that sent the email. It shows the connection worked, but not what was on the page.

### 3. URL reputation
I checked https://windows-update[.]site/ on VirusTotal in November 2026.
15 of 93 vendors flagged it as malicious, malware or phishing (screenshot 07). This is a re-check made after the original case, because the platform's threat intel data for 2025 was not available.

### 4. Did the user interact with it?
The host connected to the sender's IP and got 200 OK, so the user most likely opened the link, but I have no log that proves a data leak. The proxy log shows the host connected to the sender's IP and got 200 OK, which was enough reason to contain the device and investigate further.

### 5. Why this is a True Positive
- The domain is a lookalike of Windows Update and the email used a "free upgrade" lure to get user to click
- The email contained ClickFix instructions
- The email was delivered to the user
- The host connected to the sender's IP and got 200 OK
- The domain is flagged by multiple security vendors
Together, these show a real threat that reached the user, so it needed
action even though stolen data is not confirmed.

### Limitations
- Threat intel data for 2025 was not available in the platform
- No endpoint evidence (process list, terminal history) showing the
  command was executed
- No evidence of data leaving the host
- Next steps: check process and browser history, review outbound traffic
  after 01:56:08, reset Dylan's passwords

## Indicators of Compromise (IOCs)

| Type | Value | Source |
|---|---|---|
| Domain | windows-update[.]site | Email sender, VirusTotal (screenshots 01, 07) |
| URL | hxxps://windows-update[.]site/ | VirusTotal (screenshot 07) |
| Email address | update@windows-update[.]site | Email header (screenshot 01) |
| IP address | 132.232.40.201 | Sender IP and proxy log destination (screenshots 01, 04) |
| Email subject | Upgrade your system to Windows 11 Pro for FREE | Email header (screenshot 01) |

Affected assets (not IOCs): host Dylan (172.16.17.216), user dylan@letsdefend.io

## Response

**Actions taken**
- Host Dylan was contained (screenshot 06)
- The phishing email was deleted from the mailbox

**Recommended next steps (not done in the simulation)**
- Block windows-update[.]site and 132.232.40.201 at the proxy and firewall
- Reset Dylan's passwords and revoke active sessions
- Check the host for the stealer and for persistence before reconnecting it
- Search other mailboxes for the same sender and subject

## Detection Ideas

- Alert on email from newly registered or lookalike "windows-update" style domains
- Alert when a user's host connects to the same IP that sent a recent phishing email
- Alert on PowerShell or mshta launched shortly after the Run dialog is used

## Evidence
Screenshots are in this folder, numbered 01 to 07.

