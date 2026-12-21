# Incident Response Report: [Case Name, e.g., A Rap Beef]

> **Disclaimer & Spoiler Notice:** This report documents a fictional training investigation from KC7 Cyber. It contains full solutions and KQL queries—attempt the case first if you want to avoid spoilers. All indicators outside code blocks are defanged for safety.

| Field | Details |
|---|---|
| **Incident ID** | KC7-[Case-Shortname]-001 |
| **Date Documented** | YYYY-MM-DD |
| **Analyst** | [Your Name / Handle] |
| **Severity** | [Low / Medium / High / Critical] — *[1-line justification, e.g., unauthorized account takeover + data exposure]* |
| **Status** | Closed — Training Investigation (Simulated) |
| **Tools & Data** | Azure Data Explorer (KQL), KC7 Log Dataset |
| **Frameworks** | NIST SP 800-61 Rev. 3 (CSF 2.0), MITRE ATT&CK v20.1 |

---

## 1. Executive Summary
*(3–5 sentences in plain English. No KQL, no jargon.)*
On [Date], suspicious activity targeting [Victim Organization] was identified via [initial alert/tip]. Investigation across [email/web/endpoint] logs confirmed that a threat actor [brief summary of what they did] resulting in [impact—e.g., stolen credentials / leaked file / disrupted service]. The attacker operated between [Start UTC] and [End UTC] using [high-level method]. Immediate containment steps and long-term hardening recommendations are detailed in Section 7.

---

## 2. Scope & Data Sources
- **Objective:** Identify the initial access vector, scope affected accounts/hosts, reconstruct the attack timeline, and extract actionable IOCs.
- **Timeframe Investigated:** `YYYY-MM-DD HH:MM UTC` to `YYYY-MM-DD HH:MM UTC`
- **Log Tables Reviewed:**
  - `TableName1` — *(e.g., outbound/inbound email logs)*
  - `TableName2` — *(e.g., web proxy/browsing logs)*
  - `TableName3` — *(e.g., endpoint process/file events)*

---

## 3. Attack Timeline (UTC)

| Timestamp (UTC) | Phase / Tactic | Observed Event | Evidence Source |
|---|---|---|---|
| YYYY-MM-DD HH:MM | Initial Access | Example: Phishing email sent from `sender[@]example[.]com` to victim | `Email` table |
| YYYY-MM-DD HH:MM | Execution | Example: Victim clicked malicious link `hxxps://example[.]com/login` | `OutboundNetworkEvents` |
| YYYY-MM-DD HH:MM | Impact / Exfil | Example: Summarize final objective achieved | `TableName` |

---

## 4. Technical Investigation & KQL Queries
*(Repeat this 3-part block for every major pivot in your investigation.)*

### Pivot 1: [Descriptive Title, e.g., Tracing Initial Phishing Delivery]
- **Hypothesis / Question:** What was I looking for, and why?
- **Query Used:**
```kql
// Paste your EXACT raw KQL query here (do NOT defang inside code blocks)
Email
| where recipient has "user@company.example"
| project timestamp, sender, recipient, subject, link
| order by timestamp asc
```
- **Finding:** State the exact row/fact returned, what stood out, and which artifact you pivoted on next (e.g., sender domain, IP address, hostname, or file hash).
- **Evidence Screenshot:**
  ![Brief description of screenshot](assets/01-pivot-description.png)

### Pivot 2: [Next Step in the Attack Chain]
- **Hypothesis / Question:** ...
- **Query Used:**
```kql
// Raw KQL query
```
- **Finding:** ...

---

## 5. Indicators of Compromise (Defanged)
*(Do NOT make URLs, domains, IPs, or emails clickable. Use RFC/fictional values or defang everything.)*

| Indicator Type | Defanged Value | Context / Role | Confidence |
|---|---|---|---|
| Email Address | `attacker[@]example[.]com` | Phishing sender | High |
| Domain / URL | `hxxps://evil-login[.]example/reset` | Credential-harvesting lure | High |
| IP Address | `198[.]51[.]100[.]12` | External attacker infrastructure | High |
| File Hash (SHA-256) | `[hash if applicable]` | Malicious payload | High |

---

## 6. MITRE ATT&CK Mapping
*(Verify exact IDs and names at attack.mitre.org before filling in.)*

| Tactic | Technique Name | Technique ID | Observed Evidence in Case |
|---|---|---|---|
| [e.g., Initial Access] | [Exact Name from ATT&CK] | [TXXXX] | [Brief evidence link to Pivot #] |

---

## 7. Recommendations & Lessons Learned
*(Structure using practical defensive layers aligned to NIST CSF 2.0.)*

### Immediate Containment (Respond)
- Reset credentials and revoke active sessions for affected accounts (`user1`, `user2`).
- Block identified sender addresses, IPs, and domains at email and firewall gateways.

### Long-Term Hardening (Protect / Identify)
- Enforce MFA / review password-reset security controls to close the root cause.
- Implement targeted user awareness around [specific lure used in this case].

### Detection Opportunities (Detect)
- Convert a key investigation query into a scheduled Microsoft Sentinel / SIEM alert rule:
```kql
// Optional: Paste a cleaned-up detection version of your best KQL query
```
