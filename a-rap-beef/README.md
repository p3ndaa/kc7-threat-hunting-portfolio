# Incident Response Report: A Rap Beef

> **Disclaimer & Spoiler Notice:** This report documents a fictional training investigation from KC7 Cyber. It contains full solutions and KQL queries—attempt the case first if you want to avoid spoilers. All indicators outside code blocks are defanged for safety.

| Field | Details |
|---|---|
| **Incident ID** | KC7-ARapBeef-001 |
| **Date Documented** | 2026-12-22 |
| **Analyst** | Syahir / P3ndaa |
| **Severity** | **High** — Unauthorized takeover of a high-profile artist's corporate email account, simulated third-party social media compromise, and mailbox searches culminating in an archive download request (`DwakesDirtySecrets.zip`). |
| **Status** | Closed — Training Investigation (Simulated) |
| **Tools & Data** | Azure Data Explorer (KQL), KC7 Log Dataset |
| **Frameworks** | NIST SP 800-61 Rev. 3 (CSF 2.0), MITRE ATT&CK v20.1 |

<br>

---

## 1. Executive Summary

Following an escalating public feud between OWL Records artist Dwake and rival artist Present (Dollar Currency Records), SOC analysts investigated suspicious activity linked to external IP `18[.]66[.]52[.]227`. Between April 7 and April 30, 2024, the operator performed website reconnaissance against OWL Records, abused the password-reset workflow using personal details exposed in Dwake's public lyrics, and operated a parallel phishing campaign targeting ten label employees via `betterlyrics4u[.]com`. On April 15, Dwake clicked a ghostwriting lure marked `CLEAN` by email filtering; one hour later, `18[.]66[.]52[.]227` logged directly into his corporate mailbox, searched for sensitive material on April 16, and requested a download of `DwakesDirtySecrets.zip` from his Drafts folder on April 30. Immediate containment requires credential resets, session revocation, blocking identified infrastructure, and replacing knowledge-based security questions with phishing-resistant MFA.

<br>

---

## 2. Scope & Data Sources

* **Objective:** Reconstruct how external actor `18[.]66[.]52[.]227` gained access to Dwake's corporate email account, scope the associated phishing campaign across OWL Records, establish an evidence-backed UTC timeline, and extract defanged IOCs and defensive recommendations.

* **Timeframe Investigated:** `2024-04-07 07:50:13 UTC` (earliest `PassiveDns` resolution) to `2024-04-30 14:23:02 UTC` (final mailbox archive download request). Active intrusion log windows span `2024-04-10T00:00:00 UTC` to `2024-05-01T00:00:00 UTC`.

* **Log Tables Reviewed:**
  * `Employees` — Organizational directory mapping names, roles, email addresses, and domains.
  * `InboundNetworkEvents` — Incoming HTTP requests hitting `owl-records[.]com` (public pages, password-reset endpoints, webmail searches, and file downloads).
  * `PassiveDns` — Historical IP-to-domain resolution records.
  * `Email` — Email delivery logs containing sender, reply-to, recipient, subject, link, and security filter verdict (`CLEAN` / `BLOCKED`).
  * `OutboundNetworkEvents` — Outbound web traffic from internal OWL Records endpoints (`10[.]10[.]0[.]5`).
  * `AuthenticationEvents` — Sign-in telemetry for `MAIL-SERVER01`.

* **Limitations & Attribution Note:**
  * *Log vs. Scenario Distinction:* KC7 scenario narrative supplies the initial password-reset takeover and the Instagram account compromise; raw logs show HTTP `200` requests and mailbox login without a password-change audit event, credential POST capture, byte-transfer volume confirmation for `DwakesDirtySecrets.zip`, or an independent Instagram audit log.
  * *Identifier Discrepancy:* Password-reset URLs reference `username=dwaubrey` alongside `email=dwake_audrey[@]owl-records[.]com`, whereas `AuthenticationEvents` and webmail URLs record `dwaudrey`. Both identifiers are preserved verbatim where observed.
  * *Attribution:* While the feud context points toward rival Present (Dollar Currency Records), network telemetry ties activity to `18[.]66[.]52[.]227` and `betterlyrics4u[.]com` without proving individual attribution.

<br>

---

## 3. Attack Timeline (UTC)

| Timestamp (UTC) | Phase / Tactic | Observed Event | Evidence Source |
|---|---|---|---|
| `2024-04-07 07:50:13` – `2024-04-09 07:50:13` | Resource Development | External IP `18[.]66[.]52[.]227` resolves to domain `betterlyrics4u[.]com` across multiple DNS records. | `PassiveDns` |
| `2024-04-10` – `2024-04-11` *(earliest noted: `2024-04-10 11:56:47`)* | Reconnaissance | `18[.]66[.]52[.]227` browses `owl-records[.]com` public pages (artist profile, email contacts, booking info, press releases, legal contact). | `InboundNetworkEvents` |
| `2024-04-10` – `2024-04-11` | Initial Access / Recovery Abuse | `18[.]66[.]52[.]227` requests a password reset for `dwaubrey` (`dwake_audrey[@]owl-records[.]com`) and submits security-question answers `Washington` (mother's maiden name) and `Fluffy` (first pet's name), details previously exposed in Dwake's lyrics. | `InboundNetworkEvents` |
| *(Scenario-supplied; no exact log timestamp)* | Impact (External Social Media) | Following scenario-reported email takeover, Dwake's Instagram (`sprite_papi`) password is reset and an embarrassing clown image/caption is posted. | Scenario evidence (Instagram screenshot) |
| *(Prior to `2024-04-15 12:03:12`; timestamp not in screenshot)* | Initial Access (Phishing) | `ghostwritersanonymous[@]protonmail[.]com` and `wemakebeatz[@]gmail[.]com` send 13 emails containing `betterlyrics4u[.]com` links targeting 10 OWL Records employees (`Rapper` / `Lead Rapper` roles). Several bypass filtering with verdict `CLEAN`, including a ghostwriting lure to Dwake. | `Email`, `Employees` |
| `2024-04-15 12:03:12` | Execution | Dwake's endpoint (`10[.]10[.]0[.]5`, Chrome 86 User-Agent) sends an HTTP `GET` request to `hxxp://betterlyrics4u[.]com/share/online/published/enter`, opening a spoofed OWL Records login page (`Login to speak with GHOST WRITER`). | `OutboundNetworkEvents`, webpage capture |
| `2024-04-15 13:03:12` | Initial Access / Valid Accounts | Exactly 1 hour after the click, `18[.]66[.]52[.]227` (anomalous legacy IE6 User-Agent) records a `Successful Login` as `dwaudrey` on `MAIL-SERVER01`. | `AuthenticationEvents` |
| `2024-04-16 09:49:32` – `09:50:27` | Collection | `18[.]66[.]52[.]227` queries `dwaudrey`'s webmail with HTTP `200` searches including `scandal`, `confidential`, `leak`, and `secret` (10 total matching rows in the April 12–May 1 query). | `InboundNetworkEvents` |
| `2024-04-30 14:23:02` | Collection / Exfiltration Attempt | `18[.]66[.]52[.]227` issues an HTTP `GET` (`200`) requesting download of `DwakesDirtySecrets.zip` from `dwaudrey`'s `Drafts` folder. *(Bytes transferred not logged.)* | `InboundNetworkEvents` |

<br>

---

## 4. Technical Investigation & KQL Queries

### Baseline Exploration: Environment Orientation

**Hypothesis / Question:** Identify the structure of the employee directory, company domains, and executive roles before pivoting into incident logs.

**Query Used:**

```kql
Employees
| take 10

Employees
| summarize count() by company_domain

Employees
| where role == "CEO"
```

**Finding:** Confirmed OWL Records employee schema (`email_addr`, `role`, `company_domain`) and established baseline fields used later to scope phishing recipients.

<br>

---

### Pivot 1: External Reconnaissance & Security-Question Abuse (`18[.]66[.]52[.]227`)

**Hypothesis / Question:** What pages and endpoints on `owl-records[.]com` did suspect IP `18[.]66[.]52[.]227` access during April 10–11, 2024, and did it submit answers leaked in Dwake's diss-track lyrics?

**Query Used:**

```kql
InboundNetworkEvents
| where timestamp between (datetime("2024-04-10T00:00:00") .. datetime("2024-04-11T00:00:00"))
| where src_ip has "18.66.52.227"
| project url

InboundNetworkEvents
| where timestamp between (datetime("2024-04-10T00:00:00") .. datetime("2024-04-11T00:00:00"))
| where url has_any ("washington", "fluffy")
| where src_ip has "18.66.52.227"
```

**Finding:** The actor enumerated seven public URLs (`/artists/Dwake/`, `/artists/email_contacts/`, `/artists/booking_info/`, `/events/OWLRecords_concerts_2024/`, `/marketing/artist_profiles/`, `/marketing/press_releases/`, and `/legal/contact_us/`), initiated password resets targeting `username=dwaubrey` and `email=dwake_audrey[@]owl-records[.]com`, and submitted `answer_1=Washington` (mother's maiden name) and `answer_2=Fluffy` (first pet's name). Per scenario narrative, this enabled initial email takeover and subsequent reset/defacement of Dwake's Instagram account (`sprite_papi`).

#### Evidence Screenshots

*Figure 1 — `InboundNetworkEvents` showing OWL Records public website reconnaissance:*

![InboundNetworkEvents showing OWL Records public website reconnaissance](assets/01-recon-owl-records-urls.png)

<br>

*Figure 2 — `InboundNetworkEvents` showing password-reset requests for `dwaubrey`:*

![InboundNetworkEvents showing password-reset requests for dwaubrey](assets/02-password-reset-requests.png)

<br>

*Figure 3 — `InboundNetworkEvents` showing security-question answers `Washington` and `Fluffy`:*

![InboundNetworkEvents showing security-question answers Washington and Fluffy](assets/03-security-question-answers.png)

<br>

*Figure 4 — Defaced Instagram post on `sprite_papi` (`dwake`) account:*

![Defaced Instagram post on sprite_papi (dwake) account](assets/04-dwake-instagram-defacement.png)

<br>

---

### Pivot 2: Infrastructure Resolution & Related Threat Context (`PassiveDns`)

**Hypothesis / Question:** Does suspect IP `18[.]66[.]52[.]227` resolve to any domains that could be used for phishing or staging infrastructure?

**Query Used:**

```kql
PassiveDns
| where ip == "18.66.52.227"
```

**Finding:** Historical DNS records between `2024-04-07 07:50:13 UTC` and `2024-04-09 07:50:13 UTC` map `18[.]66[.]52[.]227` to **`betterlyrics4u[.]com`**. Separately, a BreachForums post by `Notorious S.M.A.L.L` (joined Sep 2022, 1 post/thread) claimed to hold scandalous data on rival artist Present and demanded \$10 million in Bitcoin within 30 days—tracked as contextual threat intelligence rather than confirmed attribution for the OWL Records intrusion.

#### Evidence Screenshots

*Figure 5 — `PassiveDns` resolving `18[.]66[.]52[.]227` to `betterlyrics4u[.]com`:*

![PassiveDns resolving 18.66.52.227 to betterlyrics4u.com](assets/06-passive-dns-betterlyrics4u.png)

<br>

*Figure 6 — BreachForums extortion thread by `Notorious S.M.A.L.L` targeting Present (contextual intel):*

![BreachForums extortion thread by Notorious S.M.A.L.L targeting Present](assets/05-breachforums-notorious-small.png)

<br>

---

### Pivot 3: Scoping the `betterlyrics4u[.]com` Phishing Campaign

**Hypothesis / Question:** Following warnings of phishing retaliation, were emails containing `betterlyrics4u[.]com` delivered to OWL Records employees, who was targeted, and did filtering block them?

**Query Used:**

```kql
Email
| take 10

Email
| where link has "betterlyrics4u.com"
| where recipient has "audrey"

let _targets = Email
| where link has "betterlyrics4u.com"
| distinct recipient;
Employees
| where email_addr in (_targets)
```

**Finding:** Searching `Email` for `betterlyrics4u[.]com` returned **13 records** targeting **10 OWL Records employees**—concentrated on `Rapper` and `Lead Rapper` roles. Senders used `ghostwritersanonymous[@]protonmail[.]com` and `wemakebeatz[@]gmail[.]com`. While forwarded messages to `jay_knight[@]owl-records[.]com` were marked `BLOCKED`, multiple messages (including those to `ice_blake`, `nikki_lane`, `lil_zee`, and Dwake's `[EXTERNAL] RE: Need a ghostwriter for your next hit?` lure signed `GhostWriter`) passed with verdict `CLEAN`.

#### Evidence Screenshots

*Figure 7 — `Email` table query returning 13 records containing `betterlyrics4u[.]com` links:*

![Email table query returning 13 records containing betterlyrics4u.com links](assets/07-email-phishing-campaign-results.png)

<br>

*Figure 8 — Phishing email lure sent to Dwake signed `GhostWriter`:*

![Phishing email lure sent to Dwake signed GhostWriter](assets/08-dwake-phishing-email-lure.png)

<br>

---

### Pivot 4: Confirming Victim Click & Credential-Harvesting Page

**Hypothesis / Question:** Did Dwake's workstation (`10[.]10[.]0[.]5`) navigate to the phishing link contained in the `GhostWriter` email?

**Query Used:**

```kql
OutboundNetworkEvents
| where url == "[http://betterlyrics4u.com/share/online/published/enter](http://betterlyrics4u.com/share/online/published/enter)"
| where src_ip == "10.10.0.5"
```

**Finding:** Confirmed 1 matching record at `2024-04-15 12:03:12 UTC`: internal host `10[.]10[.]0[.]5` issued a `GET` request to `hxxp://betterlyrics4u[.]com/share/online/published/enter` using Chrome `86.0.4240.183` (Windows 10 x64). The destination presented a spoofed `OWL Records Employee Login` form featuring a submit button reading `"Login to speak with GHOST WRITER"`. No POST credential-submission record appears in the provided logs, so credential capture is inferred alongside the earlier account-recovery takeover.

#### Evidence Screenshots

*Figure 9 — `OutboundNetworkEvents` showing `10[.]10[.]0[.]5` visiting the phishing URL:*

![OutboundNetworkEvents showing 10.10.0.5 visiting the phishing URL](assets/09-outbound-phishing-click.png)

<br>

*Figure 10 — Spoofed OWL Records login page hosted at `betterlyrics4u[.]com`:*

![Spoofed OWL Records login page hosted at betterlyrics4u.com](assets/10-phishing-landing-page.png)

<br>

---

### Pivot 5: Validating Unauthorized Mailbox Login

**Hypothesis / Question:** Did the operator IP (`18[.]66[.]52[.]227`) authenticate into Dwake's account (`dwaudrey`) after the phishing visit?

**Query Used:**

```kql
AuthenticationEvents
| where username == "dwaudrey"
| where src_ip == "18.66.52.227"
```

**Finding:** Confirmed 1 record at `2024-04-15 13:03:12 UTC`—exactly **60 minutes** after Dwake's click. IP `18[.]66[.]52[.]227` achieved `Successful Login` as `dwaudrey` on `MAIL-SERVER01` using an anomalous legacy User-Agent (`Mozilla/5.0 (compatible; MSIE 6.0; Windows NT 6.2; Trident/5.0)`).

#### Evidence Screenshot

*Figure 11 — `AuthenticationEvents` showing `Successful Login` by `18[.]66[.]52[.]227` as `dwaudrey`:*

![AuthenticationEvents showing Successful Login by 18.66.52.227 as dwaudrey](assets/11-auth-successful-login.png)

<br>

---

### Pivot 6: Post-Compromise Mailbox Searches & Archive Download Request

**Hypothesis / Question:** What actions did `18[.]66[.]52[.]227` perform inside `dwaudrey`'s mailbox after gaining authenticated access?

**Query Used:**

```kql
InboundNetworkEvents
| where timestamp between (datetime("2024-04-12T00:00:00") .. datetime("2024-05-01T00:00:00"))
| where url has "dwaudrey"
| where src_ip has "18.66.52.227"
```

**Finding:** Returned **10 records**, all bearing the same IE6 User-Agent (`MSIE 6.0; Windows NT 6.2; Trident/5.0`) and returning HTTP `200`:

* On `2024-04-16` (`09:49:32` – `09:50:27 UTC`), the actor searched `dwaudrey`'s webmail for `scandal`, `confidential`, `leak`, and `secret` (plus additional queries visible in the full 10-row dataset).
* On `2024-04-30 14:23:02 UTC`, the actor issued a `GET` request targeting `Drafts` with `download=true&output=DwakesDirtySecrets.zip` (`hxxps://owl-records[.]com/mail/readmail?user=dwaudrey%40owl-records[.]com&mailbox_folder=Drafts&download=true&output=DwakesDirtySecrets.zip`). Logs confirm the HTTP `200` request, not the archive contents or transferred byte volume.

#### Evidence Screenshots

*Figure 12 — `InboundNetworkEvents` showing mailbox searches for `scandal`, `confidential`, `leak`, and `secret`:*

![InboundNetworkEvents showing mailbox searches for scandal, confidential, leak, and secret](assets/12-mailbox-keyword-searches.png)

<br>

*Figure 13 — `InboundNetworkEvents` showing download request for `DwakesDirtySecrets.zip`:*

![InboundNetworkEvents showing download request for DwakesDirtySecrets.zip](assets/13-dwakes-dirty-secrets-zip.png)

<br>

---

## 5. Indicators of Compromise (Defanged)

| Indicator Type | Defanged Value | Context / Role | Confidence |
|---|---|---|---|
| IPv4 Address | `18[.]66[.]52[.]227` | Threat actor source IP (recon, password-reset abuse, `MAIL-SERVER01` login, webmail collection, PassiveDNS pivot) | High |
| Domain | `betterlyrics4u[.]com` | Adversary-controlled phishing domain resolved to `18[.]66[.]52[.]227` | High |
| URL (Clicked) | `hxxp://betterlyrics4u[.]com/share/online/published/enter` | Credential-harvesting lure visited by `10[.]10[.]0[.]5` on `2024-04-15 12:03:12 UTC` | High |
| URL (Email Campaign) | `hxxps://betterlyrics4u[.]com/search/published/public/signin` | Phishing link sent to `ice_blake` and `nikki_lane` (`CLEAN` verdict) | High |
| URL (Email Campaign) | `hxxps://betterlyrics4u[.]com/modules/files/login[.]html` | Phishing link forwarded to `jay_knight` (`BLOCKED` verdict) | High |
| URL (Email Campaign) | `hxxps://betterlyrics4u[.]com/share/files/auth` | Phishing link sent to `lil_zee` (`CLEAN` verdict) | High |
| Email Address | `ghostwritersanonymous[@]protonmail[.]com` | Phishing sender (`GhostWriter` persona) | High |
| Email Address | `wemakebeatz[@]gmail[.]com` | Secondary phishing sender | High |
| User-Agent | `Mozilla/5.0 (compatible; MSIE 6.0; Windows NT 6.2; Trident/5.0)` | Anomalous/legacy User-Agent used by `18[.]66[.]52[.]227` across auth and webmail logs | Medium |
| File / Archive Name | `DwakesDirtySecrets.zip` | Requested archive output from `dwaudrey` `Drafts` folder (HTTP `200`, `2024-04-30 14:23:02 UTC`) | High |
| Threat Actor Handle | `Notorious S.M.A.L.L` | BreachForums poster claiming \$10M Bitcoin extortion on Present *(contextual intel only)* | Low (for attribution) |

*Internal/Victim References (for scoping only, not malicious IOCs):* `10[.]10[.]0[.]5` (Dwake's endpoint), `dwaudrey` / `dwaubrey` (`dwake_audrey[@]owl-records[.]com`), `MAIL-SERVER01`.

<br>

---

## 6. MITRE ATT&CK Mapping

> *Note: Techniques marked `(verify ID)` should be confirmed against MITRE ATT&CK v20.1 at `attack.mitre.org` prior to finalizing.*

| Tactic                                         | Technique Name                                      | Technique ID          | Observed Evidence in Case                                                                                        |
| ---------------------------------------------- | --------------------------------------------------- | --------------------- | ---------------------------------------------------------------------------------------------------------------- |
| Reconnaissance                                 | Gather Victim Identity Information: Email Addresses | `T1589` / `T1589.002` | Collected Dwake's contact info/identity details from OWL Records site *(Pivot 1)*.                               |
| Reconnaissance                                 | Search Victim-Owned Websites                        | `T1594`               | `18[.]66[.]52[.]227` enumerated 7 public `owl-records[.]com` pages *(Pivot 1)*.                                  |
| Initial Access                                 | Spearphishing Link                                  | `T1566.002`           | 13 emails with `betterlyrics4u[.]com` links sent to 10 rappers/employees *(Pivot 3)*.                            |
| Credential Access                              | Password-Reset / Recovery Abuse                     | *T1110*               | Actor entered *known* public answers (`Washington`, `Fluffy`) from lyrics rather than brute-forcing *(Pivot 1)*. |
| Persistence / Defense Evasion / Initial Access | Valid Accounts                                      | `T1078`               | Successful login to `MAIL-SERVER01` as `dwaudrey` from `18[.]66[.]52[.]227` *(Pivot 5)*.                         |
| Collection                                     | Email Collection: Remote Email Collection           | `T1114.002`           | Webmail keyword searches (`scandal`, `confidential`, `leak`, `secret`) and `Drafts` archive request *(Pivot 6)*. |

<br>

---

## 7. Recommendations & Lessons Learned

### Immediate Containment (Respond)

* **Reset credentials & revoke sessions:** Force password resets and invalidate all active tokens/cookies for `dwaudrey`, any of the 10 targeted `Email` recipients who opened/clicked links, and Dwake's external Instagram account (`sprite_papi`).
* **Block attacker infrastructure:** Add `18[.]66[.]52[.]227`, `betterlyrics4u[.]com`, `ghostwritersanonymous[@]protonmail[.]com`, and `wemakebeatz[@]gmail[.]com` to firewall, web proxy, and email gateway blocklists.
* **Retroactive mail purge:** Quarantine and remove all 13 identified phishing emails from user mailboxes, especially those delivered with a `CLEAN` verdict.
* **Scope verification:** Audit outbound byte counts and web server logs around `2024-04-30 14:23:02 UTC` to confirm whether `DwakesDirtySecrets.zip` was successfully transferred, and reconcile `dwaubrey` vs. `dwaudrey` account records.

<br>

### Long-Term Hardening (Protect / Identify)

* **Eliminate knowledge-based security questions:** Replace mother's maiden name / first pet's name recovery flows with phishing-resistant MFA (FIDO2/passkeys or authenticator apps) and verified out-of-band resets.
* **Upgrade endpoint browsers:** Dwake's host (`10[.]10[.]0[.]5`) ran `Chrome 86` (outdated); enforce automated patching and browser currency policies.
* **Tighten email gateway rules & sandboxing:** Investigate why `ghostwritersanonymous[@]protonmail[.]com` emails containing plain `http://` links to a newly observed domain received `CLEAN` verdicts while forwarded variants were `BLOCKED`.
* **Enable full telemetry:** Log HTTP POST/submission indicators safely (without storing plaintext passwords), password-change audit events, and response byte counts (`bytes_out`) on webmail downloads so future hunts distinguish *requests* from *confirmed exfiltration*.
* **Public figure / artist OPSEC:** Run targeted phishing and OSINT awareness coaching for high-visibility artists covering how lyrics, interviews, and social posts leak account-recovery answers.

<br>

### Detection Opportunities (Detect)

Convert the anomalous-login and mailbox-download pivots into scheduled Microsoft Sentinel / Azure Data Explorer detection rules:

```kql
// Detection 1: Suspicious webmail access using legacy/spoofed IE6 User-Agent
AuthenticationEvents
| where result == "Successful Login"
| where user_agent has_any ("MSIE 6.0", "Trident/5.0")
| project timestamp, username, hostname, src_ip, user_agent
| order by timestamp desc

// Detection 2: Webmail Drafts download or sensitive-keyword search burst
InboundNetworkEvents
| where url has_any ("query=scandal", "query=confidential", "query=leak", "query=secret", "download=true")
|
