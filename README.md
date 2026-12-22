# KC7 Threat-Hunting Portfolio

> **Disclaimer & Spoiler Notice:** Investigations in this repository are based on fictional training scenarios from **KC7 Cyber** (simulated datasets; no live/production enterprise data). Reports contain full KQL queries, timelines, and indicators—attempt cases first if you want to avoid spoilers. All indicators outside code blocks are defanged for safety.

Browser-based threat-hunting and incident response write-ups built using **Azure Data Explorer (ADX)** and **Kusto Query Language (KQL)**—the same query language used in Microsoft Sentinel and Azure Monitor. Reports follow **NIST SP 800-61 Rev. 3** (aligned with **NIST CSF 2.0**) and map observed activity to **MITRE ATT&CK**.

## Analyst
* **Name / Handle:** Syahir / P3ndaa
* **Focus:** Threat hunting, log pivoting (email, web, DNS, authentication), IOC defanging, detection engineering

## Completed Investigations

| Case | Difficulty | Primary Telemetry | Key Takeaways | Status | Report |
|---|---|---|---|---|---|
| **A Rap Beef** | Beginner | `Employees`, `InboundNetworkEvents`, `PassiveDns`, `Email`, `OutboundNetworkEvents`, `AuthenticationEvents` | OSINT/recovery abuse, phishing campaign scoping, anomalous login, webmail collection & archive request | Completed (Closed — Simulated) | [View Report](a-rap-beef/README.md) |
| *A Scandal in Valdoria* | Beginner | *TBD* | *Planned* | Planned | — |
| *AeroDrift Motors* | Advanced | *TBD* | *Planned* | Planned | — |

## Repository Layout

```text
kc7-threat-hunting-portfolio/
├── README.md
└── a-rap-beef/
    ├── README.md              # Formal Incident Response Report
    └── assets/                # Cropped ADX & evidence screenshots (01–13)
```

## Reporting Conventions
* **Two-audience structure:** Plain-English Executive Summary up top, followed by pivot-by-pivot KQL queries, findings, and evidence figures.
* **Defanging rule:** Indicators are kept **raw inside `kql` code blocks** (so queries remain copy-pasteable) and **defanged everywhere else** (`hxxps://`, `[.]`, `[@]`).
* **Evidence boundaries:** Explicitly separates recorded log telemetry from scenario-supplied narrative and unverified transfer/audit claims.
