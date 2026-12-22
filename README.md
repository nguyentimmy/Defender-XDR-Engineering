# 🛡️ Microsoft Security Operations Engineering

Detection engineering, threat hunting, incident response and SIEM engineering content for **Microsoft Sentinel** and **Microsoft Defender XDR**: KQL detection rules, hunts, a deployable Security Operations workbook and SOAR playbooks, built to detect, investigate and respond to real-world attacks.

---

## 🎯 About

Everything a SOC needs around the Microsoft stack, in one place:

- **🚨 Detect:** high-fidelity analytics rules for identity, endpoint, cloud and AI-driven attacks
- **🔍 Hunt:** daily and cloud hunts for activity that's too noisy for an alert
- **🩹 Prioritize:** vulnerability exposure from Defender TVM and CISA KEV, with a Power BI report
- **🧭 Investigate:** risk-scored device, user, email and data exfil investigations
- **🩺 Operate:** EDR posture (AV, ASR, AIR, scan coverage, sensor health), SOC KPIs, SIEM health and cost
- **🤖 Respond:** Logic App playbooks that contain threats automatically

Everything is built and tested in an Azure homelab (Windows and Linux endpoints onboarded to Defender and Sentinel) against simulated attacker activity before being published.

---

## 🗂️ What's Inside

| Folder | Contents |
| --- | --- |
| 🛡️ [MDXDR Detection Rules](MDXDR%20Detection%20Rules%20🛡️/) | Analytics rules, one file per rule, with settings, tuning, response steps and lab tests |
| 🔍 [MDXDR Threat Hunts](MDXDR%20Threat%20Hunts%20🔍/) | Daily, cloud and threat intelligence hunts |
| 🩹 [MDXDR Vulnerability Management](MDXDR%20Vulnerability%20Management%20🩹/) | Defender TVM hunts (CISA KEV, exploitable, zero-day candidates, internet-facing) and a dark-themed Power BI report |
| 📊 [Sentinel Workbooks](Sentinel%20Workbooks%20📊/) | The Security Operations workbook (6 tabs, deployable JSON, standalone KQL) and the Cloud Security workbook (AKS) |
| 📚 [Sentinel Playbooks](Sentinel%20Playbooks%20📚/) | Deployable SOAR playbooks: incident reports, enrichment, device isolation and honeytoken containment |
| 🔁 [Sentinel As Code](Sentinel%20As%20Code%20🔁/) | Managing Sentinel content in GitHub: the [Detection as Code SOP](Sentinel%20As%20Code%20🔁/Detection%20as%20Code/) (reviewed PRs, automatic deployment through Sentinel Repositories) |

### 🚨 Detection Rules

| Set | Covers |
| --- | --- |
| **🤖 AI Detection** | LLM-driven offensive agents, offensive AI tooling, machine-speed discovery, scanning and sign-in spraying |
| **☁️ Cloud Detection** | Stolen AWS keys used at machine speed, instance roles used outside AWS, permission testing, CloudWatch secret searches, ARTEX task archives in S3 |
| **📁 Standard Detection** | Break-glass account use, DCSync, mass file encryption, MFA changes on admins, sensitive config downloads |

### 🔍 Threat Hunts

| Set | Covers |
| --- | --- |
| **📅 Daily Hunts** | EDR evasion, LOLBins, MFA spamming, suspicious user agents, headless browser MFA relay, web shells, remote access tools, IOC sign-ins and more |
| **☁️ Cloud Hunts** | AWS permission testing and Cognito abuse, Key Vault bulk reads, app token sprawl, scripted Graph bursts, Azure capability checks |
| **🧠 Threat Intelligence Hunts** | Hunts driven by current threat intelligence |

---

## ⚖️ Detection Rules vs Threat Hunts

Both are needed. They solve different problems.

| | 🚨 Detection Rules | 🔍 Threat Hunts |
| --- | --- | --- |
| **Fires as** | Scheduled alert | Workbook or hunting query |
| **Precision** | High: one match = act | Moderate: needs analyst context |
| **Purpose** | Catch known-bad patterns automatically | Find what no one has written a signature for yet |
| **Response** | Immediate, often automated | Review, tune and pivot |
| **Examples** | Break-glass account use, DCSync, stolen AWS keys | Suspicious user agents, LOLBin abuse, Key Vault bulk reads |

Hunts that stay quiet and accurate get promoted to detection rules.

---

## 📊 Security Operations Workbook

One workbook, six tabs, each with an About panel and quick links into the Defender portal:

| Tab | What it covers |
| --- | --- |
| **🖥️ Detection** | Alerts and incidents: volume, noise, owner queue and SLAs |
| **🛡️ EDR** | AV detections, AIR activity, scan coverage, stale signatures, EDR evasions, sensor health, onboarding gaps and ASR |
| **🔍 Incident Response** | Risk-scored device, user, email and data exfil investigations |
| **📊 KPI Metrics** | MTTA, MTTR, true/false positive rates and workload |
| **🎯 Threat Hunt** | Daily hunts and AI autonomous threat hunts |
| **📡 SIEM** | Ingestion and cost trends, retention and data lake savings, connector, agent and rule health |

- **🚀 Deployable:** one-click ARM deployment or import the JSON
- **🧾 Standalone KQL:** every panel's query, unparameterized, ready for Logs or Advanced Hunting

### ☁️ Cloud Security Workbook

Cloud workload and control-plane security, starting with **☸️ AKS Cluster Security**: risk-scored RBAC changes, secret and config writes, workload deployments and interactive pod access from AKS audit logs.

> ⚠️ Workbooks don't replace alert triage. Alerts and incidents should still be investigated; the workbooks support deeper investigation.

---

## 🤖 SOAR Playbooks

| Playbook | What it does |
| --- | --- |
| **📑 [Incident Report](Sentinel%20Playbooks%20📚/Incident%20Report.md)** | Comments a mini-report on the incident: summary, alerts, IOCs with reputation links, and entities |
| **🏷️ [Incident Enrichment](Sentinel%20Playbooks%20📚/Incident%20Enrichment.md)** | A shorter comment with alerts, hosts, accounts and IPs |
| **🖥️ [Isolate Device](Sentinel%20Playbooks%20📚/Isolate%20Device.md)** | Isolates the incident's hosts by hand or by tag, skipping protected assets |
| **🍯 [Honeytoken Isolation](Sentinel%20Playbooks%20📚/Honeytoken%20Isolation.md)** | Contains any device, account or IP that touches a decoy: collects evidence, isolates the device, disables real users and blocks external IPs |
| **➕ Coming** | Malicious sender blocking, session revocation, IOC block list management |

---

## 🛠️ Tools & Platforms

- Microsoft Sentinel and the Sentinel data lake
- Microsoft Defender XDR (Endpoint, Identity, Office 365, Cloud Apps)
- Microsoft Entra ID and AWS CloudTrail
- KQL (Kusto Query Language)
- Azure Logic Apps and Microsoft Graph API

---

## 📚 Standards & Conventions

- **🧪 Lab-validated:** queries are tested against simulated activity in the Azure homelab
- **🌐 Universal:** no organization-specific values; retention and similar settings are detected automatically
- **🎛️ Parameterized:** time range and device/user filters, with the time range setting noted on every panel
- **🔴 Severity scoring** based on confidence and impact
- **📜 Collapsible queries** so long KQL doesn't take over the page

---

## 📸 Examples

**🖥️ Detection Dashboard:** alerts by severity and tactic, top alert types, alerts over time, and the top commands, files and IOCs pulled from alerts.

![Detection Dashboard](images/detection-overview.png)

**🛡️ EDR Dashboard:** antivirus detections, EDR evasions, Defender health with tamper protection, and sensor coverage.

![EDR Dashboard](images/edr-dashboard.png)

---

## ⚠️ Disclaimer

All queries are provided as-is for educational and defensive purposes. Content is sanitized and contains no organization-specific information. Test in a non-production environment before deploying.

---

## 📫 Connect

Reach out on [LinkedIn](https://www.linkedin.com/in/nguyentimmy/) for questions, feedback or collaboration.
