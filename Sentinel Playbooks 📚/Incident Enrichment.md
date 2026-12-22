# 🏷️ Incident Enrichment Playbook

Adds a short comment to an incident with its alerts, hosts, accounts and IPs, each with a link to look it up. For a fuller version, use [Incident Report](Incident%20Report.md).

> ⚠️ **Note:** This playbook does not replace alert triage. Every incident should still be investigated by an analyst.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fnguyentimmy%2FDefender-XDR-Engineering%2Fmain%2FSentinel%2520Playbooks%2520%25F0%259F%2593%259A%2FDeploy%2FSOAR-Incident-Enrich.json)

---

## 📋 What it adds

| Section | Contents |
| --- | --- |
| 🚨 **Alerts** | Total and distinct counts, and up to 10 distinct names |
| 🖥️ **Hosts** | Name and operating system |
| 👤 **Accounts** | UPN, with an Entra profile link when the ID is known |
| 🌍 **IPs** | Links to AbuseIPDB and VirusTotal |

It then tags the incident `SOAR-Enriched`. Internal IPs get links too, which you can ignore.

---

## 🛠️ Setup

Follow **Setup** in the [folder README](README.md), with `SOAR-Incident-Enrich` as the name. It needs only **Microsoft Sentinel Responder**.

**🧷 Suggested automation rule:** when an incident is created, run **SOAR-Incident-Enrich**.

---

## 🧪 Testing

Run it on any incident with at least one host or IP. Expect one comment and the `SOAR-Enriched` tag.
