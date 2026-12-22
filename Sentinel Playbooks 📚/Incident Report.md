# 📑 Incident Report Playbook

Posts one comment on the incident laid out like a short report, so an analyst can see who and what is involved, and check every indicator, without opening each alert.

> ⚠️ **Note:** This playbook does not replace alert triage. Every incident should still be investigated by an analyst.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fnguyentimmy%2FDefender-XDR-Engineering%2Fmain%2FSentinel%2520Playbooks%2520%25F0%259F%2593%259A%2FDeploy%2FSOAR-Incident-Report.json)

---

## 📋 What's in the report

| Section | Contents |
| --- | --- |
| 📋 **Summary** | Title, severity, status, owner, created time, products, tactics, alert and IOC counts, incident link |
| 🚨 **Alerts** | Up to 10 distinct alert names |
| 🌍 **External IPs** | Links to AbuseIPDB, VirusTotal, urlscan and Shodan |
| #️⃣ **File hashes** | Links to VirusTotal, Hybrid Analysis and MalwareBazaar |
| 🔗 **URLs** and 🌐 **Domains** | Defanged, with links to VirusTotal, urlscan and WHOIS |
| 🧩 **Entities** | Hosts, accounts (with an Entra link), processes, files, and internal IPs on one line |

It then tags the incident `SOAR-Report`.

- 🔗 **Links, not scores.** Nothing is looked up or submitted automatically, so no API keys are needed.
- ✂️ **Long lists are capped**, with "…and N more" for the main sections.
- 🏠 **Private, loopback and IPv6 addresses** are listed as internal, without links.

---

## 🛠️ Setup

Follow **Setup** in the [folder README](README.md), with `SOAR-Incident-Report` as the name. It needs only **Microsoft Sentinel Responder**.

**🧷 Suggested automation rule:** when an incident is created, run **SOAR-Incident-Report**. No conditions needed.

---

## 🧪 Testing

Run it on an incident with a mix of internal and external IPs. Expect one comment and the `SOAR-Report` tag. Running it twice adds a second comment.
