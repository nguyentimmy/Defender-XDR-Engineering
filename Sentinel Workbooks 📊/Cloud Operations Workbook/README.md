# ☁️ Cloud Operations Workbook

Microsoft Sentinel workbook for cloud workload and control-plane security, separate from the **[📊 Security Operations Workbook](../Security%20Operations%20Workbook/README.md)**, which covers endpoints, identity, email and the SIEM itself.

> ⚠️ This workbook does not replace alert triage. Alerts and incidents should still be investigated for a deeper investigation.

---

## 🗺️ Dashboards

| Dashboard | Question it answers |
| --- | --- |
| ☸️ [**AKS Cluster Security**](AKS%20Dashboard/AKS%20Cluster%20Security.md) | *Who changed RBAC, touched secrets, deployed workloads or opened a shell in a pod?* |

---

## 🧭 Planned

| Dashboard | Would cover |
| --- | --- |
| 🟧 **AWS** | CloudTrail high-risk changes, GuardDuty findings, root and console activity |
| 🔷 **Azure Control Plane** | Azure Activity: role assignments, policy and diagnostic setting changes, resource deletions |
| 🗝️ **Key Vault & Secrets** | Secret access patterns, access policy changes, purge and soft-delete activity |
| 🛡️ **Defender for Cloud** | Container, storage and server alerts, secure score and recommendations |

Related cloud detection rules and hunts live in **MDXDR Detection Rules 🛡️ / Cloud Detection** and **MDXDR Threat Hunts 🔍 / Cloud Hunts**.
