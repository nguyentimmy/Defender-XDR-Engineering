# ☸️ AKS Cluster Security

**Risk-scored detection dashboard for Azure Kubernetes Service control-plane activity.**

Surfaces high-risk cluster activity from the AKS audit logs: RBAC and privilege changes, secret and config changes, workload deployments, and interactive pod access. Each event is risk-scored, known admin source IPs are allowlisted, and results are ranked by severity.

> ⚠️ **Disclaimer:** This workbook does not replace alert triage. Alerts and incidents should still be investigated for a deeper investigation.

| Panel | Visualization | Shows |
|---|---|---|
| 📥 Audit Log Ingestion | Bar chart | Events per AKS audit table, to confirm both streams are arriving |
| 🛡️ RBAC & Privilege Changes | Grid | Role and binding changes, cluster-admin grants scored highest |
| 🔑 Secret & ConfigMap Changes | Grid | Writes to secrets and configmaps, system namespaces scored higher |
| 🥧 Secret & ConfigMap Severity | Pie chart | The same changes grouped by severity |
| 📦 Workload Changes | Grid | Deployments, DaemonSets, CronJobs and pods created or changed |
| 📊 Workload Changes by Resource | Bar chart | Workload changes per resource type |
| 🐚 Interactive Pod Access | Grid | exec, attach and port-forward into running pods |

---

## 🧰 Setup

- **Data:** in each cluster's **Diagnostic settings**, send **kube-audit** (`AKSAudit`) and **kube-audit-admin** (`AKSAuditAdmin`) to the Sentinel workspace, in **resource-specific** mode. `kube-audit-admin` has the write operations; only the full `kube-audit` stream captures exec and attach.
- **Admin allowlist:** create a Sentinel watchlist named `AKSAdminIPs` with the public IPs admins manage clusters from, in the `SearchKey` column. Each query also has a commented inline fallback.

### ⚖️ Risk scoring

Every panel adds **+2** when the change comes from a public IP that isn't in the admin allowlist. Scores cap at 10: 🔴 Critical 9+, 🟠 High 7–8, 🟡 Medium 5–6, ⚪ Low below 5.

---

## 📥 Audit Log Ingestion
Bar chart

Events per AKS audit table. If `AKSAudit` is missing, the Interactive Pod Access panel stays empty.

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (5 lines)</summary>

```kql
// Time range: TimeRange parameter
union withsource = Table AKSAudit, AKSAuditAdmin
| where TimeGenerated {TimeRange}
| summarize Events = count() by Table
| render barchart
```

</details>

---

## 🛡️ RBAC & Privilege Changes
Grid

Create, update, patch and delete on roles, cluster roles and their bindings: how a foothold becomes cluster ownership. Cluster-scoped changes (+2) and cluster-admin grants (+3) score highest; system and service accounts are filtered out.

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (31 lines)</summary>

```kql
// Time range: TimeRange parameter
let AdminIPs = toscalar(_GetWatchlist('AKSAdminIPs') | summarize make_set(SearchKey));
// let AdminIPs = dynamic([]);   // inline fallback if the watchlist isn't set up: known admin public IPs
AKSAuditAdmin
| where TimeGenerated {TimeRange}
| extend UserName  = tostring(User.username),
         Resource  = tostring(ObjectRef.resource),
         ObjName   = tostring(ObjectRef.name),
         Namespace = tostring(ObjectRef.namespace),
         Verb      = tostring(Verb),
         SourceIP  = tostring(parse_json(SourceIps)[0]),
         ReqStr    = tostring(RequestUri)
| where Resource in ("roles", "clusterroles", "rolebindings", "clusterrolebindings")
| where Verb in ("create", "update", "patch", "delete")
| where UserName != "aksService" and UserName !startswith "system:"
| extend IsClusterScope = Resource in ("clusterroles", "clusterrolebindings")
| extend GrantsAdmin    = ReqStr has "cluster-admin" or ObjName has "admin"
| extend SourcePrivate = ipv4_is_private(SourceIP)
| extend IsKnownAdmin  = SourceIP in (AdminIPs)
| extend RiskScore = 5
    + iff(IsClusterScope, 2, 0)
    + iff(GrantsAdmin, 3, 0)
    + iff(Verb == "delete", 1, 0)
    + iff(not(SourcePrivate) and not(IsKnownAdmin), 2, 0)
| extend RiskScore = min_of(RiskScore, 10)
| extend Severity = case(RiskScore >= 9, "🔴 Critical",
                         RiskScore >= 7, "🟠 High",
                         RiskScore >= 5, "🟡 Medium", "⚪ Low")
| project TimeGenerated, Severity, RiskScore, Signal = "🛡️ RBAC Change",
          UserName, Verb, Resource, Namespace, ObjName, SourceIP
| order by RiskScore desc, TimeGenerated desc
```

</details>

---

## 🔑 Secret & ConfigMap Changes
Grid

Writes to secrets and configmaps, the objects that hold credentials and application config. Flags credential tampering, planted secrets and config manipulation. Secrets (+2), create or delete (+2) and system namespaces (+2) score higher.

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (28 lines)</summary>

```kql
// Time range: TimeRange parameter
let AdminIPs = toscalar(_GetWatchlist('AKSAdminIPs') | summarize make_set(SearchKey));
// let AdminIPs = dynamic([]);   // inline fallback if the watchlist isn't set up: known admin public IPs
AKSAuditAdmin
| where TimeGenerated {TimeRange}
| extend UserName  = tostring(User.username),
         Resource  = tostring(ObjectRef.resource),
         ObjName   = tostring(ObjectRef.name),
         Namespace = tostring(ObjectRef.namespace),
         Verb      = tostring(Verb),
         SourceIP  = tostring(parse_json(SourceIps)[0])
| where Resource in ("secrets", "configmaps")
| where Verb in ("create", "update", "patch", "delete")
| where UserName != "aksService" and UserName !startswith "system:"
| extend SourcePrivate = ipv4_is_private(SourceIP)
| extend IsKnownAdmin  = SourceIP in (AdminIPs)
| extend RiskScore = 4
    + iff(Resource == "secrets", 2, 0)
    + iff(Verb in ("delete", "create"), 2, 0)
    + iff(Namespace in ("kube-system", "kube-public"), 2, 0)
    + iff(not(SourcePrivate) and not(IsKnownAdmin), 2, 0)
| extend RiskScore = min_of(RiskScore, 10)
| extend Severity = case(RiskScore >= 9, "🔴 Critical",
                         RiskScore >= 7, "🟠 High",
                         RiskScore >= 5, "🟡 Medium", "⚪ Low")
| project TimeGenerated, Severity, RiskScore, Signal = "🔑 Secret/Config Write",
          UserName, Verb, Resource, Namespace, ObjName, SourceIP
| order by RiskScore desc, TimeGenerated desc
```

</details>

## 🥧 Secret & ConfigMap Severity
Pie chart

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (27 lines)</summary>

```kql
// Time range: TimeRange parameter
let AdminIPs = toscalar(_GetWatchlist('AKSAdminIPs') | summarize make_set(SearchKey));
// let AdminIPs = dynamic([]);   // inline fallback if the watchlist isn't set up: known admin public IPs
AKSAuditAdmin
| where TimeGenerated {TimeRange}
| extend UserName  = tostring(User.username),
         Resource  = tostring(ObjectRef.resource),
         ObjName   = tostring(ObjectRef.name),
         Namespace = tostring(ObjectRef.namespace),
         Verb      = tostring(Verb),
         SourceIP  = tostring(parse_json(SourceIps)[0])
| where Resource in ("secrets", "configmaps")
| where Verb in ("create", "update", "patch", "delete")
| where UserName != "aksService" and UserName !startswith "system:"
| extend SourcePrivate = ipv4_is_private(SourceIP)
| extend IsKnownAdmin  = SourceIP in (AdminIPs)
| extend RiskScore = 4
    + iff(Resource == "secrets", 2, 0)
    + iff(Verb in ("delete", "create"), 2, 0)
    + iff(Namespace in ("kube-system", "kube-public"), 2, 0)
    + iff(not(SourcePrivate) and not(IsKnownAdmin), 2, 0)
| extend RiskScore = min_of(RiskScore, 10)
| extend Severity = case(RiskScore >= 9, "🔴 Critical",
                         RiskScore >= 7, "🟠 High",
                         RiskScore >= 5, "🟡 Medium", "⚪ Low")
| summarize Events = count() by Severity
| render piechart
```

</details>

---

## 📦 Workload Changes
Grid

Create, update, patch and delete on deployments, DaemonSets, StatefulSets, ReplicaSets, pods, CronJobs and jobs: how attackers run their code in a cluster. DaemonSets and CronJobs (persistence, +2) and anything in system namespaces (+3) score highest.

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (28 lines)</summary>

```kql
// Time range: TimeRange parameter
let AdminIPs = toscalar(_GetWatchlist('AKSAdminIPs') | summarize make_set(SearchKey));
// let AdminIPs = dynamic([]);   // inline fallback if the watchlist isn't set up: known admin public IPs
AKSAuditAdmin
| where TimeGenerated {TimeRange}
| extend UserName  = tostring(User.username),
         Resource  = tostring(ObjectRef.resource),
         ObjName   = tostring(ObjectRef.name),
         Namespace = tostring(ObjectRef.namespace),
         Verb      = tostring(Verb),
         SourceIP  = tostring(parse_json(SourceIps)[0])
| where Resource in ("deployments", "daemonsets", "statefulsets", "replicasets", "pods", "cronjobs", "jobs")
| where Verb in ("create", "update", "patch", "delete")
| where UserName != "aksService" and UserName !startswith "system:"
| extend SourcePrivate = ipv4_is_private(SourceIP)
| extend IsKnownAdmin  = SourceIP in (AdminIPs)
| extend RiskScore = 3
    + iff(Resource in ("daemonsets", "cronjobs"), 2, 0)
    + iff(Namespace in ("kube-system", "kube-public"), 3, 0)
    + iff(Verb == "create", 1, 0)
    + iff(not(SourcePrivate) and not(IsKnownAdmin), 2, 0)
| extend RiskScore = min_of(RiskScore, 10)
| extend Severity = case(RiskScore >= 9, "🔴 Critical",
                         RiskScore >= 7, "🟠 High",
                         RiskScore >= 5, "🟡 Medium", "⚪ Low")
| project TimeGenerated, Severity, RiskScore, Signal = "📦 Workload Change",
          UserName, Verb, Resource, Namespace, ObjName, SourceIP
| order by RiskScore desc, TimeGenerated desc
```

</details>

## 📊 Workload Changes by Resource
Bar chart

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (9 lines)</summary>

```kql
// Time range: TimeRange parameter
AKSAuditAdmin
| where TimeGenerated {TimeRange}
| extend Resource = tostring(ObjectRef.resource), Verb = tostring(Verb), UserName = tostring(User.username)
| where Resource in ("deployments", "daemonsets", "statefulsets", "replicasets", "pods", "cronjobs", "jobs")
| where Verb in ("create", "update", "patch", "delete")
| where UserName != "aksService" and UserName !startswith "system:"
| summarize Events = count() by Resource
| render barchart
```

</details>

---

## 🐚 Interactive Pod Access
Grid

exec, attach and port-forward into running pods: hands-on-keyboard access inside containers. Needs the full `kube-audit` stream (`AKSAudit`). exec (+2) and system-namespace pods (+2) score highest.

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (27 lines)</summary>

```kql
// Time range: TimeRange parameter
let AdminIPs = toscalar(_GetWatchlist('AKSAdminIPs') | summarize make_set(SearchKey));
// let AdminIPs = dynamic([]);   // inline fallback if the watchlist isn't set up: known admin public IPs
AKSAudit
| where TimeGenerated {TimeRange}
| extend UserName    = tostring(User.username),
         SubResource = tostring(ObjectRef.subresource),
         PodName     = tostring(ObjectRef.name),
         Namespace   = tostring(ObjectRef.namespace),
         Verb        = tostring(Verb),
         SourceIP    = tostring(parse_json(SourceIps)[0]),
         ReqStr      = tostring(RequestUri)
| where SubResource in ("exec", "attach", "portforward") or ReqStr has "/exec" or ReqStr has "/attach"
| where UserName != "aksService" and UserName !startswith "system:"
| extend SourcePrivate = ipv4_is_private(SourceIP)
| extend IsKnownAdmin  = SourceIP in (AdminIPs)
| extend RiskScore = 6
    + iff(SubResource == "exec", 2, 0)
    + iff(Namespace in ("kube-system", "kube-public"), 2, 0)
    + iff(not(SourcePrivate) and not(IsKnownAdmin), 2, 0)
| extend RiskScore = min_of(RiskScore, 10)
| extend Severity = case(RiskScore >= 9, "🔴 Critical",
                         RiskScore >= 7, "🟠 High",
                         RiskScore >= 5, "🟡 Medium", "⚪ Low")
| project TimeGenerated, Severity, RiskScore, Signal = "🐚 Interactive Access",
          UserName, Verb, SubResource, Namespace, PodName, SourceIP
| order by RiskScore desc, TimeGenerated desc
```

</details>

**🧪 Test it:** run `kubectl exec -it <pod> -- sh` against a test pod, then wait 5–15 minutes for ingestion.

---

## 🗺️ Next

- 🌐 Anonymous and external API server access, with threat intelligence enrichment
- 📊 Severity summary tiles across all panels

---

## 📝 About Panel

Shown as a text panel at the top of this dashboard in the workbook.

<details>
<summary>📝 Show About panel text</summary>

```markdown
## 🎯 Why this exists

Kubernetes control-plane activity lives in AKS audit logs that nobody reads until something breaks. This dashboard pulls the security-relevant changes into one view: who changed RBAC, touched secrets, deployed workloads or opened a shell in a pod, each risk-scored with known admin IPs allowlisted.

- **See privilege changes.** Role and binding changes, cluster-admin grants first.
- **Catch hands-on access.** exec, attach and port-forward into running pods.

## 🔗 Quick links (Azure)

- ☸️ [Kubernetes services](https://portal.azure.com/#browse/Microsoft.ContainerService%2FmanagedClusters) - clusters, diagnostic settings and RBAC
- ☁️ [Defender for Cloud](https://portal.azure.com/#view/Microsoft_Azure_Security/SecurityMenuBlade/~/0) - container alerts and recommendations
- 🔎 [Advanced hunting](https://security.microsoft.com/v2/advanced-hunting) - pivot on users and IPs

> ⚠️ **Disclaimer:** This doesn't replace alert triage. Investigate through the normal IR process.
```

</details>
