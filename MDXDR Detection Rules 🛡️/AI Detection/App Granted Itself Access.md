# 👑 App Granted Itself Access

**Rule 5 of 19** in the AI Detection set ([all rules](README.md)) · **Platform:** Sentinel · **Severity:** High

> **Catches:** An app assigning itself a role or adding its own credential

---

An app or service principal assigned itself a role or added a credential to itself. A legitimate app almost never changes its own access, but an attacker who controls an app uses this to escalate or keep access.

<details>
<summary>📜 Show KQL (14 lines)</summary>

```kql
let RoleOps = dynamic(["Add app role assignment to service principal", "Add member to role", "Add eligible member to role"]);
AuditLogs
| where TimeGenerated > ago(2h) and ingestion_time() > ago(1h)
| where OperationName in (RoleOps)
    or OperationName has "Certificates and secrets management"
    or OperationName == "Add service principal credentials"
| extend InitiatorSpId = tostring(InitiatedBy.app.servicePrincipalId),
         InitiatorApp = tostring(InitiatedBy.app.displayName),
         TargetName = tostring(TargetResources[0].displayName)
| where isnotempty(InitiatorSpId)
| where tostring(TargetResources) has InitiatorSpId or TargetName == InitiatorApp
| extend Action = iff(OperationName in (RoleOps), "Assigned itself a role", "Added its own credential")
| project TimeGenerated, Action, InitiatorApp, InitiatorSpId, OperationName, TargetName,
          Result, CorrelationId, TargetResources
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | ARTEX - App Granted Itself Access |
| 🔴 Severity | High |
| ⏱️ Run every / Lookup data from | 1 hour / 2 hours |
| 🎯 Alert threshold | Number of results > 0 |
| 🧩 Entities | Cloud application: `Name` = `InitiatorApp` |
| 📋 Custom details | `Action`, `OperationName`, `TargetName` |
| 🏷️ Alert name format | `App {{InitiatorApp}} {{Action}}` |

**🛠️ Tuning**

- A few automation tools rotate their own secrets on a schedule. If one shows up and is expected, exclude it by `InitiatorSpId`.

**📋 Response:** remove the new role or credential, then review the app's other credentials, owners and recent sign-ins (panel 19). If it's compromised, disable the service principal.

---

## 🧪 Lab Testing

Use your Power BI app registration: sign in as the app with Microsoft Graph PowerShell and have it add a new secret to itself (needs `Application.ReadWrite.OwnedBy`, and the app listed as its own owner). Delete the secret afterwards.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
