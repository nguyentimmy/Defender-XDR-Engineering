# 🖥️ Isolate Device Playbook

Isolates every host on an incident in Microsoft Defender for Endpoint and comments the result. An analyst always decides: it runs by hand, or when someone adds a tag to the incident.

> ⚠️ **Note:** Isolation is a first response, not the investigation. Every incident should still be investigated by an analyst.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fnguyentimmy%2FDefender-XDR-Engineering%2Fmain%2FSentinel%2520Playbooks%2520%25F0%259F%2593%259A%2FDeploy%2FSOAR-Isolate-Device.json)

---

## 🔄 How It Works

```mermaid
flowchart LR
    A[👤 Analyst runs it<br/>or tags the incident] --> B{In ProtectedAssets?}
    B -- Yes --> C[⚠️ Skip and comment]
    B -- No --> D[🔎 Find the device<br/>exact name match]
    D --> E[📦 Collect evidence]
    E --> F[🔒 Full isolation]
    F --> G[💬 Comment and tag]
    C --> G
```

- 🎯 **Exact match only.** `pc1` never matches `pc10`. If a device has several Defender records, the most recently seen one is used.
- 📦 **Evidence first.** It requests an investigation package before isolating. If that request fails, it still isolates.
- 🏷️ **The tag tells you the result.** `Isolated-by-SOAR` means every host was isolated. `Isolation-Needs-Review` means at least one was skipped, not found or failed, and the comment says which.
- 🛑 **Fails safe.** If it can't read the `ProtectedAssets` watchlist, it isolates nothing and says so.

---

## 📋 Watchlist: `ProtectedAssets`

Create this before the first run (SearchKey: `Value`). Use the short hostname. Add domain controllers, critical servers, and the machine you manage Defender from.

```csv
Type,Value,Description
Device,dc01,Domain controller
Device,sql-prod01,Critical database server
```

---

## 🛠️ Setup

Follow **Setup** in the [folder README](README.md), with `SOAR-Isolate-Device` as the name. Then grant the Defender permissions, as a Global or Privileged Role admin:

```powershell
Connect-MgGraph -Scopes "AppRoleAssignment.ReadWrite.All", "Application.Read.All"

$mi  = Get-MgServicePrincipal -Filter "displayName eq 'SOAR-Isolate-Device'"
$mde = Get-MgServicePrincipal -Filter "appId eq 'fc780465-2017-40d4-a0c5-307022471b92'"

foreach ($perm in "Machine.Read.All", "Machine.Isolate", "Machine.CollectForensics") {
    $role = $mde.AppRoles | Where-Object Value -eq $perm
    New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $mi.Id -PrincipalId $mi.Id -ResourceId $mde.Id -AppRoleId $role.Id
}
```

**🧷 Optional automation rule (run by tag):**

| Setting | Value |
| --- | --- |
| Trigger | When incident is updated |
| Conditions | Tag **Added**, and Tag contains `Isolate-Device` |
| Action | Run playbook **SOAR-Isolate-Device** |

The playbook removes the `Isolate-Device` tag when it finishes, so it doesn't run twice.

---

## 🧪 Testing

1. Pick an incident with a lab Windows VM as a host. Don't use the machine you're connected through: isolation cuts RDP.
2. Choose **Run playbook** → **SOAR-Isolate-Device**.
3. Check the comment, the tag, and the device's **Action center** in Defender.
4. Add the VM to `ProtectedAssets` and run it again. Expect a skip and `Isolation-Needs-Review`.

---

## ↩️ Rollback

Defender portal → device → **Release from isolation**, or `POST /api/machines/{id}/unisolate`.
