# 📚 Sentinel Playbooks

SOAR playbooks (Azure Logic Apps) for Microsoft Sentinel, ready to deploy. Each one uses a **managed identity**, so there are no passwords or API keys to store.

> ⚠️ **Note:** Playbooks do not replace alert triage. Incidents should still be investigated by an analyst. Test in a lab before running any of these in production, above all the two that isolate devices.

| Playbook | What it does | Changes devices or users? | Deploy |
| --- | --- | --- | --- |
| 📑 [Incident Report](Incident%20Report.md) | Comments a mini-report: summary, alerts, IOCs with reputation links, and entities | ❌ Comments and tags only | [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fnguyentimmy%2FDefender-XDR-Engineering%2Fmain%2FSentinel%2520Playbooks%2520%25F0%259F%2593%259A%2FDeploy%2FSOAR-Incident-Report.json) |
| 🏷️ [Incident Enrichment](Incident%20Enrichment.md) | A shorter comment: alerts, hosts, accounts and IPs with links | ❌ Comments and tags only | [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fnguyentimmy%2FDefender-XDR-Engineering%2Fmain%2FSentinel%2520Playbooks%2520%25F0%259F%2593%259A%2FDeploy%2FSOAR-Incident-Enrich.json) |
| 🖥️ [Isolate Device](Isolate%20Device.md) | Isolates every host on the incident, run by hand or by tag | ⚠️ Isolates devices | [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fnguyentimmy%2FDefender-XDR-Engineering%2Fmain%2FSentinel%2520Playbooks%2520%25F0%259F%2593%259A%2FDeploy%2FSOAR-Isolate-Device.json) |
| 🍯 [Honeytoken Isolation](Honeytoken%20Isolation.md) | Contains any device, account or IP that touches a decoy | ⚠️ Isolates devices, disables users, blocks IPs | [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fnguyentimmy%2FDefender-XDR-Engineering%2Fmain%2FSentinel%2520Playbooks%2520%25F0%259F%2593%259A%2FDeploy%2FSOAR-Honeytoken-Isolate.json) |

Incident Report covers everything Incident Enrichment does and more, so most teams only need one of them.

---

## 🛠️ Setup

**1. 🚀 Deploy.** Use a button above and pick the resource group that holds your Sentinel workspace. The templates are in [Deploy](Deploy/), and also work with Sentinel Repositories (see [Sentinel As Code](../Sentinel%20As%20Code%20🔁/)). If it's the first Logic App in the subscription, register the `Microsoft.Web` and `Microsoft.Logic` resource providers first.

**2. 🔐 Give the playbook access to Sentinel.** Each playbook has its own identity, so do this for every one you deploy. Without it, the run fails with **Forbidden** at the comment step. In PowerShell Cloud Shell:

```powershell
$sub = "<subscription-id>"
$rg  = "<resource-group>"
$pb  = "SOAR-Incident-Report"   # playbook name

$mi = az resource show --subscription $sub -g $rg -n $pb --resource-type Microsoft.Logic/workflows --query identity.principalId -o tsv
az role assignment create --assignee-object-id $mi --assignee-principal-type ServicePrincipal `
  --role "Microsoft Sentinel Responder" --scope "/subscriptions/$sub/resourceGroups/$rg"
```

The role can take around 10 minutes to apply. The two containment playbooks also need Defender or Graph permissions, listed on their pages.

**3. 🧪 Test by hand.** Open an incident, choose **Run playbook**, and check the comment. Each step's result is in the Logic App's **Run history**.

**4. 🧷 Automate it.** Let Sentinel run playbooks in the resource group (**Settings → Playbook permissions**), then add an automation rule with the action **Run playbook**. Each page has the suggested trigger.

---

## 🧯 Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| **Forbidden** on a comment or tag step | The playbook's identity is missing **Microsoft Sentinel Responder**, or the role hasn't applied yet |
| Deploy fails with "not registered to use namespace" | Register `Microsoft.Web` and `Microsoft.Logic` in the subscription |
| Automation rule can't select or run the playbook | **Playbook permissions** isn't set for the resource group |
| "could not read the ProtectedAssets watchlist" | The watchlist doesn't exist, or the role is missing |
