# 🚀 Deploy the Security Operations Workbook

One polished workbook, six tabs, with every panel from the dashboard pages in this folder.

| File | Use it for |
|---|---|
| 📦 `azuredeploy.json` | ARM template: Deploy to Azure button, `az deployment` or a pipeline |
| 🧩 `SecurityOperationsWorkbook.json` | The workbook itself (source of truth). Paste into the Workbooks **Advanced Editor** |
| 🛠️ `build_arm.py` | Rebuilds `azuredeploy.json` after you change the workbook JSON |

> ⚠️ This workbook does not replace alert triage. Alerts and incidents should still be investigated for a deeper investigation.

---

## 🖱️ Option 1: Deploy to Azure

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fnguyentimmy%2FDefender-XDR-Engineering%2Fmain%2FSentinel%2520Workbooks%2520%25F0%259F%2593%258A%2FSecurity%2520Operations%2520Workbook%2FDeploy%2Fazuredeploy.json)

1. Pick the subscription and the resource group of your Sentinel workspace.
2. Paste the workspace **Resource ID** (Log Analytics workspace > **Properties** or **JSON View**).
3. **Review + create**. The workbook appears in **Sentinel > Workbooks > My workbooks**.

## 💻 Option 2: Azure CLI

```bash
az deployment group create \
  --resource-group <sentinel-rg> \
  --template-file azuredeploy.json \
  --parameters workspaceResourceId="/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<workspace>"
```

To update an existing copy instead of creating a new one, pass the same `workbookId` (the GUID at the end of the workbook's resource ID).

## 📋 Option 3: Paste into Sentinel

1. **Sentinel > Workbooks > Add workbook > Edit > Advanced Editor** (`</>`).
2. Replace the contents with `SecurityOperationsWorkbook.json` and select **Apply**.
3. **Save**, and choose the resource group and workspace.

---

## 🔄 Making changes

1. Edit the workbook in Sentinel (**Edit**, then **Advanced Editor** `</>`) and copy the JSON.
2. Paste it over `SecurityOperationsWorkbook.json`.
3. Run `python3 build_arm.py` to rebuild `azuredeploy.json` (it also clears any workspace resource ID).
4. If you added or changed a query, update the matching dashboard page `.md` too, then run `python3 build_standalone_kql.py` so the docs and Standalone KQL stay in step.

> 💡 Check the JSON for anything environment-specific (subscription IDs, workspace names, user names) before committing.

## 🗂️ Layout

| Tab | Sections |
|---|---|
| 🖥️ Detection Dashboard | 🚨 Alert Dashboard · 🗂️ Incident Dashboard |
| 🛡️ EDR Dashboard | 🦠 AV · 🧱 ASR · 🛡️ Exploit Guard |
| 🔍 Incident Response Dashboard | 🖥️ Device Investigation · 👤 User Investigation · 📧 Email Investigation · 📤 Data Exfil |
| 📊 KPI Metrics Dashboard | |
| 🎯 Threat Hunt Dashboard | 📅 Daily Hunts · 🤖 AI Autonomous Threats Hunts |
| 📡 SIEM Dashboard | |

Each tab is a set of collapsible sections. Every section has a collapsed **📝 About** at the top and its own **🔎 Search**, so filtering one section doesn't change another. Leave the text filters empty for a fleet-wide view. Device and User Investigation stay hidden until a Hostname or UPN is entered. The SIEM section has a **📅 Days** filter and a **💲 $/GB** field for cost estimates.

## 📌 Notes

- Some panels need extra data: SIEM health panels need `SentinelHealth`, User Info needs UEBA (`IdentityInfo`), and the web panels need IIS or Application Gateway logs.
