#!/usr/bin/env python3
"""
Wraps SecurityOperationsWorkbook.json in the ARM template (azuredeploy.json).

SecurityOperationsWorkbook.json is the source of truth: the polished workbook, edited in the
Workbooks editor and pasted back here. Run this after changing it.

Run from anywhere:  python3 build_arm.py
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent

workbook = json.loads((HERE / "SecurityOperationsWorkbook.json").read_text(encoding="utf-8"))


def scrub(node):
    """Drop workspace resource IDs so panels use whichever workspace the workbook is deployed to."""
    if isinstance(node, dict):
        if isinstance(node.get("crossComponentResources"), list):
            node["crossComponentResources"] = [r for r in node["crossComponentResources"]
                                               if not str(r).lower().startswith("/subscriptions/")]
        for v in node.values():
            scrub(v)
    elif isinstance(node, list):
        for v in node:
            scrub(v)


workbook["fallbackResourceIds"] = []  # never publish a workspace resource ID
scrub(workbook)

arm = {
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    "contentVersion": "1.0.0.0",
    "parameters": {
        "workspaceResourceId": {
            "type": "string",
            "metadata": {"description": "Resource ID of the Sentinel Log Analytics workspace, e.g. /subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<name>"},
        },
        "workbookDisplayName": {"type": "string", "defaultValue": "Security Operations Workbook"},
        "workbookId": {"type": "string", "defaultValue": "[newGuid()]",
                       "metadata": {"description": "Keep the same GUID to update an existing workbook in place."}},
    },
    "resources": [{
        "type": "microsoft.insights/workbooks",
        "apiVersion": "2022-04-01",
        "name": "[parameters('workbookId')]",
        "location": "[resourceGroup().location]",
        "kind": "shared",
        "properties": {
            "displayName": "[parameters('workbookDisplayName')]",
            "serializedData": json.dumps(workbook, ensure_ascii=False),
            "version": "1.0",
            "sourceId": "[parameters('workspaceResourceId')]",
            "category": "sentinel",
        },
    }],
    "outputs": {"workbookId": {"type": "string", "value": "[resourceId('microsoft.insights/workbooks', parameters('workbookId'))]"}},
}
(HERE / "SecurityOperationsWorkbook.json").write_text(json.dumps(workbook, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
(HERE / "azuredeploy.json").write_text(json.dumps(arm, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print("azuredeploy.json rebuilt from SecurityOperationsWorkbook.json")
