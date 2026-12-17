#!/usr/bin/env python3
"""
Dashboard page parser, used by build_standalone_kql.py.

The deploy workbook (SecurityOperationsWorkbook.json) is maintained directly; see build_arm.py.
Originally built the workbook from the dashboard markdown files.

Every ```kql block in the dashboard pages becomes a workbook query step. The panel
title comes from the heading above the block and the visualization from the text
under the heading (Grid, Tiles, Pie chart, Time chart, Line chart, Bar chart).

Outputs (next to this script):
  SecurityOperationsWorkbook.json   gallery template, paste into Workbooks > Advanced Editor
  azuredeploy.json                  ARM template for "Deploy to Azure" or az deployment

Run from anywhere:  python3 build_workbook.py
"""
import json
import re
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent  # Security Operations Workbook/
NS = uuid.UUID("5d6f0b1e-7a43-4a7e-9a52-0c1f3c6f6a10")  # stable ids between builds

TABS = [
    ("detection", "🖥️ Detection Dashboard", [
        ("alerts", "🚨 Alert Dashboard", "Detection Dashboard/Alert Dashboard.md"),
        ("incidents", "🗂️ Incident Dashboard", "Detection Dashboard/Incident Dashboard.md"),
    ]),
    ("edr", "🛡️ EDR Dashboard", [
        ("av", "🦠 AV Dashboard", "EDR Dashboard/AV Dashboard.md"),
        ("asr", "🧱 ASR Dashboard", "EDR Dashboard/ASR Dashboard.md"),
        ("eg", "🛡️ Exploit Guard Dashboard", "EDR Dashboard/Exploit Guard Dashboard.md"),
    ]),
    ("ir", "🔍 Incident Response Dashboard", [
        ("device", "🖥️ Device Investigation", "Incident Response Dashboard/Device Investigation.md"),
        ("user", "👤 User Investigation", "Incident Response Dashboard/User Investigation.md"),
        ("email", "📧 Email Investigation", "Incident Response Dashboard/Email Investigation.md"),
        ("exfil", "📤 Data Exfil", "Incident Response Dashboard/Data Exfil.md"),
    ]),
    ("kpi", "📊 KPI Metrics Dashboard", [
        ("kpi", "📊 KPI Metrics", "KPI Metrics Dashboard/KPI Metrics Dashboard.md"),
    ]),
    ("hunt", "🎯 Threat Hunt Dashboard", [
        ("daily", "📅 Daily Hunts", "Threat Hunt Dashboard/Daily Hunts.md"),
        ("ai", "🤖 AI Autonomous Threats Hunts", "Threat Hunt Dashboard/AI Autonomous Threats Hunts.md"),
    ]),
    ("siem", "📡 SIEM Dashboard", [
        ("siem", "📡 SIEM Health", "SIEM Dashboard/SIEM Dashboard.md"),
    ]),
]

DISCLAIMER = ("> ⚠️ This workbook does not replace alert triage. Alerts and incidents should still be "
              "investigated for a deeper investigation.")


def sid(*parts):
    return str(uuid.uuid5(NS, "/".join(parts)))


def detect_viz(section_text, query):
    m = re.search(r"\*\*Visualization:\*\*\s*([^\n·]+)", section_text)
    hint = m.group(1) if m else next((l for l in section_text.splitlines() if l.strip()), "")
    h = hint.lower()
    if "tile" in h:
        return "tiles"
    if "time chart" in h or "timechart" in h:
        return "timechart"
    if "line chart" in h or "linechart" in h:
        return "linechart"
    if "bar chart" in h or "column chart" in h or "barchart" in h:
        return "barchart"
    if "pie" in h:
        return "piechart"
    if "grid" in h:
        return "table"
    r = re.search(r"\|\s*render\s+(\w+)", query)
    if r:
        return {"timechart": "timechart", "linechart": "linechart", "piechart": "piechart",
                "columnchart": "barchart", "barchart": "barchart"}.get(r.group(1), "table")
    return "table"


def tile_columns(section_text):
    cols = {}
    for key in ("Title", "Left", "Bottom"):
        m = re.search(key + r"\s*[:=]\s*`([^`]+)`", section_text)
        if m:
            cols[key] = m.group(1)
    cols.setdefault("Title", "Metric")
    cols.setdefault("Left", "Value")
    return cols


def strip_render(q):
    return "\n".join(l for l in q.splitlines() if not re.match(r"^\s*\|\s*render\b", l)).strip()


def parse_panels(md_path, page_title):
    text = md_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    panels, heading, section = [], page_title, []
    in_block, block, in_other = False, [], False
    for line in text.split("\n"):
        if in_other:
            if line.strip().startswith("```"):
                in_other = False
            continue
        if in_block:
            if line.strip().startswith("```"):
                q = "\n".join(block)
                sec = "\n".join(section)
                title = heading
                if re.fullmatch(r"(🔍\s*)?KQL", heading.strip()):
                    title = f"🧭 {page_title} Timeline"
                title = re.sub(r"\s+Panel$", "", title)
                panels.append({"title": title, "query": q, "viz": detect_viz(sec, q), "section": sec})
                in_block, block = False, []
            else:
                block.append(line)
            continue
        if line.startswith("```kql"):
            in_block = True
            continue
        if line.startswith("```"):
            in_other = True
            continue
        m = re.match(r"^#{2,3}\s+(.*)$", line)
        if m:
            heading = re.sub(r"^(\W*?)\s*\d+\.\s+", r"\1 ", m.group(1)).strip()
            section = []
        else:
            section.append(line)
    return panels


def about_text(md_path):
    """The markdown block under '## 📝 About Panel', shown as a text panel at the top of the page."""
    text = md_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    m = re.search(r"^## 📝 About Panel\n.*?```markdown\n(.*?)\n```", text, re.S | re.M)
    return m.group(1).strip() if m else None


def query_item(tab, page, idx, p):
    viz = p["viz"]
    content = {
        "version": "KqlItem/1.0",
        "query": strip_render(p["query"]),
        "size": 0 if viz == "table" else 1,
        "title": p["title"],
        "queryType": 0,
        "resourceType": "microsoft.operationalinsights/workspaces",
        "visualization": viz,
    }
    # Panels with their own ago() lookbacks run as "Set in query": a TimeRange time context would
    # clip those lookbacks to the selected range. Everything else follows the TimeRange picker.
    if "ago(" not in p["query"]:
        content["timeContextFromParameter"] = "TimeRange"
    if viz == "table":
        content["gridSettings"] = {"filter": True, "rowLimit": 1000}
    if viz == "tiles":
        c = tile_columns(p["section"])
        ts = {"titleContent": {"columnMatch": c["Title"], "formatter": 1},
              "leftContent": {"columnMatch": c["Left"], "formatter": 1},
              "showBorder": True}
        if "Bottom" in c:
            ts["subtitleContent"] = {"columnMatch": c["Bottom"], "formatter": 1}
        content["tileSettings"] = ts
    item = {"type": 3, "content": content, "name": f"{tab}-{page}-{idx:02d}"}
    if viz in ("piechart", "barchart", "timechart", "linechart"):
        item["customWidth"] = "50"
    return item


def text_item(md, name):
    return {"type": 1, "content": {"json": md}, "name": name}


def tabs_item(param, links, name, style="tabs"):
    return {
        "type": 11,
        "content": {
            "version": "LinkItem/1.0",
            "style": style,
            "links": [{"id": sid(name, v), "cellValue": param, "linkTarget": "parameter",
                       "linkLabel": label, "subTarget": v, "style": "link"} for v, label in links],
        },
        "name": name,
    }


def group_item(name, items, cond_param, cond_value):
    return {
        "type": 12,
        "content": {"version": "NotebookGroup/1.0", "groupType": "editable", "items": items},
        "conditionalVisibility": {"parameterName": cond_param, "comparison": "isEqualTo", "value": cond_value},
        "name": name,
    }


OWNER_QUERY = """SecurityIncident
| where TimeGenerated {TimeRange}
| summarize arg_max(TimeGenerated, Owner) by IncidentNumber
| extend OwnerName = coalesce(tostring(Owner.assignedTo), tostring(Owner.email), tostring(Owner.userPrincipalName))
| extend OwnerName = iff(isempty(OwnerName), "Unassigned", OwnerName)
| distinct OwnerName
| sort by OwnerName asc"""


# Parameters that only apply to one page, shown at the top of that page's group.
PAGE_PARAMS = {
    "Incident Response Dashboard/Email Investigation.md": [
        ("EmailSender", "Sender", "Sender address, domain or display name (contains)."),
        ("EmailRecipient", "Recipient", "Recipient address or domain (contains)."),
        ("EmailSubject", "Subject", "Subject or part of it (contains)."),
        ("EmailMessageId", "Message ID", "NetworkMessageId or InternetMessageId."),
    ],
}


def page_parameters_item(name, params):
    return {
        "type": 9,
        "content": {
            "version": "KqlParameterItem/1.0",
            "crossComponentResources": [],
            "parameters": [{"id": sid("param", p), "version": "KqlParameterItem/1.0", "name": p, "label": label,
                            "type": 1, "description": desc, "value": "", "timeContext": {"durationMs": 86400000}}
                           for p, label, desc in params],
            "style": "pills",
            "queryType": 0,
            "resourceType": "microsoft.operationalinsights/workspaces",
        },
        "name": name,
    }


def parameters_item():
    def text(name, label, desc):
        return {"id": sid("param", name), "version": "KqlParameterItem/1.0", "name": name, "label": label,
                "type": 1, "description": desc, "value": "", "timeContext": {"durationMs": 86400000}}
    durations = [3600000, 14400000, 43200000, 86400000, 259200000, 604800000, 1209600000, 2592000000]
    return {
        "type": 9,
        "content": {
            "version": "KqlParameterItem/1.0",
            "crossComponentResources": [],
            "parameters": [
                {"id": sid("param", "TimeRange"), "version": "KqlParameterItem/1.0", "name": "TimeRange",
                 "label": "Time Range", "type": 4, "isRequired": True, "value": {"durationMs": 604800000},
                 "typeSettings": {"selectableValues": [{"durationMs": d} for d in durations], "allowCustom": True}},
                text("DeviceName", "Hostname", "Device name or part of it. Leave empty for all devices."),
                text("UserName", "User", "UPN or name part. Leave empty for all users (Alert Dashboard)."),
                text("UserPrincipalName", "User UPN", "Full UPN for User Investigation and user hunts."),
                {"id": sid("param", "Owner"), "version": "KqlParameterItem/1.0", "name": "Owner",
                 "label": "Analyst", "type": 2, "isRequired": True, "multiSelect": False,
                 "description": "Incident owner (Incident Dashboard). All shows every incident.",
                 "query": OWNER_QUERY, "value": "*",
                 "typeSettings": {"additionalResourceOptions": ["value::all"], "selectAllValue": "*",
                                  "showDefault": False},
                 "timeContext": {"durationMs": 604800000}, "timeContextFromParameter": "TimeRange",
                 "queryType": 0, "resourceType": "microsoft.operationalinsights/workspaces"},
            ],
            "style": "pills",
            "queryType": 0,
            "resourceType": "microsoft.operationalinsights/workspaces",
        },
        "name": "parameters",
    }


# One-line description under each section heading.
PAGE_DESC = {
    "alerts": "Everything that alerted, by severity, product, MITRE tactic, entity and trend.",
    "incidents": "Incidents (cases): what's open, who owns it, and how they close.",
    "av": "What antivirus caught, whether it was remediated, EDR evasion attempts and sensor health.",
    "asr": "What ASR blocked or audited, and which rules are ready to move from Audit to Block.",
    "eg": "Network Protection, Controlled Folder Access, Exploit Protection and SmartScreen: blocked, audited or clicked past.",
    "device": "One risk-scored timeline for a single endpoint. Enter a **Hostname** to start.",
    "user": "Sign-ins, risk, MFA, mailbox and cloud activity for one user. Enter a **User UPN** to start.",
    "email": "Find an email by sender, recipient, subject or message ID and see what happened to it.",
    "exfil": "Data leaving the environment across Windows, Linux and Microsoft 365.",
    "kpi": "How fast the SOC detects, picks up and resolves incidents.",
    "daily": "Daily threat hunts across endpoint, email and identity, each in its own table.",
    "ai": "LLM API usage, AI tooling and machine-speed attacker behavior.",
    "siem": "Ingestion, cost and health of the Sentinel workspace.",
}

# Pages whose panels stay hidden until this parameter is filled in, with the hint shown instead.
GATED = {
    "device": ("Device", "👆 Enter a **Hostname** above to load the investigation."),
    "user": ("UPN", "👆 Enter a **User UPN** above to load the investigation."),
}

# Each section's own parameter names start with this, e.g. AsrTime, AsrDevice.
PREFIX = {"alerts": "Alert", "incidents": "Inc", "av": "Av", "asr": "Asr", "eg": "Eg", "device": "Dev", "user": "Usr",
          "email": "Mail", "exfil": "Exfil", "kpi": "Kpi", "daily": "Daily", "ai": "Ai", "siem": "Siem"}

NO_DATA = "✅ Nothing found for this search and time range"
PLACEHOLDER = re.compile(r"\{(TimeRange|DeviceName|UserName|UserPrincipalName|Owner)(:[a-z]+)?\}")
SUFFIX = {"TimeRange": "Time", "DeviceName": "Device", "UserName": "User", "UserPrincipalName": "UPN", "Owner": "Owner"}
DURATIONS = [3600000, 14400000, 43200000, 86400000, 259200000, 604800000, 1209600000, 2592000000]


def scoped(text, prefix):
    """Rename the shared parameters to this section's own names, e.g. {TimeRange} -> {AsrTime}."""
    return PLACEHOLDER.sub(lambda m: "{" + prefix + SUFFIX[m.group(1)] + (m.group(2) or "") + "}", text)


def search_item(name, prefix, used, extra):
    def text(p, label, desc):
        return {"id": sid("param", prefix, p), "version": "KqlParameterItem/1.0", "name": p, "label": label,
                "type": 1, "description": desc, "value": "", "typeSettings": {"isSearchBox": True},
                "timeContext": {"durationMs": 86400000}}
    params = []
    if "DeviceName" in used:
        params.append(text(prefix + "Device", "Hostname", "Device name or part of it. Leave empty for all devices."))
    if "UserName" in used:
        params.append(text(prefix + "User", "User", "UPN or name part. Leave empty for all users."))
    if "UserPrincipalName" in used:
        params.append(text(prefix + "UPN", "User UPN", "UPN or part of it."))
    params += [text(p, label, desc) for p, label, desc in extra]
    if "Owner" in used:
        params.append({"id": sid("param", prefix, "Owner"), "version": "KqlParameterItem/1.0", "name": prefix + "Owner",
                       "label": "Analyst", "type": 2, "isRequired": True, "multiSelect": False,
                       "description": "Incident owner. All shows every incident.",
                       "query": scoped(OWNER_QUERY, prefix), "value": "*",
                       "typeSettings": {"additionalResourceOptions": ["value::all"], "selectAllValue": "*", "showDefault": False},
                       "timeContext": {"durationMs": 604800000}, "timeContextFromParameter": prefix + "Time",
                       "queryType": 0, "resourceType": "microsoft.operationalinsights/workspaces"})
    params.append({"id": sid("param", prefix, "Time"), "version": "KqlParameterItem/1.0", "name": prefix + "Time",
                   "label": "Time Range", "type": 4, "isRequired": True, "value": {"durationMs": 604800000},
                   "typeSettings": {"selectableValues": [{"durationMs": d} for d in DURATIONS], "allowCustom": True}})
    return {"type": 9, "content": {"version": "KqlParameterItem/1.0", "crossComponentResources": [], "parameters": params,
            "style": "above", "title": "🔎 Search", "queryType": 0,
            "resourceType": "microsoft.operationalinsights/workspaces"},
            "name": name, "styleSettings": {"showBorder": True}}


def section_item(tab, page, page_label, rel, expanded=False):
    """One collapsible section per page: heading, collapsed About, Search, then the panels."""
    prefix = PREFIX[page]
    panels = parse_panels(ROOT / rel, page_label.split(" ", 1)[1])
    used = set(m.group(1) for p in panels for m in PLACEHOLDER.finditer(p["query"]))
    used.add("TimeRange")
    items = [text_item(f"# {page_label}\n{PAGE_DESC.get(page, '')}", f"{tab}-{page}-heading")]
    about = about_text(ROOT / rel)
    if about:
        items.append({"type": 12, "content": {"version": "NotebookGroup/1.0", "groupType": "editable", "title": "📝 About",
                      "expandable": True, "expanded": False, "items": [text_item(about, f"{tab}-{page}-about")]},
                      "name": f"{tab}-{page}-about-group", "styleSettings": {"showBorder": True}})
    items.append(search_item(f"{tab}-{page}-search", prefix, used, PAGE_PARAMS.get(rel, [])))
    gate = GATED.get(page)
    if gate:
        hint = text_item(gate[1], f"{tab}-{page}-hint")
        hint["conditionalVisibility"] = {"parameterName": prefix + gate[0], "comparison": "isEqualTo", "value": ""}
        items.append(hint)
    for i, p in enumerate(panels, 1):
        q = query_item(tab, page, i, p)
        c = q["content"]
        c["query"] = scoped(c["query"], prefix)
        if c.get("timeContextFromParameter"):
            c["timeContextFromParameter"] = prefix + "Time"
        if c["visualization"] == "table":
            c["noDataMessage"] = NO_DATA
            c["noDataMessageStyle"] = 3
        if gate:
            q["conditionalVisibility"] = {"parameterName": prefix + gate[0], "comparison": "isNotEqualTo", "value": ""}
        items.append(q)
    group = {"type": 12, "content": {"version": "NotebookGroup/1.0", "groupType": "editable", "title": page_label,
             "expandable": True, "expanded": expanded, "items": items},
             "name": f"{tab}-{page}-group", "styleSettings": {"showBorder": True}}
    return group, len(panels)


def build():
    items = [
        text_item("# 📊 Security Operations Workbook\n" + DISCLAIMER, "header"),
        {"type": 9, "content": {"version": "KqlParameterItem/1.0", "crossComponentResources": [], "parameters": [
            {"id": sid("param", "selectedTab"), "version": "KqlParameterItem/1.0", "name": "selectedTab", "type": 1,
             "value": TABS[0][0], "isHiddenWhenLocked": True, "timeContext": {"durationMs": 86400000}}],
            "style": "pills", "queryType": 0, "resourceType": "microsoft.operationalinsights/workspaces"},
         "name": "tab-state"},
        tabs_item("selectedTab", [(t, label) for t, label, _ in TABS], "tabs"),
    ]
    counts = {}
    for tab, tab_label, pages in TABS:
        for page, page_label, rel in pages:
            group, n = section_item(tab, page, page_label, rel, expanded=len(pages) == 1)
            counts[rel] = n
            group["conditionalVisibility"] = {"parameterName": "selectedTab", "comparison": "isEqualTo", "value": tab}
            items.append(group)

    workbook = {
        "version": "Notebook/1.0",
        "items": items,
        "fallbackResourceIds": [],
        "fromTemplateId": "sentinel-UserWorkbook",
        "$schema": "https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json",
    }
    (HERE / "SecurityOperationsWorkbook.json").write_text(
        json.dumps(workbook, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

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
    (HERE / "azuredeploy.json").write_text(json.dumps(arm, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return counts


if __name__ == "__main__":
    # The deploy workbook is now the hand-polished SecurityOperationsWorkbook.json (colors, widths,
    # tiles), so this script no longer overwrites it. It's kept for build_standalone_kql.py, which
    # reads the dashboard pages through TABS and parse_panels. Edit the workbook JSON, then run
    # build_arm.py.
    print("Not rebuilding: SecurityOperationsWorkbook.json is maintained directly. Run build_arm.py after editing it.")
