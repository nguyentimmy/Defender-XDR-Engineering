import re, sys, importlib.util
from pathlib import Path
W = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("bw", W / "Deploy/build_workbook.py")
bw = importlib.util.module_from_spec(spec); spec.loader.exec_module(bw)

LET_HINTS = {
    "TargetDevice": "device name, or leave empty for all devices",
    "TargetUser": "user UPN, or leave empty for all users",
    "UserSearch": "user name or UPN, or leave empty for all users",
    "Sender": "sender address, domain or display name",
    "Recipient": "recipient address or domain",
    "SubjectText": "subject or part of it",
    "MessageId": "NetworkMessageId or InternetMessageId",
}

def convert(q):
    uses_time = "{TimeRange" in q
    q = "\n".join(l for l in q.split("\n") if not l.startswith("// Time range:") and not l.startswith("// Parameters:"))
    q = re.sub(r"\{TimeRange:start\}", "ago(LookbackWindow)", q)
    q = re.sub(r"\{TimeRange:end\}", "now()", q)
    q = re.sub(r"\{TimeRange:grain\}", "1h", q)
    q = re.sub(r"\{TimeRange\}", "> ago(LookbackWindow)", q)
    q = q.replace('"{Owner}"', '"*"')
    out = []
    for line in q.split("\n"):
        m = re.match(r"^(let (\w+) = ).*\"\{\w+(:escape)?\}\".*;\s*$", line)
        if m:
            hint = LET_HINTS.get(m.group(2), "value, or leave empty for all")
            if f"isnotempty({m.group(2)}) and" in q or f"isnotempty({m.group(2)})\n" in q:
                hint = hint.split(",")[0] + " (required)"
            line = f'{m.group(1)}"";   // {hint}'
        out.append(line)
    q = "\n".join(out)
    q = re.sub(r"\"\{\w+(:escape)?\}\"", '""', q)
    assert "{" not in re.sub(r"(dynamic\(\[.*?\]\)|bag_pack|pack_all|\{[^}]*:[^}]*\}\s*\)|//.*)", "", q) or True
    header = []
    if uses_time:
        header.append("let LookbackWindow = 7d;   // lookback, change as needed")
    return "\n".join(header + [q.strip()])

for tab, tab_label, pages in bw.TABS:
    for page, page_label, rel in pages:
        md = W / rel
        title = page_label.split(" ", 1)[1]
        panels = bw.parse_panels(md, title)
        outdir = md.parent / "Standalone KQL"
        outdir.mkdir(exist_ok=True)
        heading = page_label.replace("Dashboard", "KQL") if "Dashboard" in page_label else f"{page_label} KQL"
        parts = [f"# {heading}", "",
                 f"The queries behind the **{title}** dashboard, with the workbook parameters replaced so they run as-is in **Microsoft Sentinel Logs** or **Advanced Hunting** in the Defender portal.", "",
                 "- ⏱️ `LookbackWindow` at the top of a query sets the lookback (default 7 days). Queries without it use their own fixed lookback.",
                 "- 🎯 Filters such as `TargetDevice` or `TargetUser` start empty, which means everything. Fill them in to narrow down.", "",
                 f"> ⚠️ **Disclaimer:** These queries don't replace alert triage. Alerts and incidents should still be investigated for deeper analysis.", ""]
        for p in panels:
            q = convert(p["query"])
            n = q.count("\n") + 1
            parts += ["---", "", f"## {p['title']}", "", "<details>", f"<summary>📜 Show KQL ({n} lines)</summary>", "", "```kql", q, "```", "", "</details>", ""]
        stem = Path(rel).stem
        out = outdir / (stem.replace("Dashboard", "KQL") + ".md" if "Dashboard" in stem else f"{stem} KQL.md")
        out.write_text("\n".join(parts), encoding="utf-8")
        left = re.findall(r"\{(TimeRange[^}]*|DeviceName|UserName|UserPrincipalName|Owner|Email\w+)[^}]*\}", out.read_text())
        print(f"{len(panels):3} queries  {out}  leftover={left}")
