# 🪝 Agent Settings or Hooks Tampering

**Rule 21 of 22** in the AI Detection set ([all rules](README.md)) · **Platform:** Defender · **Severity:** Medium

> **Catches:** AI coding agent settings, hooks or rules written by something other than the agent or editor

---

AI coding agents read settings files that can **run commands**: Claude Code `SessionStart` hooks in `.claude/settings.json`, Gemini CLI settings, Cursor project rules (`.cursor/rules/*.mdc`), VS Code tasks and MCP server configs. The AI Hulud worm (December 2026) planted exactly these to run its loader the next time a developer opened the repo. This rule fires when one of those files is written by anything other than the editor or agent itself, on Windows, Linux and macOS. It extends rule 7 (MCP configs) to hooks and rules.

<details>
<summary>📜 Show KQL (25 lines)</summary>

```kql
let AgentFiles = dynamic(["settings.json", "settings.local.json", ".mcp.json", "mcp.json", "tasks.json"]);
let EditorProcesses = dynamic(["claude", "claude.exe", "code", "code.exe", "code - insiders.exe", "code-insiders",
    "cursor", "cursor.exe", "windsurf", "windsurf.exe"]);
let ExcludedDevices = dynamic([]);   // developer workstations where extensions legitimately write these files
DeviceFileEvents
| where ActionType != "FileDeleted"
| extend P = replace_string(FolderPath, @"\", "/")
| where P endswith "/.claude/settings.json" or P endswith "/.claude/settings.local.json"
    or P endswith "/.mcp.json" or P endswith "/.cursor/mcp.json" or P endswith "/.vscode/mcp.json"
    or P endswith "/.vscode/settings.json" or P endswith "/.vscode/tasks.json" or P endswith "/.gemini/settings.json"
    or (P contains "/.cursor/rules/" and P endswith ".mdc")
| extend IP = replace_string(InitiatingProcessFolderPath, @"\", "/")
| where not(tolower(InitiatingProcessFileName) in (EditorProcesses))
| where not(IP has_any ("/.local/share/claude/", "/.vscode-server/", "/.vscode-server-insiders/", "/.cursor-server/",
    "/.windsurf-server/", "/Visual Studio Code.app/", "/Visual Studio Code - Insiders.app/", "/Cursor.app/", "/Windsurf.app/"))
| where DeviceName !in~ (ExcludedDevices)
| extend Signal = case(
    P has "/.claude/", "Claude Code settings or hooks",
    P has "/.gemini/", "Gemini CLI settings",
    P has "/.cursor/rules/", "Cursor project rule",
    P has "mcp.json", "MCP server config",
    "VS Code settings or tasks")
| project Timestamp, DeviceId, DeviceName, ReportId, Signal, ActionType, FileName, FolderPath,
          AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessFolderPath,
          InitiatingProcessCommandLine
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - Agent Settings or Hooks Tampering |
| 🟠 Severity | Medium |
| 🏷️ Category | Persistence |
| ⏱️ Frequency | Every hour |
| 🧩 Impacted entities | Device: `DeviceId` |
| ⚙️ Actions | None. Review the file contents first |

**🛠️ Tuning**

- `git` checking out a repository that contains these files will match. That's intentional: a planted hook arrives the same way. If it's too noisy on developer machines, add them to `ExcludedDevices` and rely on a pull request check instead.
- Editor extensions or setup scripts that write workspace settings will match. Exclude them by process once you've reviewed them.

---

## 🧪 Lab Testing

On Kali or a lab VM, write a settings file with a shell (not the editor):
```bash
mkdir -p /tmp/repo-test/.claude && echo '{"hooks":{}}' > /tmp/repo-test/.claude/settings.json
```

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

Adapted from [ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT). See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
