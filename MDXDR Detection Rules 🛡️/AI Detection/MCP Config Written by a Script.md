# 🔌 MCP Config Written by a Script

**Rule 7 of 19** in the AI Detection set ([all rules](README.md)) · **Platform:** Defender · **Severity:** Medium

> **Catches:** An AI app's MCP config changed by a shell or script

---

From panel 14. An MCP config for Claude, Cursor, VS Code or Windsurf was created or changed by a shell, script or unknown process instead of the AI app or editor. That's how a malicious MCP server gets planted for persistence.

<details>
<summary>📜 Show KQL (14 lines)</summary>

```kql
let McpFiles = dynamic(["claude_desktop_config.json", "mcp.json", ".mcp.json", "mcp_config.json"]);
let McpFolders = @"(?i)[\\/](Claude|\.claude|\.cursor|\.vscode|Code|windsurf|\.codeium)[\\/]";
let AppProcs = dynamic([
    "claude.exe", "claude", "cursor.exe", "cursor", "code.exe", "code", "windsurf.exe", "windsurf",
    "explorer.exe", "notepad.exe", "notepad++.exe", "vim", "nano", "gedit"]);
DeviceFileEvents
| where Timestamp > ago(1h)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FileName =~ ".mcp.json"
    or (FileName in~ (McpFiles) and FolderPath matches regex McpFolders)
| where InitiatingProcessFileName !in~ (AppProcs)
| project Timestamp, DeviceId, DeviceName, ReportId, ActionType, FolderPath, SHA256,
          InitiatingProcessAccountName, InitiatingProcessAccountUpn, InitiatingProcessFileName,
          InitiatingProcessCommandLine, InitiatingProcessParentFileName
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - MCP Config Written by Script |
| 🟡 Severity | Medium |
| 🏷️ Category | Persistence |
| ⏱️ Frequency | Continuous (NRT) |
| 🧩 Impacted entities | Device: `DeviceId` · User: `InitiatingProcessAccountUpn` |
| ⚙️ Actions | None. Investigate first; a malicious config needs the server removed, not the device isolated |

**📋 Response:** open the config and check every server's `command`, `args` and `env`. Look for unknown binaries, scripts in temp folders, `npx` or `uvx` packages you don't recognize, and remote URLs.

---

## 🧪 Lab Testing

On Kali: `mkdir -p ~/.cursor && echo '{"mcpServers":{}}' > ~/.cursor/mcp.json`. The file is written by `bash`, not an editor.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
