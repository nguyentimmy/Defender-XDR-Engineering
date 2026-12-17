# 🔁 Sentinel As Code

Treat Microsoft Sentinel content like application code. Analytics rules, hunting queries, watchlists, workbooks, parsers and playbooks live in GitHub, every change goes through a reviewed pull request, and a **CI/CD pipeline** deploys it to the workspace. The portal stops being where content is written and becomes where it runs.

| 📁 Folder | What's in it |
| --- | --- |
| 🔁 [Detection as Code](Detection%20as%20Code/) | SOP for GitHub to Sentinel: repo layout, connecting Sentinel Repositories, PR review, rule lifecycle and the 30–60 day review. Also as a [PDF](Detection%20as%20Code/Detection_as_Code_SOP.pdf) |

---

## 🎯 Why do it

| Without it (portal only) | With Sentinel As Code |
| --- | --- |
| Rules edited live, no record of who changed what | Every change is a commit with an author, a reason and a reviewer |
| A bad edit is hard to undo | Roll back by reverting the PR |
| Each workspace drifts on its own | Same content deployed to dev, test and prod from one source |
| Tuning knowledge lives in people's heads | Thresholds, exclusions and response steps are documented next to the query |
| No testing before a rule goes live | Checks run on every PR before anything reaches the SIEM |

---

## 🏗️ Pipeline at a glance

```mermaid
flowchart LR
    A[✍️ Author<br/>branch + rule JSON] --> B[🔀 Pull request]
    B --> C[🧪 CI checks<br/>JSON, ARM, KQL]
    C --> D[👀 Peer review]
    D --> E[✅ Merge to the<br/>deploy branch]
    E --> F[🚀 CD: GitHub Actions<br/>Sentinel Repositories]
    F --> G[🛡️ Sentinel workspace]
    G --> H[📈 Verify + monitor<br/>health, alerts, drift]
    H -.tuning.-> A
```

| Stage | 🔁 CI/CD term | What happens |
| --- | --- | --- |
| ✍️ Author | Develop | Write or change the rule on a feature branch, as an ARM template with a fixed GUID |
| 🔀 Pull request | Change request | Describe the change, link the ticket or hunt that justified it |
| 🧪 Checks | Continuous integration | Automated validation of JSON, ARM schema and KQL (see below) |
| 👀 Review | Approval gate | A second analyst checks logic, noise, entity mapping and response steps |
| ✅ Merge | Release | Merging to the deploy branch is the release; nothing else deploys |
| 🚀 Deploy | Continuous delivery | The Sentinel Repositories workflow deploys only what changed |
| 📈 Verify | Monitor | Confirm the rule ran, check `SentinelHealth`, watch alert volume for a week |

---

## ⚙️ How the pieces fit

| 🧩 Component | Role |
| --- | --- |
| **GitHub repo** | Source of truth. One file per rule, watchlist or workbook |
| **Deploy branch** | The branch Sentinel watches (often `main`). A merge here triggers a deployment |
| **Sentinel Repositories** | Sentinel's built-in CI/CD connection. Creates the workflow, the deploy script and the Azure identity for you |
| **GitHub Actions workflow** | Runs on every push to the deploy branch; logs in to Azure and deploys the templates |
| **Service principal + OIDC** | Federated credential, so no client secret is stored in GitHub. Needs **Microsoft Sentinel Contributor** on the workspace |
| **`sentinel-deployment.config`** | Controls what gets deployed: exclusions, priority order and per-workspace parameter files |
| **Smart deployment** | Tracks file hashes and redeploys only changed files, so a big repo still deploys in minutes |

### 📦 Supported content types

Analytics rules, automation rules, hunting queries, parsers, playbooks, workbooks, watchlists and Defender XDR custom detection rules.

### 🗂️ Suggested repo layout

```text
Sentinel-As-Code/
├── AnalyticsRules/
│   ├── AI/
│   ├── Cloud/
│   └── Standard/
├── HuntingQueries/
├── Watchlists/
├── Workbooks/
├── Playbooks/
├── Parsers/
└── sentinel-deployment.config
```

### 📝 `sentinel-deployment.config`

```json
{
  "prioritizedcontentfiles": ["Watchlists/BreakGlassAccounts.json"],
  "excludecontentfiles": ["Docs", "Scripts"],
  "parameterfilemappings": {
    "<workspace-id>": { "AnalyticsRules/Standard/Mass-File-Encryption.json": "Parameters/prod.json" }
  }
}
```

- **prioritizedcontentfiles:** deploy first, e.g. watchlists that rules depend on.
- **excludecontentfiles:** path prefixes the pipeline skips. Exclude any folder holding JSON that isn't Sentinel content, or the deploy fails trying to deploy it.
- **parameterfilemappings:** different parameter files per workspace (thresholds, exclusion lists).

---

## 🧪 CI: quality gates on every pull request

Sentinel Repositories only deploys; it doesn't test. Add a separate PR workflow so broken content never reaches the deploy branch:

| ✅ Check | Catches |
| --- | --- |
| JSON parses | Syntax errors from hand edits |
| ARM schema / [ARM-TTK](https://github.com/Azure/arm-ttk) | Missing properties, wrong API versions |
| KQL syntax ([Kusto.Language](https://www.nuget.org/packages/Microsoft.Azure.Kusto.Language)) | Typos, broken pipes, unbalanced brackets |
| KQL schema check | Columns or tables that don't exist, type mismatches |
| Unique, fixed rule GUIDs | A rename creating a duplicate rule instead of updating the existing one |
| Entity mappings: 1–10 entries, or the key omitted | Deploy failure "EntityMappings length should be between 1 and 10" |
| Custom details are strings | Deploy failure on boolean or numeric values |
| No secrets or environment IDs | Subscription IDs, tenant names, keys committed by accident |

Make the checks a **required status check** with branch protection, so a PR can't merge until they pass.

---

## 🌍 Environments and promotion

| Environment | Branch | Workspace | Purpose |
| --- | --- | --- | --- |
| 🧪 Dev | `dev` | Lab workspace | Try new rules; fire them with attack simulations |
| 🔍 Test | `test` (optional) | Staging workspace | Run against real-shaped data, measure noise |
| 🛡️ Prod | `main` | Production workspace | Merge only after dev or test results look right |

Promote by merging `dev` → `main` through a PR. Each workspace gets its own Sentinel Repositories connection on its own branch, and `parameterfilemappings` handles values that differ (thresholds, allowlists).

---

## ↩️ Rollback

- **Bad rule logic:** revert the PR. The pipeline redeploys the previous version, same GUID, updated in place.
- **Rule too noisy:** set `"enabled": false` in a PR rather than deleting it, so history and tuning notes stay.
- **Retiring a rule:** deleting the file does **not** delete the rule in Sentinel. Disable it through a PR first, then remove it from the workspace and the repo.

---

## 🧭 Drift: when someone edits in the portal

- Portal edits aren't written back to GitHub. The next deploy of that file **overwrites** them.
- Treat the repo as the only place to make changes, and limit who has Sentinel Contributor in production.
- To catch drift, compare `lastModifiedUtc` on rules with the repo's last commit, or export the rules on a schedule and diff them.

---

## 📈 Verify after every deploy

- ✅ GitHub Actions run is green, and the run summary lists the files it deployed.
- 🩺 `SentinelHealth` shows the rule running without failures.
- 🔔 Alert volume over the first week looks as expected; tune through a PR if not.
- 🧪 For new rules, fire them once in the lab with an attack simulation to prove they alert.

---

## ⚠️ Gotchas learned the hard way

- **Excluded paths are prefixes.** A missing exclusion makes the pipeline try to deploy any JSON it finds (themes, reports) and fail.
- **Fixed GUIDs matter.** Generate the rule ID once (e.g. a UUIDv5 from the rule name) and never change it, or each deploy creates a new copy.
- **Workflows started by `GITHUB_TOKEN` don't trigger other workflows.** A bot push to the deploy branch won't start a deployment; add `workflow_dispatch` to the deploy workflow and start it explicitly.
- **`workflow_dispatch` must exist on the default branch** for GitHub to let you start the workflow, even if it runs on another branch.
- **Workbooks:** use a fixed workbook ID so every deploy updates the same workbook in place, and strip `fallbackResourceIds` / `crossComponentResources` before publishing a workbook anywhere public.
- **Watchlists deploy before the rules that use them**; list them in `prioritizedcontentfiles`.

---

## 📚 References

- [Deploy custom content from your repository (Microsoft Learn)](https://learn.microsoft.com/en-us/azure/sentinel/ci-cd)
- [Manage custom content with repository connections (Microsoft Learn)](https://learn.microsoft.com/en-us/azure/sentinel/ci-cd-custom-deploy)
- [Detection as Code SOP](Detection%20as%20Code/)
