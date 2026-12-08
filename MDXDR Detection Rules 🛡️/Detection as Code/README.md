# 🔁 Detection as Code SOP: GitHub to Sentinel

📄 PDF version: **[Detection_as_Code_SOP.pdf](Detection_as_Code_SOP.pdf)**

## 🎯 Purpose and scope
All Microsoft Sentinel detection rules live in a GitHub repository and deploy to Sentinel automatically when a reviewed change is merged. **GitHub is the single source of truth:** no rule is created or edited directly in the Sentinel portal.

This gives a reviewed, versioned and repeatable way to build and maintain detections:
- 🕓 **Version history:** every change shows who made it, when and why, and can be rolled back.
- 👀 **Peer review:** no rule reaches production without an approved pull request.
- 🔒 **Consistency:** Sentinel always matches the repo, with no drift from manual portal edits.
- ⚡ **Faster updates:** Claude drafts new and updated rules for new TTPs, IOCs and coverage gaps, and an analyst approves them.

> **Scope:** Sentinel analytics rules, hunting queries and workbooks in your Sentinel workspace. Automation rules and playbooks can be added later.

## 🔄 Detection lifecycle
Stages 1, 2, 3 and 5 are required for every rule. Stages 4, 6 and 7 are optional and used where they add value.

| Stage | What happens | How we do it | Required |
|---|---|---|---|
| 🔎 1. Research | Decide what to detect: new TTPs, threat intel, incidents, MITRE ATT&CK gaps | Claude review every 30–60 days, plus analyst requests | ✅ Yes |
| ✍️ 2. Develop | Write the rule as code | Claude drafts the rule on a branch in GitHub | ✅ Yes |
| 👀 3. Review | Check the logic, fields and expected noise | Pull request approved by an analyst | ✅ Yes |
| 🧪 4. Test | Confirm the rule fires on real attack behavior | Atomic Red Team or red team tooling, for high-priority rules | ➖ Optional |
| 🚀 5. Deploy | Push to production | Sentinel Repositories deploys on merge to `main` | ✅ Yes |
| 📈 6. Monitor and tune | Track alert volume, true and false positives; tune noisy rules | Detection health panel or the 30–60 day review | ➖ Optional |
| 🗑️ 7. Retire | Remove outdated, duplicate or silent rules | Flagged in the 30–60 day review, removed by PR | ➖ Optional |

## 👥 Roles and permissions
| Role | Who | Can do |
|---|---|---|
| 🛡️ Detection owner | Security engineer | Owns the repo, approves and merges PRs, runs the 30–60 day review |
| 👀 Reviewer | Second security analyst or engineer | Reviews and approves PRs |
| 🤖 Claude | AI assistant connected to GitHub | Drafts rules and opens PRs only; cannot merge to `main` or deploy |
| ⚙️ Deployment service principal | Created by Sentinel Repositories | Deploys merged content to Sentinel through GitHub Actions |

> ⚠️ Setting up Sentinel Repositories needs **Owner** on the Sentinel resource group, or **User Access Administrator** plus **Microsoft Sentinel Contributor**.

## ⚙️ One-time setup

### 1️⃣ Create the GitHub org and repo
1. Create a **GitHub Enterprise** organization for your company, with SSO through Entra ID.
2. Create a private repo named `sentinel-detections`.
3. Add the folder structure below and a short README.

```
sentinel-detections/
├── AnalyticsRules/
│   ├── Identity/
│   ├── Endpoint/
│   ├── Email/
│   └── Cloud/
├── HuntingQueries/
├── Workbooks/
├── sentinel-deployment.config
└── README.md
```

> Rules are stored as **ARM templates (JSON)** or **Bicep**. Plain YAML is not supported by Sentinel Repositories.

### 2️⃣ Protect the main branch
1. Go to **Settings → Branches → Add branch protection rule** for `main`.
2. Turn on **Require a pull request before merging** with at least **1 approval**.
3. Turn on **Require status checks to pass** once the validation workflow exists.
4. Block direct pushes and force pushes to `main`.

### 3️⃣ Export existing rules
1. In Sentinel, go to **Analytics**, select the existing rules and click **Export**.
2. Commit the exported ARM JSON files into the matching `AnalyticsRules/` folders.
3. This makes the repo match what is running today before automation starts.

### 4️⃣ Connect Claude to GitHub
1. Connect the GitHub connector in Claude to the `sentinel-detections` repo.
2. Limit its access to creating branches and opening pull requests. It must not be able to merge to `main`.

### 5️⃣ Connect the repo to Sentinel
1. Open **Microsoft Sentinel → Content management → Repositories** (Azure portal, your Sentinel workspace).
2. Click **Add new**, choose **GitHub**, sign in and authorize the Microsoft Security DevOps app.
3. Select the `sentinel-detections` repo and the `main` branch.
4. Choose the content types: **Analytics rules**, **Hunting queries**, **Workbooks**.
5. Save. Sentinel creates a **GitHub Actions workflow** and a service principal secret in the repo.

### 6️⃣ Test the pipeline
1. Open a PR with one small test rule, set to disabled.
2. Approve and merge it.
3. Confirm the GitHub Actions run passed and the rule appears under **Analytics** in Sentinel.
4. Delete the test rule in Sentinel and remove the file from the repo.

## 🛠️ Day-to-day workflow: new or updated rule
1. **Request:** an analyst or the 30–60 day review identifies a detection need (new TTP, IOC, incident lesson, ATT&CK gap).
2. **Draft:** ask Claude to write the rule. Claude creates a branch (for example `rule/password-spray-vpn`), adds the ARM template in the right folder and opens a PR.
3. **Required rule metadata:** display name, description, severity, MITRE ATT&CK tactic and technique, query frequency and period, entity mapping, and owner.
4. **Review the PR:**
   - KQL runs without errors in Sentinel Logs and uses the correct table and field names.
   - Expected alert volume is reasonable over the last 7–30 days.
   - Severity and ATT&CK mapping are correct.
5. **Test (optional):** for high-priority rules, run an attack simulation on a test device and confirm the rule fires.
6. **Merge:** an approver merges the PR into `main`.
7. **Deploy:** GitHub Actions deploys the change to Sentinel automatically. Confirm the run passed.
8. **Soft launch:** new rules start at low severity, or with incidents off, for 1–2 weeks. Raise severity through a PR once the rule proves accurate.

> 🗑️ To **retire** a rule, set `"enabled": false` in its template through a PR. Deleting the file alone does not remove the rule from Sentinel.

## 📅 30–60 day review
Every 30–60 days, the detection owner runs a review with Claude and turns the results into PRs.
1. Ask Claude to review the repo against current threats: new TTPs, recent advisories, IOCs, and lessons from recent incidents (for example password spray, RFQ phishing).
2. Check MITRE ATT&CK coverage and list the biggest gaps.
3. **Optional:** pull alert volume per rule and how incidents were closed (true positive, false positive, benign) to find noisy rules.
4. **Optional:** flag rules that never fire, are duplicated or are out of date.
5. Claude opens PRs for new rules, tuning changes and retirements.
6. Review and merge each PR through the normal workflow.
7. Note the review date, changes made and open items in the tracking ticket.

## 🚧 Rules and guardrails
- 🚫 **No portal edits.** All changes go through GitHub. A portal edit is overwritten the next time that file deploys.
- 🙋 **Humans approve every change.** Claude drafts and opens PRs; only an analyst merges.
- 🤖 **Review AI-written rules.** Check the KQL logic, field names and noise before merging.
- 🔑 **No secrets in the repo.** Never commit keys, passwords or client data.
- 🗑️ **Deleting a file does not delete the rule.** Disable it in the template through a PR, then delete it in Sentinel if needed.

## 🩺 Troubleshooting
| Problem | Fix |
|---|---|
| ❌ GitHub Actions run failed | Open the run log in GitHub, fix the template (usually invalid JSON or a missing field) and push again |
| 👻 Rule merged but not in Sentinel | Check the file is in a folder and content type selected in Repositories, and that the run passed |
| 🔀 Rule changed in Sentinel but not in GitHub | Someone edited it in the portal. Copy the change into the repo through a PR, or redeploy from the repo |
| 🔐 Deployment permission error | The service principal secret may have expired. Reconnect the repo in Sentinel Repositories |

## 📚 Sources
- [Deploy custom content from your repository (Microsoft Learn)](https://learn.microsoft.com/en-us/azure/sentinel/ci-cd)
- [Manage custom content with repository connections (Microsoft Learn)](https://learn.microsoft.com/en-us/azure/sentinel/ci-cd-custom-deploy)
