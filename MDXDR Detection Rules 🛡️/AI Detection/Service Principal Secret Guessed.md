# 🗝️ Service Principal Secret Guessed

**Rule 6 of 19** in the AI Detection set ([all rules](README.md)) · **Platform:** Sentinel · **Severity:** High

> **Catches:** Repeated bad client secrets, then a successful sign-in from the same IP

---

Five or more invalid client secrets for a service principal, then a successful sign-in from the same IP address. That's someone guessing or testing stolen secrets until one works.

<details>
<summary>📜 Show KQL (12 lines)</summary>

```kql
let MinFailures = 5;
let SecretFailCodes = dynamic(["7000215", "7000222"]);   // invalid / expired client secret
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(2h)
| summarize Failures = countif(ResultType in (SecretFailCodes)),
            Successes = countif(ResultType == "0"),
            FirstFailure = minif(TimeGenerated, ResultType in (SecretFailCodes)),
            LastSuccess = maxif(TimeGenerated, ResultType == "0"),
            Resources = make_set(ResourceDisplayName, 10)
         by ServicePrincipalName, ServicePrincipalId, AppId, IPAddress
| where Failures >= MinFailures and Successes > 0
| where LastSuccess > FirstFailure and LastSuccess > ago(1h)
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | ARTEX - Service Principal Secret Guessed |
| 🔴 Severity | High |
| ⏱️ Run every / Lookup data from | 1 hour / 2 hours |
| 🎯 Alert threshold | Number of results > 0 |
| 🧩 Entities | IP: `Address` = `IPAddress` · Cloud application: `AppId` = `AppId` |
| 📋 Custom details | `Failures`, `Successes`, `Resources` |
| 🏷️ Alert name format | `Secret guessed for {{ServicePrincipalName}} from {{IPAddress}}` |

**🛠️ Tuning**

- After a secret rotation, a misconfigured app may fail with the old secret before picking up the new one. That shows as failures then success from your own IPs, so add known app hosts to an allowlist.
- Needs the **Service principal sign-in logs** category enabled in Entra diagnostic settings.

**📋 Response:** rotate the app's secrets, review what it accessed after the success, and block the source IP.

---

## 🧪 Lab Testing

Request a token for a test app with a wrong client secret 5 times, then the right one, from the same machine.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
