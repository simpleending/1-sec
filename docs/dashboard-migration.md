# Dashboard migration in v0.6.7

## Feature lookup in the 0.7.0 preview

The v0.6.9 CLI lists terminal views with `1sec dashboard --views`. In builds with the new finder, use `1sec help find` to list terminal views and built-in modules without opening a report. Try `1sec help find:approval` for related views or `1sec help find:ai-analysis` for a module. Use `1sec help find:engine-parts` to locate a section of Live. The part after `find:` matches names, identifiers and selected coverage topics. Try `1sec help find:kernel`, `1sec help find:sidecar` or `1sec help find:gemini` for short explanations. Use a hyphen between words. The list describes the catalog. It cannot establish current activity or coverage.

In the web dashboard, expand **Find a feature** above the tabs. Search by name or identifier and select the indicated tab. In **Modules**, combine the name filter with a tier. The final tab is **Live** in the regular dashboard and **Models** in model preview.

1-SEC has two official dashboards. **The terminal dashboard is free:** run `1sec dashboard` beside your engine. **The hosted graphical fleet dashboard is paid:** sign into [1-sec.dev/dashboard](https://1-sec.dev/dashboard) with your fleet account. A hosted subscription is not required to inspect or operate your own engine. The engine no longer serves the embedded browser dashboard at `/ui/`. The old `1sec dashboard --web` flag prints this migration guidance and exits without opening a browser, making a network request or passing credentials to the website. Custom local clients may continue to use the authenticated engine HTTP API.

### Find a local view

Run `1sec dashboard --views`. Choose a view with `1sec dashboard --view NAME`. Use `--once` for one reading, `--refresh 15s` for a slower refresh, `--filter TEXT` to find fields or values, and `--once --raw` for the complete authorized response as JSON. The display limits long output; raw mode preserves the full bounded API response. Remote dashboard reads require HTTPS; loopback HTTP is allowed. Neither credentials nor private inventory are forwarded through redirects. Blank entries, unavailable services and partial data are not healthy results. If credentials expire or access is denied, the view does not reuse the last successful snapshot.

| Previously in the local browser | Terminal view | Other local command where useful |
|---|---|---|
| Overview | `overview` | `1sec dashboard --once --full` or `1sec status` |
| Alerts | `alerts` | `1sec alerts` |
| Modules | `modules` | `1sec modules` |
| Enforcement status | `enforcement` | `1sec enforce status` |
| Module response policies | `policies` | `1sec enforce policies` |
| Action history | `history` | `1sec enforce history` |
| Pending approvals | `approvals` | `1sec enforce approvals pending` |
| Approval history | `approval-history` | `1sec enforce approvals history` |
| Approval settings | `approval-settings` | Same live engine settings |
| Correlations | `correlations` | `1sec correlator` |
| Workload holds | `holds` | Includes exact revision, expiry and recorded denials |
| Threat summaries | `threats` | `1sec threats` |
| Collectors and metrics | `metrics` | `1sec dashboard --once --full` |
| Rust sidecar | `rust` | `1sec rust` |
| Archive | `archive` | `1sec archive status` |
| Durable audit | `audit` | Existing API reads unchanged |
| Escalation | `escalation` | Existing API reads unchanged |
| Webhooks | `webhooks` | `1sec enforce webhooks stats` |
| Dead letters | `dead-letters` | `1sec enforce webhooks dead-letters` |
| Token vault status | `vault` | No credentials are displayed by the status endpoint |
| Configuration | `config` | Running engine values are distinct from the local config file |
| Logs | `logs` | `1sec logs` |
| Connection and current permissions | `identity` | Same credential and role readback, not a new permission |

### Read a narrow or empty view

The current list has 24 named views. The table above maps 23 entries from the earlier interface. The additional `live` view groups reported modules, engine parts, alerts and log rows. Exposure has its own display outside this list.

In a narrow terminal a long title appears below its view name. The continuation belongs to the same entry. A wrapped row still represents one result. Machine-readable JSON keeps its original structure.

| Display | Meaning |
| --- | --- |
| No fields were reported. | The response was an empty object. |
| No rows were reported. | The response was an empty list. |
| No rows in this report. | The Live report included the required sections but contained no rows. |
| No displayed fields match. | The filter returned no matches in the displayed scope. Clear it to review the available rows. |
| No displayed rows match. | The Live report contained rows, but none matched the filter. |
| Display limited | The displayed result is partial. |
| Unavailable | The view could not show a current result. Earlier text in terminal history may be out of date. |

A reported zero, an unknown value and an empty report mean different things. None establishes whole-system coverage.

For a generic on-screen notice when a **new** high or critical alert first appears in the current polling window, run `1sec dashboard --view alerts --notify`. The foreground terminal can also ring its bell; support depends on the terminal. This is not an OS push notification or a background service. It checks the latest 100 high/critical entries independently of low-severity alerts. An incomplete report leaves the baseline unchanged, and a fully replaced window warns of a possible gap. It does not report old alerts at startup and stops with Ctrl+C. For enrolled inventory and advisories use `1sec dashboard --exposure --once --full`. See [exposure inventory](exposure-inventory.md) for coverage, finding exports and optional named-provider guidance.

### Read an already-saved report

An already saved file records a particular output, not the current state of the engine. The type of file matters:

| In the file | What it establishes, and what it does not |
|---|---|
| A JSON object with `format: 1sec-export-v1` and an `alerts` or `events` array | A versioned local export of the rows returned and selected for that output. This is not a signed source attestation or proof of complete historical coverage. |
| `total` in that export object | Number of rows in the exported array. Reader limits and filters can narrow the result; the alert module filter is applied to the returned rows. Do not interpret this number as all alerts ever recorded or an estate-wide count. |
| `exported` in that export object | UTC time when the CLI generated this output. It is not an event timestamp, the start or end of a measurement window, or evidence that the source is still up to date. |
| A row's `timestamp` | A timestamp carried with that reported record. It is not independently verified by the presence of the export envelope. |
| A raw dashboard response, a legacy bare event JSON array, CSV or SARIF | These use different output shapes; do not invent the versioned export count or generation timestamp if those fields are absent. |

For example, a fictional, successfully generated empty alert export can look like this:

```json
{
  "format": "1sec-export-v1",
  "alerts": [],
  "total": 0,
  "exported": "2026-01-01T12:00:00Z"
}
```

Here, zero means the exported selection contained no rows. It does not mean no alerts existed, no events were missed, or everything is healthy. If the expected array is missing, the file is malformed, or its count disagrees with the array, treat its contents as incomplete or unknown rather than substituting zero. An unavailable reader or a failed export is not a valid empty report.

A local export and a hosted Fleet check-in count are different evidence scopes. Neither the existence of a saved file nor the presence of a check-in proves the other was delivered. Treat exported records as private even when secret redaction has occurred; a saved file can still contain identifying information.

### Intentional changes stay on the engine

A view refresh never changes policy, acknowledges a finding or calls a provider. The original engine authorization applies to all writes, including named roles when configured. A viewing credential does not gain operational access. Changes to a live policy are not automatically persisted to disk.

| Existing operation | Terminal workflow |
|---|---|
| Enable or disable dry run | `1sec enforce dry-run on` / `off` |
| Enable or disable a module policy | `1sec enforce enable MODULE` / `disable MODULE` |
| Approve or reject one pending action | Read `approvals`, then `1sec enforce approvals approve ID` / `reject ID`. The engine determines the actor from authentication. |
| Change the approval threshold | Inspect `approval-settings`; use `1sec dashboard --action approval-threshold --value VALUE --confirm` (DISABLED, LOW, MEDIUM, HIGH, CRITICAL). This can change what runs without review; verify the resulting settings. |
| Reload the existing local engine configuration | `1sec dashboard --action reload-config --confirm`; inspect local config and status afterward. |
| Pause or release one enrolled gateway workload | Read `holds`; use `1sec dashboard --action pause-hold --target NAME --revision CURRENT --confirm` or `release-hold`. A hold affects only that workload's grants for new gateway requests; it is not a host process stop. Stale revisions fail. |
| Record an advisory review | Read `--exposure --once --full` for the ID and revision. `1sec dashboard --action review-finding --target ID --revision REV --value snoozed --reason "Awaiting vendor update" --days 7 --confirm` records an expiring review. Use `acknowledged` instead for acknowledgement or `--value open` without a reason/duration to reopen. No software, policy or evidence is changed. Recheck after expiry or a change in evidence. |

The new `--action` path accepts one named local action at a time, requires a local engine credential and explicit confirmation, and refuses a non-loopback engine or redirects. It is not a general HTTP client. If a request times out, inspect the current state before repeating it. Paid fleet views do not acquire local policy controls or access to private device reports by virtue of enrollment. Do not send an engine credential to the fleet dashboard.
