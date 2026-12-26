# Exposure inventory
Answer two separate questions: which *enrolled assets have reported*, and which observed versions match the advisories the operator supplied? A zero count with no reports or an out-of-date feed is not an all-clear. No probe, exploit, remote discovery, automatic patch or quarantining is performed.

## What a connection tells you

A connection to the server does not establish which software a device runs. The report describes enrolled assets, versions supplied by the inventory and the advisory snapshot in use. Runtime Watcher is a separate module. A recent engine check-in does not date either snapshot.

| Label in a findings export | What to check next |
|---|---|
| Fixed version published | Compare the reported build with the vendor notice for that edition and support channel. A backported repair may keep an older version number. Confirm installation separately. |
| Vendor mitigation published | Read the current vendor notice. Keep the workaround and the repair status separate. |
| No known fix | This snapshot contains no known fix. Review any vendor workaround and record who will recheck the notice and when. |
| Fix unknown | Information is missing. Verify the source record before concluding that a patch is unavailable. |

An outdated version alone cannot establish that a specific advisory applies. If the version is absent, the evidence is stale or the sources disagree, preserve that uncertainty. An empty page after the last result still has a reported total.

## Enable on one engine
Add the following section to that engine's existing configuration, using credentials and an operating-system-private state directory. Disabled by default. A second tenant must use a separately credentialed engine and a separate state directory; report tags cannot switch its tenant.
```yaml
exposure:
  enabled: true
  tenant: demo-team
  assets:
    - {id: sample-host, kind: host}
    - {id: sample-image, kind: image}
    - {id: sample-device, kind: device, sensor_id: enrolled-sensor}
  feeds:
    - {name: vendor, authority: vendor, ecosystems: [npm]}
  share_fleet_counts: false
```
Restart the instance under your normal deployment process. The terminal inventory view requires a configured engine credential even on a loopback connection when other pages allow open reads. Read credentials can inspect; alert-triage operators can review; policy administrators import. The UI does not purport to inventory every physical device attached to a server.

### Read it in the terminal or paid fleet dashboard

Run `1sec dashboard --exposure --once` for a plain snapshot. Omit `--once` to refresh. Add `--full` for vendor evidence, fix instructions when known, and finding/revision IDs. Filter a page with `--query`, `--asset` or `--status`; choose `--sort` and use `--limit`/`--offset` for the next page. Example: `1sec dashboard --exposure --once --full --status affected --sort severity --limit 5`. There is no automatic inference or remediation. A fresh inventory is not proof of advisory coverage.

For machine-readable local output use `1sec exposure --view findings --limit 5` or `--view components`. Keep exports private; they may identify your infrastructure. On the paid website the enrolled-device instance card can show aggregate counts only when explicitly shared and recently reported. No component, version, source link, asset identifier from the inventory, vendor diagnosis or local review note is sent by this feature. If coverage is missing or expired, check the engine from your terminal.



## Supply evidence
Post an authenticated JSON request to `/api/v1/exposure/inventory`. Include `tenant`, enrolled `asset`, `format`, UTC `observed_at`, the evidence `document` and whether this is a `complete` report. An incomplete report cannot prove an earlier component was removed.
```json
{"tenant":"demo-team","asset":"sample-host","format":"npm-lock","observed_at":"2026-12-22T12:00:00Z","complete":true,"document":{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"1.0.0"}}}}
```
Use current observations; the timestamp above is illustrative. Supported inputs include CycloneDX JSON, SPDX 2 JSON, npm v2/v3 lockfiles, Composer/Cargo lockfiles, pinned pip requirements, supplied Debian/RPM/Alpine package metadata, structured component records, digest-bound OCI inventory, and explicitly reported device firmware. The managed-device path checks the configured sensor/asset binding. An image manifest alone describes layers, not installed packages: that coverage stays partial. Unknown versions and unsupported namespaces remain unknown or unreviewed. Optional platform readers inspect selected local inventory only; no other hosts are queried.

Post a configured feed name and a normalized `onesec.advisory-snapshot/1` envelope to `/api/v1/exposure/advisories`. The envelope contains `format`, configured `feed`, `generated_at`, `complete`, and OSV-style `advisories` (or the catalog format supported by the configured feed). Snapshots are operator-supplied: this is not a feed subscription or a guarantee that every CVE is represented. Use vendor/distribution evidence where available, especially for backported fixes. A CISA KEV listing prioritizes an existing match; it does not prove this asset is affected. HTTP requests, including the envelope, are limited to one MiB; an administrator may configure a local feed file for larger snapshots (32 MiB maximum). Feed paths, enrollment and asset-level findings stay local.

## Apply VEX statements
List local OpenVEX or CycloneDX VEX files and the enrolled assets each one speaks for. Paths must be absolute. The files are read when the engine starts, and an unreadable or unrecognized file stops the inventory from opening.
```yaml
exposure:
  vex:
    - {path: /etc/1sec/vendor.openvex.json, assets: [sample-host]}
```
`not_affected` (with a justification) marks a matching finding not affected, and `fixed` marks it remediated. `affected` and `under_investigation` add a note and leave the status alone. When statements disagree, the newest wins; a tie takes the more cautious one. A statement without a usable product, vulnerability or reason is skipped and counted in the summary. Removing a file restores what the advisories say. A VEX statement is the author's claim; 1-SEC does not test it.

## Read and review
Use `1sec exposure` for JSON coverage, `1sec exposure --view findings --asset sample-host` to inspect matching, and `--view components` for reported components. Use `ONESEC_API_KEY` through your existing secret mechanism. Confirmed affected, no known fix, needs review, withdrawn, stale and unsupported evidence are distinct. Fixes and mitigations derive only from available advisory evidence. Acknowledgments and snoozes require a reason and expiration; changed evidence requires a new review. They acknowledge, not repair. A new trusted observation is necessary to mark an earlier problem remediated.

Fleet telemetry is off by default. On an enrolled instance, explicit opt-in adds seven integer totals to its normal heartbeat: enrolled, fresh, partial, stale, not reported, affected assets, and open findings. It does not upload component identities, versions, finding details or feed URLs. Scope, timestamps and counts are validated by the receiving endpoint. A missing or stale heartbeat means unknown coverage, not zero vulnerabilities. No customer or production or provider workflows were used for the candidate tests.

### Review a finding without changing the evidence

In `1sec dashboard --exposure --once --full`, inspect the applicability reasons, source references, decision expiry and current revision. Record an acknowledgement, snooze or reopen using the confirmed local command in the [dashboard migration guide](dashboard-migration.md). The engine enforces identity, role, expiry and current evidence revision. Review decisions do not patch a machine, change the feed or call an AI provider.
