# What the 16-module checkpoint proves

**Scope:** the 16 built-ins registered by the engine at v0.6.7, commit `682d0ca6b563733f607200a840232e5303c45a13`. A module being registered does not mean its inputs are available, the observed system is healthy, or a protective action was taken.

The [per-module ledger](module-acceptance.csv) lists the canonical runtime name, source package, in-process input dependency, two receipt outcomes, known limit and pending gate for every built-in. The fixture contract is `internal/builtin/inputs_test.go:TestInputEvidenceCatalog`. The examples are supplied, fictional records, not an inventory collected from hosts. None requires a model account, an external provider, an active network sensor, a customer dataset or a running response engine.

## Comparing results across releases

A catalog entry establishes a name. The historical examples below describe a specific input and its expected display. For a later release, record the exact package, module ID, input scope, expected result, observed result and supporting evidence separately for each of the 16 modules. Keep missing, unsupported and untested cases visible.

For a product comparison, identify the edition, platform, workload, measurement window, optional components and comparable quality limits on both sides. Report missing results and repeated trials. Published hardware requirements and test samples alone cannot establish an advantage in accuracy, cost or speed.

## Reading the results

- **Reported** means the selected fields arrived in an acceptable form, not that their producer is trusted, the field values are independently verified, or all assets are covered. A receipt is not an alert.
- **Missing, truncated, unavailable, stale and inconsistent** preserve different reasons not to infer a result. Before any matching input there is no receipt at all. In particular, missing audio does not produce an identity or media-authenticity verdict.
- Each isolated built-in starts, receives two fictional inputs through the router, and stops. Remote AI is absent; the analysis engine uses its local correlation-only constructor. Filesystem watching is disabled for this contract. It does not prove default installation behavior, provider compatibility, end-to-end ingest, or fleet/UI rendering.
- Each complete fixture is a specified normal case, not a statistically representative evaluation. Missing evidence may legitimately generate *advisory* notices. Severity, authority to act and evidence completeness are different. Do not call a missing-evidence notice proof of compromise or count an absent source as a true negative.

## Lifecycle and operator expectations

If a later module fails to start, the registry must stop earlier successful modules in reverse startup order, stop dispatch to that partial set, preserve the original failed-start error, and make subsequent shutdown safe. Disabled, failed and not-yet-started modules must not receive a stop intended for successfully started ones. A module that allocates resources and then returns an error remains responsible for its own partial initialization. A stop error is logged; clearing the registry's routing state is **not** proof that every external resource was released. The CLI already attempts shutdown when engine startup returns an error; this tighter guarantee also covers direct users of the registry.

## Release gates not measured by this checkpoint

| Gate | Required evidence before making a broader claim |
|---|---|
| Decision quality | Representative licensed benign cohorts, separately labelled outcomes, abstentions and per-cohort denominators, with a held-out evaluation. Include ordinary traffic, software updates and scheduled jobs. Publish precision, recall where measurable, false alerts per asset-day and confidence intervals by module. Two examples cannot establish any of these rates. |
| Footprint and latency | On a matched 2-vCPU/2-GiB Linux VM, compare candidate vs v0.6.7: idle, steady 100 events/s, then 500/s for 60 s. Five repetitions per profile plus a 24-hour soak. Publish process-tree RSS, CPU/event, disk, accepted-to-visible p95, losses, backlog and drain time. Proposed core-only thresholds: steady p95 ≤2s, incremental RSS ≤64 MiB, CPU/event regression ≤15%, and no unaccounted losses. These are targets, not reported measurements. |
| Compatibility and operations | Repeat with real authorized, disclosed sources per supported OS, explicit permission loss, restart, and accurately counted stale or unavailable feeds. Check the signed-distribution installation and upgrade independently. Unmeasured platforms and inputs remain unknown. |
| External features | AI explanations, provider quotas, cloud accounts, Rust sidecar, integration gateways, and recovery/tooling have separate opt-in gates. Platform support or production readiness cannot be inferred from these local contracts. |

### A partial delegation is not a failed verification

When a delegated-identity event contains only agent/tenant labels (or no fields), the agent module emits one informational, observation-only missing-evidence notice. It does not grant authority. An explicit grant field, including an empty or malformed value, or an unrecognized future field follows the normal validation path. This distinction changes the reporting of label-only records, not checks for actual operations or the conditions for a valid grant.

For these exact fictional records, the expected notices per complete/incomplete pair are: M05 supplies two missing-evidence notices on the incomplete record; M08 has one unavailable-audio receipt for each record; M11 has one missing-evidence notice on the incomplete record; M13 has one incomplete-inventory receipt on the incomplete record. The other 12 pairs have no notices. All six notices refer to their input and are observation-only. This is an assertion on a small, public regression corpus, not a measured product-wide rate.

Reproduce with Go 1.26.12 and the pinned dependencies:

```sh
go test -count=3 -run '^(TestInputEvidenceCatalog|TestInputEvidenceGrantMatching|TestModuleStartupRollsBackOnlySuccessfulStarts|TestModuleRegistry_.*|TestDelegationReportQuality)$' ./internal/core ./internal/builtin ./internal/modules/aicontainment
```
