<div align="center">
  <img src="https://1-sec.dev/optic/share.jpg" alt="1-SEC — One binary. 16 modules. Open-source threat detection." width="100%">

  <h1>🛡️ 1-SEC</h1>
  <p><strong>One binary. Connected security signals.</strong></p>
  <p><a href="docs/security-updates/2026-12-26-v0.7.0.md"><strong>v0.7.0</strong> &middot; Stability and dashboard changes</a></p>
  <p><a href="docs/security-updates/2026-12-25-v0.6.9.md"><strong>v0.6.9</strong> &middot; What changed and how to upgrade</a></p>
  <p>16 modules in the main engine. Recommended Rust bundle or standalone download.<br/>
  Connect telemetry for local detection and configurable response across security layers.</p>

  <p>
    <a href="https://github.com/simpleending/1-sec/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-AGPL%20v3-blue.svg?style=flat-square" alt="License"></a>
    <a href="https://golang.org/"><img src="https://img.shields.io/github/go-mod/go-version/simpleending/1-sec?style=flat-square&color=blue" alt="Go Version"></a>
    <a href="https://github.com/simpleending/1-sec/releases"><img src="https://img.shields.io/github/v/release/simpleending/1-sec?style=flat-square&color=orange" alt="Release"></a>
  </p>

  <p>
    <a href="https://1-sec.dev">Website</a> ·
    <a href="https://1-sec.dev/docs">Docs</a> ·
    <a href="https://1-sec.dev/docs/agent-setup">Agent setup</a> &middot;
    <a href="https://1-sec.dev/pricing">Enterprise</a> ·
    <a href="https://1-sec.dev/dashboard">Dashboard</a>
  </p>
</div>

---

## What is 1-SEC?

1-SEC is an open-source (AGPLv3) security telemetry and response engine. Its modules share a NATS JetStream event bus in **one operational binary**, with an optional Rust sidecar. Protection depends on relevant trusted telemetry, an enforcing integration where prevention is required, configured policies and operating-system privileges.

- **Starts with defaults** — connect telemetry and configure response before relying on protection
- **One-download Rust bundle** — managed scanner plus the main engine; standalone executable also available
- **Privacy first** — your data stays on your server; cloud features are opt-in
- **AI is optional.** Local rules and correlation run independently. [Local advisory](docs/local-advisory.md) and remote routes require explicit selection.

Security intelligence reviews include verified code changes and regression checks. See the [October 13 implementation notes](docs/security-updates/2026-10-13.md) for SAML structure detection, agent identity checks, and exfiltration hardening.

Use the [published release catalog](https://github.com/simpleending/1-sec/releases) to choose a signed package. If the version you want is not listed with a verifiable package for your platform, keep your last verified build.

**Standalone package.** The [standalone recipe](docs/standalone-package.md) targets one engine executable with all 16 built-ins. With the supplied defaults, it needs no separate language runtime, database or broker. The recommended [Rust bundle](docs/sidecar-bundles.md) adds a second executable. See the [native package checks](docs/release-draft-verification.md#native-archive-checks) for the evidence required on each platform.

## What’s new in v0.7.0

The terminal handles narrow screens and empty views. The companion website distinguishes missing check-in times from future dates and adds a table for comparing instances with similar names. See the [release notes](docs/security-updates/2026-12-26-v0.7.0.md) for details. The download examples below are for earlier releases. Use the [published release list](https://github.com/simpleending/1-SEC/releases) to check availability.

### Previously in v0.6.9

**Harder to hide from.** A flood of loud attacks can no longer push out the one alert that matters. `1sec alerts` shows repeats as one row with a count, and `--same` marks them together.

**Blocks that hold on Linux.** A block also covers containers, and `disable_user` also stops sign-ins with an SSH key. `1sec status` says in plain words whether 1-SEC would block an attacker now, and if not, why.

**Find all 16 modules.** Both dashboards list the full catalog. The terminal reads the selected engine. Hosted Fleet shows the most recent shared reports from eligible instances. Missing reports leave coverage unknown. Slack, Discord and Teams get readable messages.

Read the [v0.6.9 release notes and upgrade checks](docs/security-updates/2026-12-25-v0.6.9.md).

### Previously in v0.6.8

**Protection from the first start.** Plain `1sec up` watches programs and sign-ins. With administrator rights it blocks an internet address for one hour after many wrong passwords. It never blocks private network addresses, and `1sec enforce undo ADDRESS` removes a block. To get warnings only, use `1sec up --watch-only`.

**Let your AI assistant help.** Tell it: Run `1sec agent` and look after 1-SEC for me. It then reads and explains alerts, and is told to ask you before it changes protection.

Alerts and events now survive a crash, and every alert has its own next steps. Read the [v0.6.8 release notes and upgrade checks](docs/security-updates/2026-12-23-v0.6.8.md).

### Previously in v0.6.7

Read the [v0.6.7 release notes](docs/security-updates/2026-12-23-v0.6.7.md) or [set up enrolled-asset inventory](docs/exposure-inventory.md). The terminal dashboard distinguishes affected components from unreported devices and unknown advisory coverage. It can show a vendor’s fix or workaround without applying it. Authorized operators can optionally request [provider guidance](docs/exposure-provider-architecture.md); it never decides what is affected.

```console
1sec dashboard --exposure --once --full
```

**Two official dashboards.** Run `1sec dashboard` for the free local terminal. Use the [paid hosted fleet dashboard](https://1-sec.dev/dashboard) for connected instances. The old embedded `/ui/` browser was removed; engine APIs remain available for your own local UI. [Migrate existing views and operator controls](docs/dashboard-migration.md).

### Previously in v0.6.5

[Read the v0.6.5 release notes and recovery steps](docs/security-updates/2026-12-22-v0.6.5.md).

In `1sec console`, type `/file-history` or `/workload-holds` to open a read-only guide. The console never executes the instructions. Use `1sec dashboard --once --full` for a live snapshot. If the correlator has not started, its coverage is unknown.

Investigating files that come back after removal? The [activity and workload guide](docs/security-updates/2026-12-22-activity-and-holds.md) covers scoped process and file relationships, the optional Rust index and time-limited gateway pauses. Review evidence in `1sec correlator`, `1sec dashboard --once --full` or `1sec dashboard --view correlations --once`. File matches alone never trigger enforcement.

Version 0.6.5 adds `1sec protect` for planning log inputs and optional scoped gateway decisions. It writes only a new draft when requested. Host actions start in dry run. See the [operator walkthrough and recovery limits](docs/security-updates/2026-12-22-automatic-defense.md) before enabling enforcement.

### Upgrade checklist

Use the [release notes and upgrade checklist](docs/security-updates/2026-12-22-v0.6.5.md) before switching versions. Two changes matter during an upgrade. Rollback clients must read a separate receipt, and a stored Gemini key no longer opts you into a provider.

| Operator question | Where to look |
| --- | --- |
| Did the executable start the 16 modules? | Run [`1sec self-test --json`](docs/security-updates/2026-12-20-offline-self-test.md) before connecting a service. |
| Which reports are missing or stale? | Run `1sec dashboard --once --full` or inspect `1sec dashboard --view modules --once`. [Configure firmware and build comparisons](docs/security-updates/2026-12-20-module-inputs.md) for an inventory denominator. |
| Did collection cover a restart? | [Compare an unsampled archive with expected records](docs/security-updates/2026-12-20-operator-evidence.md). Preserve source logs. Recovery copies remain offline. |
| Which actions require a person? | [Preview file quarantine thresholds](docs/security-updates/2026-12-20-file-quarantine.md). New drafts start in dry run with file review by default. |
| Did a rollback work? | [Read the attempt and effect separately](docs/security-updates/2026-12-20-operator-compatibility.md). HTTP 202 means the command returned. Verify the resource before closing the incident. |

Use authenticated sources for tenant and principal labels. The agent checks compare reported delegation with an observed operation. Your application or gateway still enforces access.

### Deployment scope

The following deployment examples describe **v0.6.9**. Verify the archive and matching documentation for your chosen version. A source checkout or a draft is not a published download. There are still 16 built-in modules, and local rules do not need a provider.

- The offline console opens command help without running commands. /ai setup and /openrouter setup explain the available setup paths; they don't run a model or contact a provider.
- Optional OpenRouter and direct-provider routes use separately configured, managed Linux/systemd API keys. The matching Linux archives and repository source include the guides `docs/openrouter-systemd.md` and `docs/direct-advisory-systemd.md`. Triage and deep analysis can use different routes. These are not consumer sign-ins, browser OAuth, or Windows credential setup. An unavailable route does not automatically fall back. [Local runtime advisory](docs/local-advisory.md) is a separate opt-in path for a runtime the operator already manages.
- The optional wheelhouse check reviews supplied package artifacts before an offline build. It does not intercept ordinary installs. A rejected or malformed reader response does not replace an existing export report.
- The optional Rust scanner processes supplied telemetry. Portable packages do not include native packet capture. A Fleet count, local alert or reported execution alone does not prove automatic enrollment, recovery after restart, or a completed application containment effect.


The [sensor identity follow-up](docs/security-updates/2026-11-05-sensor-identity.md) adds individual ingest-only credentials, explicit host/event grants, durable rotation/revocation and checks on queued containment. Enrollment is opt-in; remote sensor observations do not authorize local OS actions. Existing broker and operator credentials remain privileged.

Weekly engineering now follows the [Codex-led vulnerability cycle](docs/weekly-vulnerability-cycle.md): primary evidence, source review, applicable fixes, real verification and carried-forward dispositions. The local script does not require Gemini or call a model API; collection alone is never reported as a completed audit.

The [October 14 management-access update](docs/security-updates/2026-10-14.md) adds a deny-by-default decision API for trusted gateways and public management-exposure alerts. A gateway must enforce the decision before forwarding; installing 1-SEC alone does not put it in the equipment's request path.

---

## Quick Start

**Planning with Claude or Codex?** Open the [agent setup guide](https://1-sec.dev/docs/agent-setup) to copy a read-only prompt and look up the expected archive for your host. Prefer plain text? The [Markdown instructions](https://1-sec.dev/docs/agents.md) include the verification procedure. The [advisor skill](1sec-security/SKILL.md) prepares a text plan from information you provide. Keep credentials and logs out of the conversation.

Choose a [published download](https://1-sec.dev/#downloads) for your platform: the standalone package for the engine executable, or the Rust bundle to include the optional scanner. Before installation, verify the signed manifest and checksum for that package. After independent verification, check the executable with `1sec version` and follow the instructions for that release.

A [Fleet check-in](https://1-sec.dev/blog/dashboard-fleet-check-ins-and-alert-history) reports a count. To inspect local records, open an authorized alert export in Fleet. The file stays in the browser tab. Hosted analysis history is separate. Read [what a saved report means](docs/dashboard-migration.md#read-an-already-saved-report) before interpreting an exported count or timestamp.

Local rules work without AI. Community and Pro users manage their own provider keys. Enterprise customers can opt in to key management separately. See [AI providers and data sharing](https://1-sec.dev/docs#ai-providers).

**No separate login is required.** Run the open-source engine locally, or use the API key issued after purchase to open the hosted dashboard. Connect your own applications through the REST API, collectors, or custom code. The hosted dashboard key and your self-hosted engine key have different purposes; see [Connect your systems](docs/connect-your-systems.md) for setup, curl/Python examples, and optional cloud reporting.

```bash
# Install
curl -fsSL https://1-sec.dev/get | sh

# Check the verified executable before connecting your services
1sec self-test

# Guided setup
1sec setup

# Or start protecting right away, without any settings
sudo 1sec up            # Linux; on Windows use "Run as administrator"
1sec up --watch-only    # only warn, never block
```

### Remove a managed Linux installation

On a fresh Linux install made by the verified installer from v0.5.4 onward, run
`1sec uninstall` to preview the executable it owns. Only
`1sec uninstall --apply --confirm` removes it. Configuration, credentials,
reports, services and firewall rules stay in place. An older install, a copied
binary, or a deployment managed by another tool is not adopted. See the
[managed uninstall notes](docs/security-updates/2026-12-20-v0.5.4.md) for the
supported paths and what to do if removal is refused.

Build from source:

```bash
git clone https://github.com/simpleending/1-sec.git
cd 1-sec
go build -o 1sec ./cmd/1sec
./1sec up
```

Docker:

```bash
cd deploy/docker
echo "ONESEC_API_KEY=$(openssl rand -hex 32)" > .env
docker compose up -d
docker compose logs -f
```

For Kubernetes, [verify the image and set its digest or tag](#kubernetes-helm) before using Helm.

---

## 16 Defense Modules

| # | Module | What it covers | Tier |
|---|--------|---------------|------|
| 1 | **Network Guardian** | Supplied network/DNS/connection signals: flood/rate, IP scoring, country-code, tunneling, beaconing, lateral-movement and scan indicators; optional [local threat feeds and declared segments](docs/optional-checks.md); response requires configured enforcement | 1 |
| 2 | **API Fortress** | Supplied API access/rate anomalies, reported schema violations, learned endpoints, risky fields/output, GraphQL/JWT/SSRF indicators; [opt-in OpenAPI 3 request checks and JWT verification](#opt-in-request-checks-and-canaries) on supplied requests | 1 |
| 3 | **IoT & OT Shield** | Supplied device/protocol/firmware/command evidence and segmentation alerts; optional [device inventory and CSAF advisory match](docs/optional-checks.md); management-access decisions require a trusted gateway to enforce them | 1 |
| 4 | **Injection Shield** | Normalized request and supported upload content checks for injection, traversal, deserialization and credential-exposure indicators; enforcement is separate | 2 |
| 5 | **Supply Chain Sentinel** | Reported SBOM findings, supplied hash comparison, package-name/registry risk and CI/CD content checks; optional [signed SLSA provenance check](docs/optional-checks.md) with your builder's key; no SBOM generation or keyless signing | 2 |
| 6 | **Ransomware Interceptor** | Attributed file/entropy evidence, canary-trigger events, egress and process/command indicators for encryption, exfiltration and destructive activity; [opt-in canary files](#opt-in-request-checks-and-canaries); no recovery | 2 |
| 7 | **Auth Fortress** | Supplied login/session/MFA/OAuth/token/passkey/SAML anomalies; optional [Okta log and session state](docs/optional-checks.md); does not replace the identity provider or its signature/replay validation | 3 |
| 8 | **Deepfake Shield** | Validated PCM and bounded JPEG/PNG frame screening, phishing and spoofing checks; uncalibrated heuristics, not authenticity verdicts; optional [Content Credentials check](docs/optional-checks.md) for signed images | 3 |
| 9 | **Identity Fabric Monitor** | Supplied account creation/mutation/role/service-account activity checks; heuristic scoring and a small built-in disposable-domain list; optional [tracking of offboarded accounts](docs/optional-checks.md); not identity verification | 3 |
| 10 | **LLM Firewall** | Local prompt/output/tool/retrieval and supported multimodal rules; not factual verification or universal jailbreak prevention; application enforcement required | 4 |
| 11 | **AI Agent Containment** | Supplied agent/tool/goal/memory/delegation/web/payment/network observations; policy and anomaly alerts, optional [per-role tool policy](docs/optional-checks.md) that reports violations; not an OS sandbox | 4 |
| 12 | **Data Poisoning Guard** | Supplied dataset/model hashes, retrieval content, inference-confidence distribution and model-download/web-content indicators; optional [signed dataset history](docs/optional-checks.md); no vector-store repair or universal weight inspection | 4 |
| 13 | **Quantum-Ready Crypto** | Supplied crypto/TLS inventory with unknown assessments, PQC readiness, certificate checks and reported capture-risk indicators; optional [CycloneDX cryptography inventory](docs/optional-checks.md); no encryption migration or proof of HNDL intent | 5 |
| 14 | **Runtime Watcher** | Configured file-hash checks and Linux inotify plus supplied process/container/memory/persistence/firmware indicators; optional [new-process watch](docs/optional-checks.md) by polling; not a universal kernel sensor | 6 |
| 15 | **Cloud Posture Manager** | Supplied cloud/Kubernetes/container configuration, logs and policy results; optional [read-only AWS account scan](docs/optional-checks.md); no full cloud inventory, IaC reconciliation or compliance certification | 6 |
| 16 | **AI Analysis Engine** | Optional Gemini triage/classification/correlation, or local runtime review guidance with no response actions | X |
| - | **Threat Correlator** | Checks related alerts as they arrive using up to 15 minutes of history for the same source IP. A matching rule can raise a critical incident immediately. | Core |

---

See the [module claims and test review](docs/security-updates/2026-11-13-module-review.md) for all 16 modules, measured test coverage, corrected claims and remaining validation gaps. Media screening and ransomware response require the right telemetry. See the [detection reliability update](docs/security-updates/2026-10-23-detection-reliability.md) for accepted formats, process attribution, entropy baselines, enforcement behavior, and tested limits.

## CLI Reference

```
1sec up                          Start protecting this computer
1sec up --watch-only             Only warn, never block
1sec up --modules X,Y,Z          Start only specific modules
1sec up --config /path/cfg.yaml  Use a custom config file
1sec up --dry-run                Validate config without starting
1sec up --log-level debug        Override log level

1sec status                      Show running engine status
1sec status --json               JSON output

1sec alerts                      Fetch recent alerts
1sec alerts --severity CRITICAL  Filter by severity
1sec alerts --module llm_firewall Filter by module
1sec alerts resolve ID --same    Mark an alert and all its repeats as handled
1sec alerts --json --output f.json Save to file

1sec archive                     Manage historical alert storage (list, delete, vacuum)
1sec collect                     Manage local log collectors (auth, nginx, etc.)
1sec scan                        Submit payload via stdin
1sec scan --input file.json      Submit payload from file
1sec scan --module injection_shield --type sqli

1sec modules                     List all 16 modules
1sec modules --tier 4            Filter by tier
1sec modules --json

1sec self-test --json            Check local module startup and sample delivery
1sec update                      Look for a newer release; --remind on asks once a day
1sec dashboard                   Monitor recent activity and delivery
1sec dashboard --once --full     Print one extended snapshot
1sec correlator --json           Read the current engine's relationship evidence
1sec console                     Browse command help and themes offline
1sec dashboard --views           List free local terminal views
1sec dashboard --view alerts      Inspect local alerts; use --once --raw for JSON
1sec dashboard --web             Explain migration; does not open or contact a website
1sec config                      Show resolved config
1sec config --validate           Validate and exit
1sec config --json
1sec config set-key <key>        Store one dedicated Gemini key (does not opt in)
1sec config set-key --show       Show current AI key status (masked)
1sec config set-key --env        Import one Gemini environment key

1sec check                       Pre-flight diagnostics
1sec doctor --plan               Describe diagnostics without running them
1sec doctor                      Run local diagnostics (including port and storage probes)
1sec stop                        Gracefully stop instance

1sec docker up                   Start via Docker Compose
1sec docker down                 Stop containers
1sec docker logs                 Follow container logs
1sec docker status               Show container status
1sec docker build                Build image from source

1sec setup --plan                Plan a local rules-only setup without making changes
1sec setup --local-plan llama_cpp   Print a commented local AI example, without probing
1sec setup --rules-only --config ./new-rules.yaml
                                 Write a new local dry-run config without model keys
1sec setup                       Legacy guided wizard (can write settings)
1sec setup --ai-only             Legacy Gemini key setup (owner-operated)
1sec setup --non-interactive     Legacy unattended setup; not a planning command

1sec correlator                  Inspect threat correlator state
1sec correlator --json           JSON output with chain definitions

1sec threats                     Query dynamic IP threat scoring
1sec threats --blocked           Show only blocked IPs
1sec threats --format csv        CSV output

1sec rust                        Check Rust sidecar engine status
1sec rust --json                 JSON output with config details

1sec enforce status              Enforcement engine status and stats
1sec enforce policies            List all response policies
1sec enforce history             Response action execution history
1sec enforce enable <module>     Enable enforcement for a module
1sec enforce disable <module>    Disable enforcement for a module
1sec enforce dry-run [on|off]    Toggle global dry-run mode
1sec enforce test <module>       Simulate alert to preview actions
1sec enforce preset <name>       Preview a preset or generate a new dry-run draft
1sec enforce approvals pending   List pending approval gates
1sec enforce approvals approve <id>  Approve a pending action
1sec enforce approvals reject <id>   Reject a pending action
1sec enforce approvals history   Approval decision history
1sec enforce batching            Alert batcher stats
1sec enforce escalations         Escalation timer stats
1sec enforce chains list         Action chain definitions
1sec enforce chains records      Chain execution records

1sec version                     Print version + build info
1sec help <command>              Detailed help for any command
1sec completions bash|zsh|fish|powershell  Generate shell completions
1sec export                      Export alerts, or events from a compatible reader
1sec profile                     Manage named CLI profiles
1sec init                        Bootstrap a new configuration file
1sec events                      Inspect or ingest raw security events
```

### Plan a local advisory profile

Run `1sec setup --local-plan llama_cpp` to print a commented, disabled example.
Choose exactly one selector: `llama_cpp`, `ollama`, `lm_studio` or `mlx_lm`
(experimental). This plan needs no key, does not read settings and does not
start or test a model. It is not a config file. See the [isolation and
activation requirements](docs/local-advisory.md) before enabling a profile.

### Offline command console

Run `1sec console` from a terminal. Press `/` and type a command, topic or flag.
Use Up/Down to select, Enter to open its help, Tab to switch views and
`?` for keyboard help. Enter never runs the command or checks providers.
Mono uses your terminal colors; try `1sec console --theme ocean` for a dark
terminal or `--theme paper` for a light one. Use `1sec dashboard` for live data.

---

## Configuration

Zero-config works out of the box. All settings have sane defaults. Override via `configs/default.yaml` or `--config`:

```yaml
server:
  host: "127.0.0.1"
  port: 1780
  allow_unauthenticated_read: false

bus:
  embedded: true        # NATS JetStream runs inside the binary
  data_dir: "./data/nats"
  port: 4222

modules:
  injection_shield:
    enabled: true
  auth_fortress:
    enabled: true
    settings:
      max_failures_per_minute: 10
      lockout_duration_seconds: 300
  deepfake_shield:
    enabled: true
    settings:
      trusted_domains:            # Add your org's domains for spoof detection
        - "yourcompany.com"
        - "partner.org"
      max_levenshtein: 2          # Typosquatting detection distance (default: 2)
  ai_analysis_engine:
    enabled: true
    settings:
      legacy_gemini: false
      triage_model: "gemini-flash-lite-latest"
      deep_model: "gemini-flash-latest"
```

The 15 deterministic modules do not require a model or API key. For optional
legacy Gemini, review external metadata sharing and limits for one dedicated
Google project, set `legacy_gemini: true` in the above settings, provide one key
through protected `GEMINI_API_KEY` or private configuration, and restart.
`1sec config set-key --show` shows local key configuration; it does not verify
provider access. Configuring a key alone sends nothing.

**Upgrade from older Gemini settings:** stored keys are not removed and no
cloud route is reactivated implicitly. If you want this legacy route, keep
one valid dedicated credential, remove old rotating keys from both the
service environment and configuration, remove any non-default `api_base_url`
override, select `legacy_gemini: true`, and restart. The fixed HTTPS Google
client applies a process-local cooldown across both purposes on quota or
overload, and sends at most `max_requests_per_hour` requests (120 by default);
no alternate credential, paid fallback, automatic replay, or other
provider is tried.
Leave the flag false or absent for inactive cloud advice. For an
explicitly [local profile](docs/local-advisory.md), keep this flag off; managed
provider profiles have their own review and activation.

---

### Opt-in request checks and canaries

Both are off until configured. A configured but unreadable file or folder stops that module from starting, so the check is never silently missing.

```yaml
modules:
  api_fortress:
    enabled: true
    settings:
      openapi_spec: /etc/1sec/api.yaml      # OpenAPI 3, JSON or YAML, local $ref only
      openapi_report_undeclared: true       # alert on routes the file does not list
      jwt:
        jwks_file: /etc/1sec/jwks.json      # public keys on disk; nothing is fetched
        issuer: https://id.example.com      # optional
        audience: orders-api                # optional
        require_expiry: true
        leeway_seconds: 60
  ransomware:
    enabled: true
    settings:
      canary_dirs: [/srv/shared/documents]  # existing folders, absolute paths
      canary_state_file: ./data/ransomware-canaries.json
      canary_check_seconds: 5
```

The API checks read `method`, `path`, `query`, `headers`, `content_type`, `body` and `authorization` from supplied `api_request` and `http_request` events. They report problems; they do not sit in the request path or reject requests. A field the event does not carry is not checked, and schema rules the checker does not support are logged at start.

Canaries are two decoy files the module creates in each folder. Changing, renaming or deleting one raises a critical `canary_triggered` alert, including changes made while the engine was stopped. Detection is by polling and does not identify the process. Removing a folder from the list deletes its unchanged canaries.

Other optional checks cover threat feeds, device advisories, new processes, signed builds and datasets, Content Credentials, Okta sessions, offboarded accounts, agent roles and AWS settings. See [Optional module checks](docs/optional-checks.md).

Local VEX statements for the exposure inventory are described in [Exposure inventory](docs/exposure-inventory.md#apply-vex-statements).

## Enforcement Presets

Without your own settings, `1sec up` does one thing by itself: it blocks an internet address for one hour after many wrong passwords. Use `1sec up --watch-only` to turn that off.

As soon as you use your own file or change the supplied one, only that file counts. The supplied file has `dry_run: true` and the `safe` preset, so nothing (block IP, kill process, etc.) is executed until you're ready. The Docker image and the Helm chart start this way too. Local detectors work without AI.

| Preset | Behavior | When to use |
|--------|----------|-------------|
| `lax` | Log + webhook only. Never blocks, kills, or quarantines. | Initial rollout, auditing, learning what fires |
| `safe` ⭐ | Log + webhook for most modules. `block_ip` only for CRITICAL alerts from sign-in, network and ransomware checks, and for password guessing and port scans at HIGH. `kill_process` only for confirmed ransomware at CRITICAL. | **Default.** First deploy, low-risk enforcement |
| `balanced` | Blocks IPs and kills processes on HIGH. Drops connections on Linux. | Production environments with tuned allow lists |
| `strict` | Aggressive enforcement on MEDIUM+. Short cooldowns, high rate limits. Blocks, drops, kills on MEDIUM. | High-security environments, active incidents |
| `vps-agent` | Purpose-built for VPS-hosted AI agents (OpenClaw, Moltbot, Manus). Aggressive on auth, LLM firewall, containment, runtime, supply chain. Relaxed on IoT, deepfake, quantum. | Self-hosted AI agent deployments |

Recommended progression: `lax` → `safe` → `balanced` → `strict`

`vps-agent` is a standalone profile, not part of the escalation ladder.

The engine never blocks its own addresses or its router, and never ends itself or a core process of the operating system. Put your own networks in `global_allow_list`, as addresses or ranges such as `10.0.0.0/8`. No preset disables accounts. The `disable_user` and `quarantine_file` actions run only for an alert that names a local account or file, and most built-in alerts do not.

```bash
# See what you're currently running
1sec enforce status

# Preview a preset without loading or changing config
1sec enforce preset balanced --show

# Generate a new dry-run draft without changing your current config
1sec enforce preset balanced --config ./balanced-dry-run.yaml
```

The draft contains only preset settings and always starts in dry-run. It is not a copy or a replacement for your current config. Neither preview nor generation changes a running engine. Review the draft, manually integrate only the intended settings, and activate them through a separately approved configuration rollout.

**For scripts:** Existing-file apply was removed intentionally. A bare preset command with a name no longer applies settings. Use `--show` for previews or an explicit, unused `--config` path to generate a draft. Generation requires a local filesystem that supports hard links so it can publish without overwriting. If that check fails, the command stops without a fallback write.

For a first-run rules-only config, use `1sec setup --rules-only --config ./new-rules.yaml`. Use `--preset <name>` for a different dry-run preset. This mode requires an explicit unused path on a local filesystem that supports hard links. It keeps the standard rule settings, switches off model analysis, and does not read or copy credentials or other configuration. The new file is not activated, and the default listener is loopback. Review it before a separately approved startup. Starting later with environment overrides is a separate decision.

For a no-execution walkthrough, try `1sec setup --plan` or `1sec doctor --plan`.
The normal Doctor command can temporarily bind ports and write a storage
test file; its plan cannot verify the host's actual health.

The compatibility helper `1sec-security/scripts/install-and-configure.sh`
requires an already installed, verified binary and an explicit new config
path. It checks that the executable advertises `rules-only-v1` in its
static setup help before it calls the new mode. It never falls back to the
legacy wizard, installs a binary, runs diagnostics, or accepts `--live`.
For older releases, use their published docs and stop before configuration
changes until the operator has reviewed the migration.

Override individual module policies in `configs/default.yaml` under `enforcement.policies` — these merge on top of the active preset.

---

## Deployment

### Single Binary

```bash
curl -fsSL https://1-sec.dev/get | sh
# Or pin a production install:
# curl -fsSL https://1-sec.dev/get | sh -s -- --version v0.6.9
1sec up
```

To replace a copy that the installer put on Linux, stop it and add `--upgrade`. Use `sudo sh` if the copy is in `/usr/local/bin`. Settings and alerts stay:

```bash
1sec stop
curl -fsSL https://1-sec.dev/get | sh -s -- --upgrade
```

The binary runs the event bus, API, dashboard, and configured file collectors in one process. Use `collectors.sources` to connect local logs. Run `1sec update` to see if a newer release is available and how to install it. To be told about new releases in your terminal, run `1sec update --remind on`. Otherwise no command asks GitHub. [Connect existing logs](docs/connect-your-systems.md#connect-existing-logs-or-write-a-collector)

For a single download with Rust pattern scanning enabled, choose a `1sec-with-rust` archive for your platform. It contains both executables and a ready-to-use configuration. [Run and verify the Rust bundle](docs/sidecar-bundles.md)

### Docker Compose

```bash
# Clone and start
git clone https://github.com/simpleending/1-sec.git
cd 1-sec/deploy/docker

# The key that protects the API. Any long random text works
echo "ONESEC_API_KEY=$(openssl rand -hex 32)" > .env

docker compose up -d
docker compose logs -f

# Check status
docker compose exec 1sec 1sec status
```

Or use the CLI shortcut from anywhere in the repo:

```bash
1sec docker up
1sec docker logs
1sec docker status
1sec docker down
```

The first start builds the image from this folder. There is no public image to download. The API and the syslog port are open only to this computer. To receive syslog from other devices, add `ONESEC_SYSLOG_BIND=` with this computer's address in your network to `.env`. The settings are in `deploy/docker/1sec.yaml`. To use another file, set `ONESEC_DOCKER_CONFIG`. A container sees only what is sent to it, not the sign-ins, files and programs of the computer it runs on. To protect the computer itself, install 1-SEC directly.

### Kubernetes (Helm)

Chart 0.3.8 targets 1-SEC 0.7.0. Chart 0.3.7 targets 1-SEC 0.6.9. There is no public image. Build one with `deploy/docker/Dockerfile` and push it to your own registry. If you use an image from somebody else, verify it and its origin independently. In `reviewed-image.yaml`, set `image.repository` and exactly one of `image.digest` (preferred, `sha256:` and 64 lowercase hex digits) or `image.tag` (an explicit tag other than `latest`). A tag can change. Leave the other field empty. Review the full values file on upgrade, including any existing image overrides. Keep the current verified deployment if the new image cannot be verified.

```bash
# The key that protects the API. Without it the engine accepts no events and no commands.
kubectl create secret generic 1sec-keys --from-literal=ONESEC_API_KEY=$(openssl rand -hex 32)

# Use a verified repository and SHA-256 digest for the target release.
helm template 1sec ./deploy/helm -f reviewed-image.yaml --show-only templates/deployment.yaml

# After checking the rendered image, install or upgrade with the same reviewed values.
helm upgrade --install 1sec ./deploy/helm -f reviewed-image.yaml --set existingSecret=1sec-keys

# Check status
kubectl exec deploy/1sec -- 1sec status
kubectl exec deploy/1sec -- 1sec check
```

Commands in the pod work with the key right away. Other pods need TLS, because a key must not travel unprotected. Set `server.allowInsecureLegacyAPIKeys=true` only behind a proxy that adds TLS. To receive syslog, set `syslog.enabled=true`. An upgrade stops the old pod before it starts the new one, because only one engine can use the stored events.

The Helm chart includes:
- Deployment with liveness/startup on `/live` and readiness on `/health`
- PersistentVolumeClaim for NATS JetStream data
- ConfigMap for config override
- Secret for API keys (or reference an existing secret via `existingSecret`)
- Optional Ingress for the REST API
- Non-root security context, read-only root filesystem

---

## Architecture

```
┌───────────────────────────────────────────────────────────────────┐
│                      1SEC CLI / API / TUI                         │
│                     REST :1780   |  TUI Dashboard                 │
└───────────────────────────────┬───────────────────────────────────┘
                                │
┌───────────────────────────────▼───────────────────────────────────┐
│              NATS JetStream Event Bus (Embedded) :4222            │
│  sec.events.>  sec.alerts.>  sec.matches.>  sec.responses.>       │
└───────┬───────────────────────┬──────────────────────────┬────────┘
        │                       │                          │
┌───────▼────────┐      ┌───────▼────────┐         ┌───────▼────────┐
│  GO ENGINE     │      │  RUST SIDECAR  │         │  COLLECTORS    │
│  16 Detection  │◄────►│  High-Perf DX  │◄────────┤  (Syslog, Auth,│
│    Modules     │      │  (DPI / PCAP)  │         │   Nginx, etc.) │
└───────┬────────┘      └────────────────┘         └────────────────┘
        │
┌───────▼────────┐      ┌────────────────┐         ┌────────────────┐
│ Threat         │      │ AI Engine      │         │ Enforcement    │
│ Correlator     │◄────►│ (Gemini Flash) │◄───────►│ (SOAR Engine)  │
│ (Attack Chains)│      │                │         │                │
└────────────────┘      └────────────────┘         └───────┬────────┘
                                                           │
                                            ┌──────────────┴────────┐
                                            │ block_ip / kill_proc  │
                                            │ quarantine / webhook  │
                                            │ approval_gate / chain │
                                            └───────────────────────┘

### Tech Stack

- **Core Engine**: Go, with the compiler version pinned in the repository’s `go.mod`
- **Optional scanner**: Rust pattern matching for supplied telemetry; native packet capture requires a separate build
- **Messaging**: NATS JetStream (embedded persistent event broker)
- **Optional advisory**: Local analysis or a separately configured provider; threat correlation also runs without AI
- **Frontend**: Next.js 14 / TailwindCSS (Cloud Dashboard & Landing Page)
- **Storage**: LevelDB / Local FS (Fully standalone, no external DB required)
```

Each module implements a single Go interface:

```go
type Module interface {
    Name() string
    Description() string
    Start(ctx context.Context, bus *EventBus, pipeline *AlertPipeline, cfg *Config) error
    Stop() error
    HandleEvent(event *SecurityEvent) error
    EventTypes() []string  // filtered routing — return nil for all events
}
```

Adding a module = adding one import. No registration boilerplate.

---

## REST API

Authenticate your own scripts with an API key in the request header; there is no username/password or browser-login step. Follow the [connection guide](docs/connect-your-systems.md#send-events-from-your-application) to send canonical events from any language that supports HTTP.

The engine exposes a REST API on port 1780. With keys configured, data endpoints require the appropriate read/write key. `/health`, `/live` and the static dashboard shell are public. Without keys, read-only data is served only on loopback binds unless `server.allow_unauthenticated_read` is set; mutations remain blocked.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Defensive component readiness |
| GET | `/live` | HTTP process liveness |
| GET | `/api/v1/status` | Engine status, module list, alert count |
| GET | `/api/v1/modules` | All registered modules |
| GET | `/api/v1/alerts` | Recent alerts (`?limit=N&min_severity=HIGH`) |
| GET | `/api/v1/alerts/{id}` | Single alert by ID |
| GET | `/api/v1/config` | Current resolved config |
| GET | `/api/v1/logs` | In-memory log buffer |
| GET | `/api/v1/correlator` | Threat correlator state, attack chains, active sources |
| GET | `/api/v1/threats` | Dynamic IP threat scores, block status |
| GET | `/api/v1/rust` | Rust sidecar engine status and config |
| GET | `/api/v1/metrics` | Engine metrics (events, alerts, uptime) |
| GET | `/api/v1/event-schemas` | Supported event type schemas |
| GET | `/api/v1/archive/status` | Alert archiver status |
| GET | `/api/v1/enforce/status` | Enforcement engine status and statistics |
| GET | `/api/v1/enforce/policies` | All configured response policies |
| GET | `/api/v1/enforce/history` | Response action execution history |
| GET | `/api/v1/enforce/approvals/pending` | List actions awaiting human approval |
| GET | `/api/v1/enforce/approvals/history` | Approval decision history |
| GET | `/api/v1/enforce/approvals/stats` | Approval gate statistics |
| GET | `/api/v1/enforce/webhooks/stats` | Webhook dispatcher statistics |
| GET | `/api/v1/enforce/webhooks/dead-letters` | Failed webhook deliveries |
| POST | `/api/v1/events` | Ingest an external SecurityEvent |
| POST | `/api/v1/access/check` | Trusted gateway management-access decision (write key; deny by default) |
| POST | `/api/v1/shutdown` | Graceful shutdown |
| POST | `/api/v1/config/reload` | Configuration changes require restart |
| DELETE | `/api/v1/alerts/clear` | Clear all alerts |
| POST | `/api/v1/enforce/policies/{module}` | Enable/disable enforcement per module |
| POST | `/api/v1/enforce/dry-run/{on\|off}` | Toggle global dry-run mode |
| POST | `/api/v1/enforce/test/{module}` | Simulate alert to preview enforcement |
| POST | `/api/v1/enforce/approve/{id}` | Approve a pending enforcement action |
| POST | `/api/v1/enforce/reject/{id}` | Reject a pending enforcement action |
| POST | `/api/v1/enforce/rollback/{id}` | Rollback an executed enforcement action |
| POST | `/api/v1/enforce/webhooks/retry/{id}` | Retry a failed webhook delivery |

Secure the API by setting `ONESEC_API_KEY` or `server.api_keys` in config. Read-only keys are blocked from mutating endpoints (enforce approve/reject/rollback, shutdown, etc.).

---

## Cloud Dashboard & AI (Pro/Enterprise)

After purchase, save the API key shown on the confirmation page and enter it at [the hosted dashboard](https://1-sec.dev/dashboard). No separate account login is needed. For machine reporting, create a dedicated instance credential with that key; [the connection guide](docs/connect-your-systems.md#optional-connect-an-engine-to-the-hosted-dashboard) explains enrollment and configuration. The open-source local engine does not require a subscription or a hosted key.

Use the [engine CLI dashboard](https://1-sec.dev/docs/dashboards#terminal) for the local engine. The [paid website dashboard](https://1-sec.dev/docs/dashboards#hosted) is the separate Fleet view. Pro and Enterprise plans add:

- **Fleet dashboard** — reported alert and event summaries, analytics and loaded module-category activity. See [what module status means](docs/module-status-meaning.md); these views do not measure detector execution health.
- **Managed AI** — no Gemini key to configure; quota included (50K/500K triage events, 5K/50K deep analysis per month)
- **Webhooks** — Slack, Discord, PagerDuty, or any HTTP endpoint
- **Key rotation** — rotate API keys from the dashboard with usage history preserved

Community users may opt in with a reviewed Gemini project and their own dedicated key. Google may apply its own limits or usage charges.

See [1-sec.dev/pricing](https://1-sec.dev/pricing) for details.

---

## Project Structure

```
1sec/
├── cmd/1sec/
│   ├── main.go               # CLI entry point
│   ├── cmd_up.go             # 1sec up — start engine
│   ├── cmd_enforce.go        # 1sec enforce — SOAR response management
│   ├── cmd_alerts.go         # 1sec alerts — query alerts
│   ├── cmd_archive.go        # 1sec archive — alert storage management
│   ├── cmd_collect.go        # 1sec collect — manage log collectors
│   ├── cmd_dashboard.go      # 1sec dashboard — terminal UI dashboard
│   ├── cmd_scan.go           # 1sec scan — submit payloads
│   ├── cmd_docker.go         # 1sec docker — compose shortcuts
│   ├── cmd_correlator.go     # 1sec correlator — threat chain state
│   ├── cmd_threats.go        # 1sec threats — IP threat scoring
│   ├── cmd_rust.go           # 1sec rust — Rust sidecar status
│   ├── cmd_setup.go          # 1sec setup — guided interactive wizard
│   ├── cmd_doctor.go         # 1sec doctor — health check with fix suggestions
│   ├── cmd_export.go         # 1sec export — export data/config
│   ├── cmd_profile.go        # 1sec profile — pprof performance analysis
│   └── selfupdate.go         # In-place binary self-update
├── internal/
│   ├── core/
│   │   ├── engine.go         # Central engine — orchestration & lifecycle
│   │   ├── bus.go            # NATS JetStream event bus management
│   │   ├── correlator.go     # Multi-module attack chain correlation
│   │   ├── response.go       # SOAR enforcement & action execution
│   │   ├── rustsidecar.go    # Rust pattern-matching sidecar lifecycle
│   │   ├── archiver.go       # Local alert persistence & archival
│   │   └── approval_gate.go  # Human-in-the-loop decision logic
│   ├── modules/              # 16 defense modules (one package each)
│   ├── collect/              # Log collectors (Auth, Nginx, Syslog, etc.)
│   ├── ingest/               # Ingest protocols (Syslog RFC5424/3164)
│   └── api/
│       ├── server.go         # REST API server & middleware
│       └── handlers.go       # API endpoint implementations
├── rust/
│   └── 1sec-engine/          # High-performance Rust pattern engine
├── web/                      # Next.js dashboard + marketing site
├── configs/                  # Default and example configurations
├── deploy/                   # Docker and Helm deployment
└── scripts/                  # Helper scripts and installation tools
```

---

## License

1-SEC is dual-licensed:

- **Open Source** — [AGPLv3](LICENSE) for community use. The core engine and all 16 modules are free to use, modify, and self-host under the terms of the GNU Affero General Public License v3.
- **Commercial License** — available for organizations that need to use 1-SEC without AGPLv3 obligations (e.g., embedding in proprietary products, reselling, or offering as a managed service without source disclosure). Contact [support@driftrail.com](mailto:support@driftrail.com) for details.

You may not rebrand, resell, or offer 1-SEC as a competing commercial product or managed service without a commercial license.

## Contributing

1-SEC does not accept external pull requests at this time. This is to maintain licensing clarity under our dual-license model. Bug reports and feature requests via [Issues](https://github.com/simpleending/1-sec/issues) are welcome and encouraged. See [CONTRIBUTING.md](CONTRIBUTING.md) for details.
