# What the standalone package needs

The standalone download is one engine executable. It includes all 16 built-in modules and an embedded message broker. With the supplied configuration it doesn't start or require another program.

This page describes the source and packaging recipe. It isn't a test result for a download. Use the [release procedure](release-draft-verification.md) for that.

## Packages

| Target | Archive | Engine | Build recipe |
| --- | --- | --- | --- |
| windows/amd64 | `.zip` | `1sec.exe` | `CGO_ENABLED=0` |
| windows/arm64 | `.zip` | `1sec.exe` | `CGO_ENABLED=0` |
| darwin/amd64 | `.tar.gz` | `1sec` | `CGO_ENABLED=0` |
| darwin/arm64 | `.tar.gz` | `1sec` | `CGO_ENABLED=0` |
| linux/amd64 | `.tar.gz` | `1sec` | `CGO_ENABLED=0` |
| linux/arm64 | `.tar.gz` | `1sec` | `CGO_ENABLED=0` |

The executable still uses facilities supplied by the operating system. "No external runtime" means no separate language runtime, database, broker, container, model or 1-SEC helper.

## Included modules

`network_guardian`, `api_fortress`, `iot_shield`, `injection_shield`, `supply_chain`, `ransomware`, `auth_fortress`, `deepfake_shield`, `identity_monitor`, `llm_firewall`, `ai_containment`, `data_poisoning`, `quantum_crypto`, `runtime_watcher`, `cloud_posture`, `ai_analysis_engine`

An included module still needs relevant input. See [what each module reads and its limits](quality/module-acceptance.md).

## Optional programs and services

Leaving these out doesn't remove a built-in module. Each setting below is off in the supplied configuration, except enforcement, which is on in dry-run mode. As long as you have not changed that file, plain `1sec up` uses its built-in protection instead.

| Feature | Setting | What it adds |
| --- | --- | --- |
| Rust scanner | `rust_engine.enabled` | The separate `1sec-engine` program; see [the Rust bundle](sidecar-bundles.md) |
| Live response | `enforcement.dry_run` | Operating-system tools or commands chosen by the operator, and the permissions they need |
| Hosted reporting | `cloud.enabled` | A network connection and a Fleet account |
| Log collectors | `collectors.enabled` | Read access to the selected sources |
| Token Vault | `token_vault.enabled` | An external identity tenant |
| Docker deployment | `1sec docker` | Docker with Compose |

AI explanations need a separately selected local or remote provider. Local rules don't.

## Evidence for each release

Each release needs its own evidence for each target. Keep results for the standalone archive separate from the optional two-executable Rust bundle. An archive name or a build setting alone cannot establish the runtime dependencies of a download.

- Final archives matched to the selected version, target, verified checksums and signatures.
- A clean-machine start for each of the six targets with no helper or provider present.
- Installation, upgrade, rollback and removal on each supported system.
- Useful behavior from each module on suitable input. Starting a module isn't proof of this.
