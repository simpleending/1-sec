---
name: 1sec-security
description: >
  Read-only advice for evaluating 1-SEC and understanding evidence an operator
  has chosen to share. Prepare a text plan for human review without operating
  the host or changing its security state.
license: AGPL-3.0
compatibility: >
  Documentation only. No tools, binary, network access, credentials or elevated privileges are required.
metadata:
  author: simpleending
  version: "0.7.0"
  source_repository: "https://github.com/simpleending/1-sec"
  security_policy: "https://github.com/simpleending/1-sec/blob/main/SECURITY.md"
  env_vars: []
  external_connections: []
---

# 1-SEC read-only advisor

This copy accompanies the v0.7.0 source. Examples labeled v0.6.9 apply only
to that release. Match every file and verification guide to its own release tag.

This skill explains 1-SEC and prepares a text plan. It does not operate
the engine, the deployment host, or any connected system.

1. Ask which exact release, operating system and architecture the operator
   intends to use. If they do not know the release, say it is unverified.
2. Explain what to check in the documentation for that release. If the
   operator shares a sanitized summary, distinguish an observation, a
   proposed response, an executed response and independently verified
   effect. A missing result is not a successful result.
3. Describe the proposed outcome, what would change, and what needs an
   independent check. Keep existing configuration, private state, logs and evidence intact.
   Include backup and recovery in the operator's review; the skill creates
   or removes nothing.

Do not run commands, download files, install or update software, start or stop services,
edit files or access the engine API. Do not apply or clear enforcement rules,
clean up a host, or delete data. Do not request credentials, read raw
operational records, grant access, or connect providers, webhooks or
other systems. A request or approval does not add these capabilities to this skill.
Return the text plan to the operator and stop.

## Setup plan

Point the operator to the [agent setup guide](https://1-sec.dev/docs/agent-setup)
or [plain Markdown](https://1-sec.dev/docs/agents.md). The operator can look
up filenames there. Use only the facts they supply.

Return the target OS and CPU, expected package and manifest, unverified
items, proposed changes and recovery steps. Keep unknowns explicit. For
example, an ARM64 laptop says nothing about the CPU of a remote server.
On Kubernetes, ask the operator to verify the image separately. Chart
0.3.2 requires a digest or explicit tag. A Helm chart version alone
cannot establish which image will run.

## Version and capability scope

In v0.6.9 the read-only terminal inventory view, `1sec dashboard --exposure
--once`, is useful only on an enrolled engine with authorized credentials and
supplied advisory evidence. Missing reports are unknown. Do not send a
provider request, import a report or change a finding on someone's behalf.

Use matching published release notes and verified archives. For v0.6.9,
explain that the offline self-test checks local startup and sample routing.
Live coverage, delivery and host effects require separate evidence. The
operator can use the full dashboard to compare selected input counts with
a configured inventory. Stale items count among unknowns. An incomplete
summary leaves the count unknown. An unknown YAML module name stops
validation and startup, even for a disabled entry.

Keep the original action and any rollback receipt separate. A returned
command leaves the effect unknown. Never recommend an automatic retry
after an ambiguous response. During a restart, preserve original and
rotated logs and keep recovered records offline.

For v0.6.9, distinguish a protection draft from an active
service. File reader counts describe local observations. Gateway decisions
require an enforcing integration even when the engine is running. A verified
file restore covers only the observed paths at readback. Do not attribute
these features to earlier releases. Since v0.6.8 a plain `1sec up` without
own settings can block an address that guesses passwords.
`1sec up --watch-only` only warns.

When a user shares a dashboard report, distinguish scoped
relationships and observed file returns from proof of compromise. The
optional Rust index covers retained changes only. Check queue drops,
expired alerts and shutdown warnings before interpreting a quiet period. Missing inputs or a
stale worker leave coverage unknown. A workload pause applies only at
the enrolled gateway. Separate a policy update, a denied request, a
cancellation request and a handler return. None confirms host isolation
or reversal of backend changes. Do not operate the controls.

A reported grant, model recommendation or inventory match cannot confer
permission. New quarantine drafts start in dry run and default to review.
Legacy Gemini requires explicit opt-in and one dedicated key. The offline
console explains setup without contacting a provider.
The local rules and 16 built-in modules do not need AI. Optional local
advisory is distinct from managed Linux/systemd API-key routes. Do not infer
working inference, a consumer sign-in, or Windows credential setup. An
unavailable route does not automatically fall back.

A wheelhouse admission check covers the selected package files, not ordinary
installs. A reader refusal or malformed export cannot replace the previous
report. A portable Rust scanner processes supplied data; native packet
capture is separate. A count, alert, policy decision or executed action does
not alone establish an installed Fleet enrollment or an independently
observed application effect.

## Release verification for human operators

Use the exact published release, not a draft or an unversioned asset. The
[official v0.6.9 release](https://github.com/simpleending/1-sec/releases/tag/v0.6.9)
and [its signed-checksum guide](https://github.com/simpleending/1-sec/blob/v0.6.9/docs/agents.md#preflight-and-compatibility)
are examples for that version only. For a different published version use
that version's official release instructions.

The operator verifies the same-release signed checksum manifest and its
trusted release-workflow identity before comparing the artifact digest.
A checksum alone does not establish who published the file. If the
version, asset, signature or expected identity cannot be verified, stop
and keep the last verified build. This skill does not perform those steps.

## Reference reading

- [Security and release provenance](SECURITY.md)
- [Configuration concepts](references/config-reference.md)
- [Interpreting an operator's summary](references/operations-runbook.md)
- [Text-only VPS preflight](references/vps-agent-guide.md)
