# Package releases listed in malware advisories (local candidate, 2026-12-11)

The existing supply-chain detector now recognizes advisories scoped to a registry, package and exact release. No module, dependency, network lookup or package installation is added. This change is not in v0.4.36.

| Registry and package | Exact releases | Primary evidence |
| --- | --- | --- |
| npm: `skillguard-scan` | 0.1.0, 0.1.1 | [GitHub Advisory Database, Dec 11](https://github.com/advisories/GHSA-2xc7-2gwg-3vc8) |
| npm: `@qamarlynx/agent-skill-scanner` | 0.1.0, 0.1.1 | [GitHub Advisory Database, Dec 9](https://github.com/advisories/GHSA-5vr5-g5c4-fjhx) |
| PyPI: `agent-framework` | 1.26.1, 1.26.2 | [PyPA advisory, Nov 17](https://osv.dev/vulnerability/PYSEC-2026-4388); [Microsoft's incident update, Nov 25](https://devblogs.microsoft.com/agent-framework/microsoft-agent-framework-repository-update/) |

A `package_install`, `dependency_add` or `package_update` event must supply scalar strings for `registry`, `package_name` and the exact `version`. Use the npm/PyPI ecosystem label (case-insensitive) or its canonical HTTPS registry URL (`https://registry.npmjs.org/` or `https://pypi.org/simple/`). [PyPA project-name normalization](https://packaging.python.org/en/latest/specifications/name-normalization/) applies only to Python names. Private mirrors, generic `public`, version ranges, unknown releases, and lookalike names do not imply a match. A non-match is not a clean bill of health. Use an existing inventory producer or integration (for example report under the producer module `package-inventory`), not the detector module name `supply_chain`. The stock GitHub workflow poller does not emit these package records.

The resulting `malicious_package_release` alert names the advisory and is observation-only: no local host action is authorized. Confirm the inventory report against a lockfile, installation record or artifact, and follow the advisory if installation is confirmed. This does not enumerate installed dependencies, inspect archives, verify provenance, detect arbitrary new malware or prove execution. In particular, the [Dec 9 HashiCorp incident update](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-9-2026/78844/1) reported no evidence of a compromised published release and does not justify blacklisting its products.
