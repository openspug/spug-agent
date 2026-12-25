# Security policy

## Report a vulnerability privately

Use [GitHub Private Vulnerability Reporting](https://github.com/openspug/spug-agent/security/advisories/new) for `openspug/spug-agent` or email [security@spug.dev](mailto:security@spug.dev). If GitHub's private form is unavailable, use email. Please keep details out of public issues and pull requests until a fix or mitigation is available.

Include the release tag or commit, Linux distribution and architecture, target service, impact and a minimal reproduction using test data. Redact hostnames, tokens and customer data. Never send private keys, the contents of the state directory or unredacted logs. We will coordinate remediation and disclosure with the reporter.

## Supported versions

Security fixes target `main` and the [latest stable GitHub release](https://github.com/openspug/spug-agent/releases/latest). Before the first stable release, report against `main`. Older tags, prereleases and custom builds have no guaranteed backports. Identify the installed build with `spug-agent -version`. The API compatibility version sent in heartbeats is tracked separately.

## Verify a release

Choose a published tag and run this in an empty directory. Use `spug-agent-linux-arm64` on ARM64. Verify the exact filename before installing or executing the binary.

```sh
(
  set -eu
  base=https://github.com/openspug/spug-agent/releases/download/v1.0.0
  file=spug-agent-linux-amd64
  curl -fsSLO "$base/$file"
  curl -fsSLO "$base/SHA256SUMS"
  awk -v file="$file" '$2 == file' SHA256SUMS | sha256sum -c -
)
```

Stop if the entry is missing or verification fails. With both Linux binaries, `install.sh` and `spug-agent.service` present, run `sha256sum -c SHA256SUMS` to check all four. The [installation instructions](README.md#verify-and-install) also check the script before it runs as root.

SHA-256 checks detect mismatches against the manifest. Anyone able to replace both the files and the manifest could supply matching hashes. For independent verification, review the tagged source and compare a local `make release VERSION=v1.0.0` build using the same tag and Go toolchain.

## Threat boundaries

- **Host and operator.** Root installs the account, systemd unit and, where available, a Polkit rule permitting reload of six units. The non-root daemon refuses UID 0. Root, the OS, the service account, designated key readers and locally installed hooks must be trusted. Compromise of that account can expose its keys and exercise its OS permissions even in `readonly` mode.
- **Control plane.** The agent opens no inbound management port. It trusts the enrolled HTTPS origin for orders and authorization, signs requests after enrollment with a local Ed25519 identity and reports host metadata, capabilities, optional discovery data and deployment receipts. For issuance, only the public CSR and public-key digest accompany order identifiers. The agent never uploads the TLS private key.
- **Deployment.** Automated changes require a local managed binding and Console authorization. The agent checks lease expiry, revision and generation before deploying. It runs fixed target commands or named, root-controlled hooks. Review hook code and the configured verification address before granting access. Manual administrator actions such as importing a baseline or rolling back are local operations.
- **Recovery.** Imports check the hostname, validity period and key match. The operator must supply a trusted, working rollback chain. New orders undergo chain and identity validation. A pinned local handshake confirms the selected listener, with separate external verification for direct nodes. A first deployment with `--greenfield` has no prior certificate. Investigate failed rollbacks and interrupted deployments immediately.

If a host is compromised, isolate it, revoke the agent and bindings in the Console, replace exposed credentials and arrange certificate revocation and reissuance as needed. See [revocation and removal](README.md#revoke-and-uninstall) and the [Spug SSL security model](https://ssl.spug.dev/security).
