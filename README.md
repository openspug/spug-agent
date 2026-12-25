English | [简体中文](README.zh-CN.md)

# Spug SSL Agent

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/openspug/spug-agent)](go.mod)
[![CI](https://github.com/openspug/spug-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/openspug/spug-agent/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/openspug/spug-agent)](https://github.com/openspug/spug-agent/releases/latest)

**An open-source, non-root Linux SSL/TLS deployment agent for [Spug SSL](https://ssl.spug.dev).** With 64-day, 100-day and 47-day certificates, one question comes up more often. After renewal, do clients actually receive the new certificate?

Spug Agent generates keys on the host, checks the certificate and service configuration, reloads the service and verifies the live TLS handshake. It opens **no inbound management port**.

[Security model](https://ssl.spug.dev/security) · [Local CLI and `spug mcp`](https://ssl.spug.dev/ai) · [Report a vulnerability](SECURITY.md)

## Why an agent when OpenSpug is agentless?

[OpenSpug](https://github.com/openspug/spug) can manage hosts over SSH. For certificate renewals, TLS private keys should never leave the server, and a cloud platform shouldn't need your root SSH key. A small local process can run `nginx -t`, `haproxy -c` or `postconf -n` with the host's own configuration, request a graceful reload and check the certificate served by the local listener using TLS with SNI or SMTP STARTTLS.

If a local check fails after the switch, the agent automatically rolls back. It restores the prior symlink, reloads if needed and verifies the previous certificate. A failed recovery is reported explicitly.

## Supported Linux targets

| Target | Local check | Reload | Live check |
| --- | --- | --- | --- |
| `nginx` | `nginx -t` | `systemctl reload nginx` | TLS 443 |
| `apache` | `apachectl configtest` | `systemctl reload apache2.service` or `systemctl reload httpd.service` | TLS 443 |
| `haproxy` | `haproxy -c -f /etc/haproxy/haproxy.cfg` | `systemctl reload haproxy` | TLS, default 443. Local `combined.pem` defaults to `0600` |
| `postfix` | `postconf -n` | `systemctl reload postfix.service` | SMTP STARTTLS 25 or 587 |
| `dovecot` | `doveconf -n` | `systemctl reload dovecot.service` | TLS 993 or 995 |
| `files_hook` | Named hook `check` | Named hook `reload` | TLS or SMTP STARTTLS on the configured port |

Apache unit selection depends on installed unit files. `postconf -n` and `doveconf -n` read the effective configuration. They cannot prove the service will serve the new certificate. Each check and reload has a 15-second timeout.

For `files_hook`, define a named pair in `/etc/spug/agent.yaml` before binding with `--target files_hook --hook mail-gateway --protocol tls --port 8443`. The programs run as `spug-agent`. Root must own the config, programs and parent directories, with no group or other write access. The control plane cannot supply shell commands, scripts or arguments.

```yaml
hooks:
  mail-gateway:
    check: /usr/local/sbin/check-mail-gateway
    reload: /usr/local/sbin/reload-mail-gateway
```

## Verify and install

Use Linux amd64 or arm64 with systemd. Pick a [published tag](https://github.com/openspug/spug-agent/releases) and replace `v1.0.0` below if needed. This checks the installer before running it as root. `SPUG_DOWNLOAD_BASE` pins the binary and its checksum manifest to the same release. The [installer](agent/packaging/install.sh) checks the binary before installing it. See [manual binary verification](SECURITY.md#verify-a-release).

```sh
(
  set -eu
  base=https://github.com/openspug/spug-agent/releases/download/v1.0.0
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  curl -fsSLO "$base/install.sh"
  curl -fsSLO "$base/SHA256SUMS"
  awk '$2 == "install.sh"' SHA256SUMS | sha256sum -c -
  sudo env SPUG_DOWNLOAD_BASE="$base" sh ./install.sh
)
```

**Installation permissions.** Root creates the `spug-agent` system account, installs the binary and [systemd unit](agent/packaging/spug-agent.service), and prepares `/var/lib/spug-agent` (`0750`) and `/etc/ssl/spug` (`0755`). Where Polkit is detected, the installer writes `/etc/polkit-1/rules.d/50-spug-agent-reload.rules`. It grants the account `reload` for six units only — nginx, apache2, httpd, haproxy, postfix and dovecot. Without Polkit, arrange equivalent narrow reload permissions locally.

**Runtime authorization.** The daemon refuses root. The unit sets `NoNewPrivileges=true` and `ProtectSystem=strict`, with writable paths for agent state and certificates. The OS grants above apply to the account immediately. The agent starts in `readonly` on a fresh install. Automated certificate writes and reloads require per-site authorization in the Console and a matching local managed binding. Reinstalling preserves existing bindings.

## Enroll in read-only mode

Get a one-time enrollment token from the [Spug SSL Console](https://ssl.spug.dev). Run `discover` for a local preview. To opt into periodic discovery reports, append `--discover` to the installer command above (`sh ./install.sh --discover`). Reporting is off by default. It includes site names, target types, expiry dates and possible Certbot or acme.sh conflicts. Check `skipped` for unreadable entries.

```sh
spug-agent -version
sudo -u spug-agent /usr/local/bin/spug-agent preflight
sudo -u spug-agent /usr/local/bin/spug-agent discover
sudo -u spug-agent /usr/local/bin/spug-agent enroll \
  --api https://ssl.spug.dev --name "$(hostname)" \
  --state-dir /var/lib/spug-agent --token-prompt
sudo systemctl enable --now spug-agent
```

Use the hidden prompt or `--token-file` with a `0600` file readable by the service account. Keep tokens out of command arguments and logs. Enrollment creates a local Ed25519 identity. Subsequent requests are signed and sent over outbound HTTPS, including heartbeats, polling and deployment receipts.

## Authorize a site and import its current certificate

Back up the existing configuration and resolve competing renewal jobs. Authorize the site in the Console. Use this host's **binding UUID** (distinct from the site ID), authorization revision and deployment generation (minimum `1`) for the three variables below. Match the authorized domain, target and any additional `--sans`. Pause the daemon during the changeover.

```sh
sudo systemctl stop spug-agent
sudo /usr/local/bin/spug-agent init-binding \
  --binding-id "$BINDING_ID" --domain edge.example.com --target nginx \
  --auth-revision "$AUTH_REVISION" --deployment-gen "$DEPLOYMENT_GENERATION" \
  --import-from-cert /etc/nginx/tls/fullchain.pem \
  --import-from-key /etc/nginx/tls/privkey.pem --yes
```

Use regular PEM files. Resolve symlinks first and supply an unencrypted key with mode `0600` or `0400`. The import checks the key pair, hostname and validity period. It copies the baseline to `releases/backup`, creates the relative link `current → releases/backup` and merges the binding into `/etc/spug/agent.yaml` in `managed` mode. It leaves the originals in place and refuses to replace an existing link or backup.

- **Existing baseline** — omit both import flags if `current` already points to a valid release. A new HTTP-only site can use `--greenfield` instead. It has no prior certificate to restore on the first deployment.
- **Service access** — site directories default to `0750`. The public `fullchain.pem` and leaf `cert.pem` are `0644`. Deployed `privkey.pem` and HAProxy's `combined.pem` default to `0600`. Use `--target-group` only for a dedicated group trusted to read keys. This sets key files to `0640`. The agent must belong to that group to publish future releases.
- **Verification** — the agent tries `127.0.0.1`, then `::1` if the connection fails. Use `--verify-addr '[::1]:8443'` to select a specific local listener. For `*.example.com` the directory is `_wildcard.example.com` and SNI defaults to `www.example.com`. Set `--server-name` to the authorized hostname if different.

Point the service at `current` yourself. For Nginx, update the server block, test and reload it, then start the daemon only after confirming the existing certificate is still live. The service account must also be able to run the target's check and read its required files.

```nginx
ssl_certificate     /etc/ssl/spug/edge.example.com/current/fullchain.pem;
ssl_certificate_key /etc/ssl/spug/edge.example.com/current/privkey.pem;
```

```sh
sudo -u spug-agent /usr/local/bin/spug-agent preflight
sudo -u spug-agent nginx -t && sudo systemctl reload nginx
openssl s_client -connect 127.0.0.1:443 -servername edge.example.com </dev/null 2>/dev/null |
  openssl x509 -noout -serial -fingerprint -sha256
```

Compare the fingerprint with `openssl x509 -in /etc/nginx/tls/fullchain.pem -noout -fingerprint -sha256`. If the checks pass and the fingerprints match, run `sudo systemctl start spug-agent`.

## Renewal and recovery

For `agent_local_csr`, the agent generates a `0600` TLS key inside `pending/` (`0700`). Only the public CSR and SHA-256 digest of the public key accompany the order and binding IDs. The agent downloads the public chain, verifies trust, key match, SANs, serial and fingerprint, then stages `releases/<runID>`. It rechecks authorization, switches `current` atomically, checks configuration, reloads and pins the live leaf fingerprint. Direct nodes await independent external verification. CDN and anycast bindings skip that external check.

For manual rollback, keep the local managed binding and a valid `previous` release. Pause automation, restore the previous release and check the endpoint before resuming.

```sh
sudo systemctl stop spug-agent
sudo -u spug-agent /usr/local/bin/spug-agent rollback edge.example.com
sudo journalctl -u spug-agent -n 50
```

Manual rollback writes its status to `/var/lib/spug-agent/rollback-<domain>.json`. For automatic rollback, inspect `/var/lib/spug-agent/receipts/` for link restoration, reload and handshake results. An interrupted deployment or `rollback_failed` requires immediate inspection of `current` and the live certificate. Resolve the cause before running `sudo systemctl start spug-agent`.

## Revoke and uninstall

1. Stop the agent with `sudo systemctl stop spug-agent`. In the Console, revoke the site's authorization. For a single site, remove its binding from `/etc/spug/agent.yaml`, set `agent_mode: readonly` if no bindings remain, run `preflight` and restart the agent. For full removal, also revoke the agent identity and unused enrollment tokens.
2. Move each service to independent certificate paths, configure replacement renewals, reload and verify the live endpoints. Retain required backups and audit records securely. Revoking agent access does not revoke issued certificates.
3. For full removal, run the following only after no service depends on the agent's files. Delete each retired site directory separately. Remove only accounts, groups and hooks dedicated to this installation.

```sh
sudo systemctl disable --now spug-agent
sudo rm -f /etc/systemd/system/spug-agent.service /etc/polkit-1/rules.d/50-spug-agent-reload.rules
sudo systemctl daemon-reload
sudo rm -f /usr/local/bin/spug-agent /etc/spug/agent.yaml
sudo rm -rf /var/lib/spug-agent /etc/ssl/spug/edge.example.com
sudo rmdir /etc/ssl/spug
sudo userdel spug-agent
if getent group spug-agent >/dev/null; then sudo groupdel spug-agent; fi
```

## Build and verify

Use Go 1.26.12 as specified in [go.mod](go.mod) and a C compiler for the race detector.

```sh
make build
make test
make release VERSION=v1.0.0
(cd dist/downloads && sha256sum -c SHA256SUMS)
```

`-version` and `--version` print the release tag (`dev` by default). `version` and `preflight` show it in JSON. Enrollment, heartbeats and target eligibility use API compatibility version `1.4.4` independently. The [release workflow](.github/workflows/release.yml) builds both Linux architectures on `v*` tags or a manual run against an existing version tag.

[Apache License 2.0](LICENSE)
