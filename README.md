# spug-agent

Open-source, non-root Linux TLS certificate deployment agent for [Spug SSL](https://ssl.spug.dev) (`v1.4.4`, Apache-2.0).

开源非 root Linux 证书自动部署与续签 Agent（Apache-2.0），专为 [Spug SSL](https://ssl.spug.dev) 设计：私钥永不离开服务器、零远程代码执行（Zero RCE）、默认只读、原子软链切换与三态回滚验真。

---

## Quick Install (Linux `amd64` / `arm64`)

```sh
curl -fsSL https://ssl.spug.dev/install.sh | sudo sh
```

- **Default read-only & discovery OFF**: `install.sh` verifies the binary against [`SHA256SUMS`](https://ssl.spug.dev/downloads/SHA256SUMS), creates a dedicated `spug-agent` system user, initializes `/var/lib/spug-agent` (`0750`) and `/etc/ssl/spug` (`0750`), installs a hardened `spug-agent.service` systemd unit (`NoNewPrivileges=true`), and installs a minimal reload-only Polkit rule when Polkit is present.
- **Opt-in read-only site discovery**: pass `--discover` only if you want `spug-agent` to report discovered sites and Certbot/acme.sh conflicts:

```sh
curl -fsSL https://ssl.spug.dev/install.sh | sudo sh -s -- --discover
```

### Verify Checksums Manually

Release checksums are published at [`https://ssl.spug.dev/downloads/SHA256SUMS`](https://ssl.spug.dev/downloads/SHA256SUMS):

```sh
file=spug-agent-linux-amd64 # or spug-agent-linux-arm64
curl -fsSLO "https://ssl.spug.dev/downloads/$file"
curl -fsSLO "https://ssl.spug.dev/downloads/SHA256SUMS"
awk -v file="$file" '$2 == file {print}' SHA256SUMS | sha256sum -c -
sudo install -m 0755 "$file" /usr/local/bin/spug-agent
```

---

## Build from Source

Requires Go 1.26.12 or later.

```sh
# Local build
go build ./cmd/spug-agent

# Run full test suite (with race detector)
make test

# Cross-compile Linux amd64/arm64 release artifacts + install.sh + SHA256SUMS
make release
```

---

## Security Architecture

| Guarantee | Mechanism |
| --- | --- |
| **Dedicated Non-Root Account** | Runs as system user `spug-agent` (`run` refuses `euid == 0`). Hardened systemd unit with `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `UMask=0027`, and `ReadWritePaths=/var/lib/spug-agent /etc/ssl/spug`. |
| **Outbound HTTPS Only · Ed25519 Signed** | Opens **no inbound management port**. Every API request after enrollment is signed with the host's local Ed25519 private key (`X-Signature`, `X-Agent-ID`, `X-Timestamp`, `X-Nonce`) with timestamp window and nonce replay protection. |
| **Private Keys Never Leave the Host** | For `agent_local_csr`, `spug-agent` generates the site private key (`0600`) locally under `pending/privkey.pem` and submits only the public CSR and public-key SHA-256 digest. After issuance, it downloads only the public certificate chain and verifies keypair match, SANs, serial, fingerprint, and trust chain locally before staging. |
| **Zero RCE · Root-Controlled Local Config** | `/etc/spug/agent.yaml`, hook executables, and all parent directories must be root-owned and non-group/world-writable. The control plane can reference an approved named hook only — never remote shell commands, scripts, or arguments. |
| **Atomic Switch & 3-State Rollback Evidence** | Stages into `releases/<runID>`, atomically updates `previous` and `current` symlinks, validates target config syntax before reload, reloads with 15s timeout and clean environment, and pins the live loopback TLS/STARTTLS handshake. On any failure, automatically restores the previous release and reports 3-state rollback evidence (`symlink_restored`, `reload_restored: null \| true \| false`, `local_rollback_handshake_ok`). |
| **Monotonic Anti-Rollback & Durable Receipts** | Persists signed-off `deployment_generation` watermarks in `generations.json` and atomic `receipts/<runID>.json` markers (`.ack` once acknowledged) to prevent downgrade replays or duplicate reloads after crashes. |

### Supported Linux Targets (6)

| Target | Min Version | Config Check → Reload | Local Loopback Verification |
| --- | --- | --- | --- |
| `nginx` | `1.4.0` | `nginx -t` → `systemctl reload nginx` | TLS 443 (SNI + leaf SHA-256 pin) |
| `apache` | `1.4.1` | `apachectl configtest` → `apachectl graceful` | TLS 443 |
| `haproxy` | `1.4.2` | `haproxy -c -f /etc/haproxy/haproxy.cfg` → `systemctl reload haproxy` | TLS 443 (locally assembled `0600` `combined.pem`) |
| `postfix` | `1.4.2` | `postfix check` → `postfix reload` | SMTP STARTTLS 25 / 587 |
| `dovecot` | `1.4.2` | `doveconf -n` → `doveadm reload` | TLS 993 / 995 |
| `files_hook` | `1.4.2` | Local root-owned named hook `check` → `reload` | TLS or SMTP STARTTLS on configured local port |

---

## CLI Commands

An idle Agent sends heartbeats roughly every 30 seconds and, if enabled, discovery reports about every five minutes. On HTTP 429 it honors Retry-After and adds jitter and backoff. Retrying a saved deployment receipt does not repeat the installation or reload.

| Command | Purpose |
| --- | --- |
| `spug-agent version` | Print JSON version, mode, OS/arch, and detected capabilities. |
| `spug-agent preflight [--config /etc/spug/agent.yaml]` | Validate local configuration, permissions, hook count, and capabilities. |
| `spug-agent discover [--scan-dir <dir>]` | Read-only scan of TLS server configs and Certbot / `acme.sh` timer conflicts. |
| `spug-agent enroll --api <https-origin> --name <host> --state-dir /var/lib/spug-agent --token-prompt` | One-time read-only enrollment using a hidden stdin prompt (or `--token-file <0600-path>`). Never pass tokens as CLI flags. |
| `sudo spug-agent init-binding --binding-id <uuid> --domain <domain> --target <target> [--greenfield] --yes` | Safely initialize `/etc/ssl/spug/<domain>/{releases,pending,current}` and atomically merge a binding into `/etc/spug/agent.yaml`. |
| `spug-agent run [--config /etc/spug/agent.yaml] [--state-dir /var/lib/spug-agent] [--once]` | Run the non-root Linux agent loop (heartbeat, optional discovery, receipt replay, long-poll, CSR & deployment execution). |
| `spug-agent rollback <domain>` | Manually restore the `previous` release symlink, run config check + reload, and verify the live local handshake. |
| `spug-agent csr <domain> [--key-algo ECDSA_P256\|RSA_2048] [--sans a.example.com,b.example.com]` | Generate a local `0600` private key under the site's `pending/` directory and print only the public PEM CSR to stdout. |

### Example Quickstart

```sh
# 1. Inspect host
spug-agent version
spug-agent preflight
spug-agent discover

# 2. Enroll once in read-only mode (enter 1-hour single-use token at hidden prompt)
sudo -u spug-agent /usr/local/bin/spug-agent enroll \
  --api https://ssl.spug.dev \
  --name "$(hostname)" \
  --state-dir /var/lib/spug-agent \
  --token-prompt

# 3. Start the hardened systemd service
sudo systemctl enable --now spug-agent

# 4. Copy the approved command for this server from the console.
# The binding UUID and revisions must match this host's current authorization.
sudo /usr/local/bin/spug-agent init-binding \
  --binding-id "$BINDING_ID" \
  --domain edge.example.com \
  --sans www.example.com \
  --target nginx \
  --auth-revision "$AUTH_REVISION" \
  --deployment-gen "$DEPLOYMENT_GENERATION" \
  --yes
```

---

## First deployment

For an existing TLS service, prepare a rollback baseline before enabling management. Under the approved site directory, place the valid certificate chain and matching private key in `releases/backup/fullchain.pem` and `releases/backup/privkey.pem`. Make the files readable by the agent and set the key to mode `0600`. HAProxy also needs `combined.pem` at mode `0600`. Link `current` to `releases/backup` using a relative symlink. Confirm the service uses these paths. Reserve `--greenfield` for a new site without an existing certificate.

Use `--server-name` for a real host covered by a wildcard and `--port` for the approved service port. Verify the public endpoint after the first deployment.

## Documentation & License

- Agent Installation Guide: <https://ssl.spug.dev/agent>
- Security & Trust Boundaries: <https://ssl.spug.dev/security>
- License: [Apache License 2.0](LICENSE)
