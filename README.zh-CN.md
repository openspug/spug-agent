[English](README.md) | 简体中文

# Spug SSL Agent

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/openspug/spug-agent)](go.mod)
[![CI](https://github.com/openspug/spug-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/openspug/spug-agent/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/openspug/spug-agent)](https://github.com/openspug/spug-agent/releases/latest)

**[Spug SSL](https://ssl.spug.dev) 的开源 Linux SSL/TLS 证书部署工具，以非 root 用户运行。** 无论证书有效期是 64 天、100 天还是 47 天，每次续签后都要确认客户端实际拿到的是新证书。

Agent 在本机生成私钥，核对证书，检查服务配置，重载后再通过真实握手验证结果。**无需开放入站管理端口。**

[安全模型](https://ssl.spug.dev/security) · [本地 CLI 与 `spug mcp`](https://ssl.spug.dev/ai) · [报告安全漏洞](SECURITY.md)

## OpenSpug 免装 Agent，为什么证书部署要装？

[OpenSpug](https://github.com/openspug/spug) 可以通过 SSH 管理主机。自动续签时，TLS 私钥应始终留在本机，云平台也不该持有服务器的 root SSH 密钥。Agent 可以直接读取本机配置，执行 `nginx -t`、`haproxy -c` 或 `postconf -n`，请求服务平滑重载，再用带 SNI 的 TLS 握手或 SMTP STARTTLS 验证服务实际返回的证书。

切换后若本地检查失败，Agent 会按固定步骤自动回滚。先恢复原来的软链接，必要时重新加载服务，再握手核对旧证书。恢复失败时会明确上报。

## 支持的六类 Linux 目标

| 目标 | 本地检查 | 重载命令 | 握手验证 |
| --- | --- | --- | --- |
| `nginx` | `nginx -t` | `systemctl reload nginx` | TLS 443 |
| `apache` | `apachectl configtest` | `systemctl reload apache2.service` 或 `systemctl reload httpd.service` | TLS 443 |
| `haproxy` | `haproxy -c -f /etc/haproxy/haproxy.cfg` | `systemctl reload haproxy` | TLS，默认 443。本机生成的 `combined.pem` 默认权限为 `0600` |
| `postfix` | `postconf -n` | `systemctl reload postfix.service` | SMTP STARTTLS 25 或 587 |
| `dovecot` | `doveconf -n` | `systemctl reload dovecot.service` | TLS 993 或 995 |
| `files_hook` | 命名 Hook 的 `check` | 命名 Hook 的 `reload` | 指定端口的 TLS 或 SMTP STARTTLS |

Agent 根据本机安装的 systemd 单元文件选择 Apache 服务。`postconf -n` 和 `doveconf -n` 用于读取生效配置，服务是否已换用新证书还要靠握手确认。检查和重载各限时 15 秒。

使用 `files_hook` 时，先在 `/etc/spug/agent.yaml` 定义命名 Hook，再用 `--target files_hook --hook mail-gateway --protocol tls --port 8443` 绑定。两个程序均以 `spug-agent` 身份执行。配置文件、程序及各级父目录须归 root 所有，组和其他用户均不可写。远端不能下发任意命令、脚本或参数。

```yaml
hooks:
  mail-gateway:
    check: /usr/local/sbin/check-mail-gateway
    reload: /usr/local/sbin/reload-mail-gateway
```

## 校验并安装

适用于使用 systemd 的 Linux amd64 或 arm64 主机。先选定[已发布的标签](https://github.com/openspug/spug-agent/releases)，按需替换示例中的 `v1.0.0`。以下命令先校验安装脚本，再以 root 身份执行。`SPUG_DOWNLOAD_BASE` 让脚本从同一版本下载二进制文件和校验清单。[安装脚本](agent/packaging/install.sh) 会在安装前校验二进制文件，也可以[手动校验](SECURITY.md#verify-a-release)。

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

**安装权限**　root 创建系统账户 `spug-agent`，安装二进制文件和 [systemd 单元](agent/packaging/spug-agent.service)，并创建 `/var/lib/spug-agent`（`0750`）和 `/etc/ssl/spug`（`0755`）。检测到 Polkit 时，脚本会写入 `/etc/polkit-1/rules.d/50-spug-agent-reload.rules`，仅允许该账户对 nginx、apache2、httpd、haproxy、postfix、dovecot 六个服务单元执行 `reload`。未安装 Polkit 时，需在本机单独授予同等范围的重载权限。

**运行授权**　守护进程拒绝以 root 身份启动。systemd 单元启用 `NoNewPrivileges=true` 和 `ProtectSystem=strict`，为状态和证书目录保留写权限。上述系统权限在安装后即生效。全新安装默认处于 `readonly` 模式，自动写入站点证书和重载服务还需在控制台逐站授权，并在本机配置匹配的托管绑定。重装会保留已有绑定。

## 只读注册

在 [Spug SSL 控制台](https://ssl.spug.dev) 获取一次性注册令牌。执行 `discover` 可在本机预览扫描结果。默认关闭定期上报，如需开启，在上面的安装命令末尾追加 `--discover`（`sh ./install.sh --discover`）。上报内容包括域名、目标类型、到期时间和潜在的 Certbot 或 acme.sh 冲突。无法读取的项目计入 `skipped`。

```sh
spug-agent -version
sudo -u spug-agent /usr/local/bin/spug-agent preflight
sudo -u spug-agent /usr/local/bin/spug-agent discover
sudo -u spug-agent /usr/local/bin/spug-agent enroll \
  --api https://ssl.spug.dev --name "$(hostname)" \
  --state-dir /var/lib/spug-agent --token-prompt
sudo systemctl enable --now spug-agent
```

在隐藏输入提示下粘贴令牌，也可以用 `--token-file` 指定服务账户可读、权限为 `0600` 的文件。不要把令牌写进命令参数或日志。注册时 Agent 在本机生成 Ed25519 密钥对，之后的心跳、轮询、部署回执等请求均签名后通过出站 HTTPS 发送。

## 授权站点并导入现有证书

先备份服务配置，处理重复续签任务，再在控制台授权站点。下面三个变量依次使用这台主机的**绑定 UUID**（注意与站点 ID 区分）、授权修订号和部署代次（至少为 `1`）。域名、目标类型和额外的 `--sans` 应与授权一致。切换期间先暂停 Agent。

```sh
sudo systemctl stop spug-agent
sudo /usr/local/bin/spug-agent init-binding \
  --binding-id "$BINDING_ID" --domain edge.example.com --target nginx \
  --auth-revision "$AUTH_REVISION" --deployment-gen "$DEPLOYMENT_GENERATION" \
  --import-from-cert /etc/nginx/tls/fullchain.pem \
  --import-from-key /etc/nginx/tls/privkey.pem --yes
```

请提供普通 PEM 文件。若原路径是软链接，先找到实际文件。私钥须未加密，权限为 `0600` 或 `0400`。导入时会检查证书与私钥是否匹配、证书是否覆盖服务域名且在有效期内。检查通过后，Agent 把文件复制到 `releases/backup`，创建相对软链接 `current → releases/backup`，将绑定合并写入 `/etc/spug/agent.yaml` 并启用 `managed` 模式。原文件保持不变，已有的软链接或备份不会被覆盖。

- **已有回滚版本**　如果 `current` 已指向有效版本，省略两个导入参数。仅全新的 HTTP 站点可改用 `--greenfield`，首次部署时没有旧证书可恢复。
- **服务读取权限**　站点目录默认 `0750`。公开证书链 `fullchain.pem` 和叶证书 `cert.pem` 为 `0644`，部署后的 `privkey.pem` 和 HAProxy 的 `combined.pem` 默认为 `0600`。仅在确有需要时用 `--target-group` 指定可信的专用组，私钥文件权限随之改为 `0640`。Agent 账户也须加入该组，才能写入后续版本。
- **握手地址**　Agent 先连接 `127.0.0.1`，连接失败再试 `::1`。可用 `--verify-addr '[::1]:8443'` 指定本机监听地址。泛域名 `*.example.com` 对应目录 `_wildcard.example.com`，默认 SNI 为 `www.example.com`。如需验证其他已授权主机名，请指定 `--server-name`。

服务配置需手动改为读取 `current` 下的文件。以 Nginx 为例，修改对应的 server 块，检查并重载服务，确认仍在使用原证书后再启动 Agent。服务账户须能执行配置检查并读取所需文件。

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

用 `openssl x509 -in /etc/nginx/tls/fullchain.pem -noout -fingerprint -sha256` 查看原证书指纹。检查通过、两边指纹一致后，再执行 `sudo systemctl start spug-agent`。

## 续签与回滚

在 `agent_local_csr` 模式下，Agent 在 `pending/`（`0700`）内生成权限为 `0600` 的 TLS 私钥。申请时，除订单和绑定 ID 外，只提交公开 CSR 和公钥的 SHA-256 摘要。Agent 下载公开证书链，检查信任链、密钥配对、SAN、序列号和指纹，将新版本写入 `releases/<runID>`。再次核对授权后，原子切换 `current`，检查配置，重载服务，再握手比对叶证书指纹。直连节点还需等待独立的外部验证，CDN 和任播绑定会跳过这一步。

手动回滚需要保留本地托管绑定和有效的 `previous` 版本。先暂停自动部署，恢复上一版，检查实际对外提供的证书后再恢复自动部署。

```sh
sudo systemctl stop spug-agent
sudo -u spug-agent /usr/local/bin/spug-agent rollback edge.example.com
sudo journalctl -u spug-agent -n 50
```

手动回滚的结果保存在 `/var/lib/spug-agent/rollback-<domain>.json`。自动回滚时，在 `/var/lib/spug-agent/receipts/` 中可查看软链接恢复、服务重载和握手验证结果。部署中断或出现 `rollback_failed` 时，立即检查 `current` 和服务正在使用的证书。处理完故障再执行 `sudo systemctl start spug-agent`。

## 撤销授权与卸载

1. 先用 `sudo systemctl stop spug-agent` 停止 Agent，在控制台撤销站点授权。只解绑一个站点时，从 `/etc/spug/agent.yaml` 删除相应绑定。若已无其他绑定，设为 `agent_mode: readonly`。执行 `preflight` 后重启 Agent。完全卸载时，还要在控制台撤销 Agent 身份和未使用的注册令牌。
2. 将各服务切换到独立的证书路径，安排后续续签，重载并验证线上证书。安全保留必要的备份与审计记录。撤销 Agent 授权不会吊销已签发的证书。
3. 确认没有服务依赖 Agent 的文件后，再执行以下卸载命令。逐个删除已停用的站点目录。只移除这次安装专用的账户、组和 Hook 程序。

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

## 构建与验证

使用 [go.mod](go.mod) 指定的 Go 1.26.12。竞态检测还需要 C 编译器。

```sh
make build
make test
make release VERSION=v1.0.0
(cd dist/downloads && sha256sum -c SHA256SUMS)
```

`-version` 和 `--version` 输出发布标签（默认 `dev`），`version` 和 `preflight` 以 JSON 展示该版本。注册、心跳和目标能力检查单独使用 API 兼容版本 `1.4.4`。[发布工作流](.github/workflows/release.yml) 在推送 `v*` 标签或手动选择已有版本标签时构建两个 Linux 架构的安装包。

[Apache License 2.0](LICENSE)
