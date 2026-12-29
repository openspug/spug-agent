# spug-agent 2.0.0

[开源仓库](https://github.com/openspug/spug-agent) · Apache-2.0

## 安装与接管

1. 在控制台生成一次性注册码。在已授权的 Linux 主机上下载并检查安装脚本，再执行安装命令。请在隐藏提示中输入注册码，切勿写入命令、日志或对话。

```sh
curl -fsSLo install.sh https://ssl.spug.dev/install.sh
sudo sh install.sh --mode managed --discover --api https://ssl.spug.dev --name "$(hostname)" --token-prompt
```

2. 用 `spug-agent preflight`、`spug-agent discover` 和控制台核对站点、证书、冲突及跳过原因。新装默认托管并发现，可用 `--mode readonly` 限制为只读或用 `--no-discover` 关闭上报。升级时省略参数会保留原有策略。已安装时可用 `spug-agent setup` 注册，批量注册可用 `--token-file` 指向服务账户可读的私有文件。
3. 由管理员在控制台确认接管。普通站点优先 HTTP-01，通配符或端口 80 不可达时使用 DNS-01。接管后默认自动续签。遇到阻碍请用 `spug onboard diagnose --site <id>`，禁止改用 Certbot、acme.sh、面板签发或手改配置绕过 Spug。

`spug-agent` 以非 root 账户运行。隔离网络的 root 助手通过 Unix socket 接收固定 RPC，每次写入或重载前检查本机策略。只读模式禁止写入和重载。状态目录仅允许 Web 工作进程穿越到公开挑战文件，挑战清理失败时 15 分钟后自动过期。私钥不离开本机，永久拒绝 `certificates:key:read`。

空闲心跳约每 30 秒一次，启用发现后约每 5 分钟上报，控制台状态变更时提前刷新。部署时仍会实时核对授权和租约。收到 HTTP 429 后守护进程遵循 Retry-After 并加随机延迟，连续限流时指数退避。回执从本地重新发送，不重复切换证书或重载服务。

## 已有手动绑定与 `init-binding`

`/etc/spug/agent.yaml`、Hook 程序和上级目录由 root 控制，不允许组或其他用户写入。仅在完成备份、旧工具冲突处理和控制台授权后启用托管。

授权后从控制台复制每台主机的绑定命令，或通过 `spug sites get "$SITE_ID" --json` 查找匹配该主机 `agent_id` 的 `bindings[].id`。使用最新 `authorization_revision` 和 `max(1, deployment_generation)`，不要填写站点 ID。命令按站点合并写入 `/etc/spug/agent.yaml`，Agent 在下一轮读取。

已有 HTTPS 时，先将原证书链和匹配私钥分别放在站点目录的 `releases/backup/fullchain.pem` 和 `privkey.pem`，将 `current` 相对链接到 `releases/backup`。确保 `spug-agent` 可读，私钥权限为 `0600`，HAProxy 另需同一证书和私钥的 `combined.pem`（`0600`）。确认服务已引用 `current` 下的文件。已过期证书需显式指定 `--allow-expired-baseline`，回滚仅接受原证书指纹。仅全新 HTTP 站点可追加 `--greenfield`，此时无旧证书可回滚。

```sh
sudo /usr/local/bin/spug-agent init-binding \
  --binding-id "$BINDING_ID" \
  --domain edge.example.com \
  --sans 'www.example.com' \
  --target nginx \
  --auth-revision "$AUTH_REVISION" \
  --deployment-gen "$DEPLOYMENT_GEN" \
  --yes
```

配置示例（`authorization_revision` 必须严格匹配控制台授权修订号；`deployment_generation` 为初始最低代次，后续自动续签代次按单调不降校验并持久化在状态目录 `generations.json` 中以防回滚攻击）：

```yaml
agent_mode: managed
discover_unmanaged_enabled: true
hooks:
  java-tls:
    check: /usr/local/sbin/check-java-tls
    reload: /usr/local/sbin/reload-java-tls
bindings:
  81a415ff-63d7-43dc-a7f4-ef96bb888899:
    domain: edge.example.com
    sans: [www.example.com]
    target_type: files_hook
    hook: java-tls
    protocol: tls
    port: 8443
    authorization_revision: 1
    deployment_generation: 1
    verify_topology: direct_node
    allow_greenfield: false
```

- 内置目标省略 `hook`。`nginx`、`apache`、`haproxy` 默认 TLS 443，`postfix` 使用 SMTP STARTTLS 25 或 587，`dovecot` 使用 TLS 993 或 995。`files_hook` 指定 `tls` 或 `smtp` 和本机端口。检查与重载命令各限 15 秒，不继承调用者环境。
- 自动接管使用 `/etc/ssl/spug/<site-id>`，配置快照位于 `/etc/spug/managed/<binding-id>/snapshots`。手工绑定的 `site_dir` 默认使用 `/etc/ssl/spug/<domain>`，通配符主域名目录使用 `_wildcard.example.com`。通配符必须明确指定实际验真域名，例如 `--server-name api.example.com`，不猜测 `www.`。
- 每个操作或订单在 `pending/<id>/` 内独立生成 `0600` 私钥。Agent 只提交公开 CSR 和公钥摘要，下载公开证书链后校验密钥对、SAN、有效期、序列号、指纹及信任链，再原子切换并重载。V2 心跳返回 404 时回退到 V1。
- 本机回环验真通过后，`direct_node` 上报 `awaiting_external_verify`，由控制面独立核验证书。25/587 使用 SMTP STARTTLS，443/8443/465/993/995 使用 TLS。真实的 `lb_anycast` 或 `cdn_proxy` 标记为 `skipped_non_direct`。
- `receipts/<runID>.v2`（V1 为 `.json`）保留部署回执，`.ack` 表示已确认。中断阶段带 `INTERRUPTED_VERIFY_MANUALLY` 时先人工核对软链与在用证书。同一运行不会重复重载。回滚未验真时立即检查流量。管理员可执行 `spug-agent rollback edge.example.com` 恢复 `previous` 并在本机复核。
