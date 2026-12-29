#!/bin/sh
set -eu

fail() {
    printf '%s\n' "spug-agent: $*" >&2
    exit 1
}

MODE=managed
DISCOVER=true
mode_set=false
discover_set=false
api=${SPUG_API_URL:-https://ssl.spug.dev}
name=$(hostname)
prompt=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        --discover) DISCOVER=true; discover_set=true ;;
        --no-discover) DISCOVER=false; discover_set=true ;;
        --mode) [ "$#" -ge 2 ] || fail "missing mode"; MODE=$2; mode_set=true; shift ;;
        --api) [ "$#" -ge 2 ] || fail "missing origin"; api=$2; shift ;;
        --name) [ "$#" -ge 2 ] || fail "missing name"; name=$2; shift ;;
        --token-prompt) prompt=true ;;
        --help|-h)
            cat <<'USAGE'
Usage: install.sh [--mode managed|readonly] [--discover|--no-discover]
                  [--api HTTPS_ORIGIN] [--name HOST] [--token-prompt]
Fresh installs default to managed discovery. Upgrades preserve local policy
unless explicitly changed. --token-prompt also enrolls and starts the agent.
USAGE
            exit 0 ;;
        *) fail "unknown option" ;;
    esac
    shift
done
case "$MODE" in managed|readonly) ;; *) fail "invalid mode" ;; esac

[ "$(uname -s)" = Linux ] || fail "Linux is required"
[ "$(id -u)" = 0 ] || fail "run as root (sudo sh)"

machine=$(uname -m)
case "$machine" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) fail "unsupported architecture: $machine" ;;
esac

base=${SPUG_DOWNLOAD_BASE:-https://ssl.spug.dev/downloads}
while [ "${base%/}" != "$base" ]; do base=${base%/}; done
tmp=$(mktemp -d)
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT
trap 'cleanup; exit 1' HUP INT TERM

download() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$base/$1" -o "$tmp/$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$tmp/$1" "$base/$1"
    else
        fail "curl or wget is required"
    fi
}

digest() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1"
    else
        fail "sha256sum or shasum is required"
    fi
}

download SHA256SUMS
for file in spug-agent-linux-${ARCH} spug-agent-helper-linux-${ARCH}; do
    download "$file"
    expected=$(awk -v file="$file" '
        { sub(/\r$/, "") }
        NF == 2 && ($2 == file || $2 == "*" file) {
            if (length($1) != 64 || $1 ~ /[^0-9a-fA-F]/ || digest != "") exit 1
            digest = tolower($1)
        }
        END { if (digest == "") exit 1; print digest }
    ' "$tmp/SHA256SUMS") || fail "missing or invalid SHA256SUMS entry for $file"
    actual=$(digest "$tmp/$file")
    actual_digest=$(printf '%s' "${actual%% *}" | tr '[:upper:]' '[:lower:]')
    [ "$actual_digest" = "$expected" ] || fail "SHA-256 mismatch for $file"
done

if ! getent group spug-agent >/dev/null 2>&1 && ! grep -q '^spug-agent:' /etc/group; then
    if command -v groupadd >/dev/null 2>&1; then
        groupadd --system spug-agent
    else
        addgroup --system spug-agent
    fi
fi
if ! id -u spug-agent >/dev/null 2>&1; then
    if [ -x /usr/sbin/nologin ]; then
        nologin=/usr/sbin/nologin
    elif [ -x /sbin/nologin ]; then
        nologin=/sbin/nologin
    else
        nologin=$(command -v nologin || printf '%s' /bin/false)
    fi
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --gid spug-agent --home-dir /var/lib/spug-agent --no-create-home --shell "$nologin" spug-agent
    else
        adduser --system --ingroup spug-agent --home /var/lib/spug-agent --no-create-home --shell "$nologin" spug-agent
    fi
fi

install -d -m 0755 -o root -g root /etc/spug
[ -d /usr/local/bin ] || install -d -m 0755 -o root -g root /usr/local/bin
install -d -m 0700 -o root -g root /etc/spug/managed
# Allow Web workers to traverse to public challenges only. The sticky bit
# protects the root-owned snapshots directory from the service account.
install -d -m 1771 -o root -g spug-agent /var/lib/spug-agent
for path in /var/lib/spug-agent/http01 /var/lib/spug-agent/snapshots /etc/ssl/spug /etc/spug/agent.yaml; do
    [ ! -L "$path" ] || fail "refusing symlink at $path"
done
install -d -m 0755 -o spug-agent -g spug-agent /var/lib/spug-agent/http01 /etc/ssl/spug
install -d -m 0700 -o root -g root /var/lib/spug-agent/snapshots
for program in spug-agent spug-agent-helper; do
    install -m 0755 -o root -g root "$tmp/$program-linux-$ARCH" "/usr/local/bin/$program"
done

config=/etc/spug/agent.yaml
if [ ! -f "$config" ]; then
    printf 'agent_mode: %s\ndiscover_unmanaged_enabled: %s\n' "$MODE" "$DISCOVER" > "$tmp/agent.yaml"
    install -m 0640 -o root -g spug-agent "$tmp/agent.yaml" "$config"
else
    /usr/local/bin/spug-agent preflight >/dev/null
    awk -v mode="$MODE" -v discover="$DISCOVER" -v m="$mode_set" -v d="$discover_set" '
        /^agent_mode:/ && m=="true" { print "agent_mode: " mode; foundMode=1; next }
        /^discover_unmanaged_enabled:/ && d=="true" { print "discover_unmanaged_enabled: " discover; foundDiscovery=1; next }
        { print }
        END {
            if (m=="true" && !foundMode) print "agent_mode: " mode
            if (d=="true" && !foundDiscovery) print "discover_unmanaged_enabled: " discover
        }
    ' "$config" > "$tmp/agent.yaml"
    chmod 0640 "$tmp/agent.yaml"
    /usr/local/bin/spug-agent preflight --config "$tmp/agent.yaml" >/dev/null
    install -m 0640 -o root -g spug-agent "$tmp/agent.yaml" "$config"
fi

[ -d /etc/systemd/system ] || fail "systemd is required for the isolated helper"
cat > "$tmp/spug-agent-helper.socket" <<'UNIT'
[Unit]
Description=Spug SSL local helper socket

[Socket]
ListenStream=/run/spug-agent/helper.sock
SocketUser=spug-agent
SocketGroup=spug-agent
SocketMode=0600
DirectoryMode=0755
RemoveOnStop=true

[Install]
WantedBy=sockets.target
UNIT
cat > "$tmp/spug-agent-helper.service" <<'UNIT'
[Unit]
Description=Spug SSL privileged local helper
Requires=spug-agent-helper.socket
After=spug-agent-helper.socket

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/local/bin/spug-agent-helper
PrivateNetwork=true
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_CHOWN CAP_FOWNER CAP_KILL
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/etc/spug/managed /etc/ssl/spug /var/lib/spug-agent/snapshots
ReadWritePaths=-/run/nginx.pid -/run/openresty.pid -/run/apache2 -/run/httpd
ReadWritePaths=-/etc/nginx -/etc/apache2 -/etc/httpd -/usr/local/nginx/conf -/usr/local/openresty/nginx/conf -/opt/nginx/conf
ReadWritePaths=-/www/server/panel/vhost -/www/server/nginx/conf -/www/server/apache/conf -/opt/1panel -/etc/openresty
ReadWritePaths=-/var/log -/var/lib/nginx -/var/cache/nginx -/www/wwwlogs -/www/server/nginx/logs -/usr/local/nginx/logs -/usr/local/openresty/nginx/logs -/opt/nginx/logs
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
UMask=0077
UNIT
cat > "$tmp/spug-agent.service" <<'UNIT'
[Unit]
Description=Spug SSL Agent
Documentation=https://ssl.spug.dev/agent
After=network-online.target spug-agent-helper.socket
Wants=network-online.target spug-agent-helper.socket

[Service]
Type=simple
User=spug-agent
Group=spug-agent
ExecStart=/usr/local/bin/spug-agent run --config /etc/spug/agent.yaml --state-dir /var/lib/spug-agent
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
UMask=0027
ReadWritePaths=/var/lib/spug-agent /etc/ssl/spug
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
UNIT
for unit in spug-agent.service spug-agent-helper.socket spug-agent-helper.service; do
    install -m 0644 -o root -g root "$tmp/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl enable --now spug-agent-helper.socket
if systemctl is-active --quiet spug-agent-helper.service; then
    systemctl restart spug-agent-helper.service
fi
# Retire only the exact reload grant installed by v1.4.4. Keep custom
# administrator rules intact and leave the old file available for inspection.
rule=/etc/polkit-1/rules.d/50-spug-agent-reload.rules
if [ -f "$rule" ] && [ ! -L "$rule" ]; then
    old=$(digest "$rule")
    if [ "${old%% *}" = 132e23f965a8a63272b0c3de97198acc77466d61a410b4d323c9c5f05b05270b ] && [ ! -e "$rule.disabled" ] && [ ! -L "$rule.disabled" ]; then
        mv "$rule" "$rule.disabled"
    else
        printf '%s\n' "Review existing reload permissions in $rule" >&2
    fi
fi
if [ "$prompt" = true ]; then
    /usr/local/bin/spug-agent setup --api "$api" --name "$name" --token-prompt </dev/tty
    systemctl enable --now spug-agent
elif [ -f /var/lib/spug-agent/identity.json ]; then
    systemctl try-restart spug-agent
else
    cat <<'EOF'
Installed spug-agent and spug-agent-helper. To enroll once, run
  sudo -u spug-agent /usr/local/bin/spug-agent setup --api https://ssl.spug.dev --name "$(hostname)" --state-dir /var/lib/spug-agent --token-prompt
  sudo systemctl enable --now spug-agent
For unattended enrollment use --token-file with a private file owned by spug-agent.
EOF
fi
