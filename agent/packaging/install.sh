#!/bin/sh
set -eu

fail() {
    printf '%s\n' "spug-agent: $*" >&2
    exit 1
}

DISCOVER=0
for arg in "$@"; do
    case "$arg" in
        --discover) DISCOVER=1 ;;
        --help|-h)
            cat <<'USAGE'
Usage: install.sh [--discover]
  --discover  Opt in to read-only local site discovery in /etc/spug/agent.yaml (default: off)
USAGE
            exit 0
            ;;
        *) fail "unknown option: $arg" ;;
    esac
done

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
file=spug-agent-linux-${ARCH}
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

download "$file"
download SHA256SUMS
expected=$(awk -v file="$file" '
    { sub(/\r$/, "") }
    NF == 2 && ($2 == file || $2 == "*" file) {
        if (length($1) != 64 || $1 ~ /[^0-9a-fA-F]/ || digest != "") exit 1
        digest = tolower($1)
    }
    END { if (digest == "") exit 1; print digest }
' "$tmp/SHA256SUMS") || fail "missing or invalid SHA256SUMS entry for $file"
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$tmp/$file")
elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "$tmp/$file")
else
    fail "sha256sum or shasum is required"
fi
actual_digest=$(printf '%s' "${actual%% *}" | tr '[:upper:]' '[:lower:]')
[ "$actual_digest" = "$expected" ] || fail "SHA-256 mismatch for $file"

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
install -d -m 0750 -o spug-agent -g spug-agent /var/lib/spug-agent
install -d -m 0755 -o spug-agent -g spug-agent /etc/ssl/spug
[ -d /usr/local/bin ] || install -d -m 0755 -o root -g root /usr/local/bin
install -m 0755 -o root -g root "$tmp/$file" /usr/local/bin/spug-agent

if [ "$DISCOVER" = 1 ]; then
    if [ ! -f /etc/spug/agent.yaml ]; then
        cat > "$tmp/agent.yaml" <<'YAML'
agent_mode: readonly
discover_unmanaged_enabled: true
YAML
        install -m 0644 -o root -g root "$tmp/agent.yaml" /etc/spug/agent.yaml
    elif ! grep -Eq '^[[:space:]]*discover_unmanaged_enabled:[[:space:]]*true([[:space:]]|$)' /etc/spug/agent.yaml; then
        if grep -Eq '^[[:space:]]*discover_unmanaged_enabled:' /etc/spug/agent.yaml; then
            awk '
                /^[[:space:]]*discover_unmanaged_enabled:/ { print "discover_unmanaged_enabled: true"; next }
                { print }
            ' /etc/spug/agent.yaml > "$tmp/agent.yaml"
        else
            cat /etc/spug/agent.yaml > "$tmp/agent.yaml"
            printf '\ndiscover_unmanaged_enabled: true\n' >> "$tmp/agent.yaml"
        fi
        install -m 0644 -o root -g root "$tmp/agent.yaml" /etc/spug/agent.yaml
    fi
fi

if [ -d /etc/polkit-1/rules.d ] || command -v polkitd >/dev/null 2>&1; then
    install -d -m 0755 -o root -g root /etc/polkit-1/rules.d
    cat > "$tmp/50-spug-agent-reload.rules" <<'POLKIT'
// Minimal reload-only Polkit rule for spug-agent (keeps NoNewPrivileges=true).
polkit.addRule(function(action, subject) {
    if (action.id === "org.freedesktop.systemd1.manage-units" &&
        subject.user === "spug-agent") {
        var unit = action.lookup("unit");
        var verb = action.lookup("verb");
        var allowed = {
            "nginx.service": true,
            "apache2.service": true,
            "httpd.service": true,
            "haproxy.service": true,
            "postfix.service": true,
            "dovecot.service": true
        };
        if (verb === "reload" && allowed[unit]) {
            return polkit.Result.YES;
        }
    }
});
POLKIT
    install -m 0644 -o root -g root "$tmp/50-spug-agent-reload.rules" /etc/polkit-1/rules.d/50-spug-agent-reload.rules
fi

if [ -d /etc/systemd/system ]; then
    cat > "$tmp/spug-agent.service" <<'UNIT'
[Unit]
Description=Spug SSL Agent
Documentation=https://ssl.spug.dev/agent
After=network-online.target
Wants=network-online.target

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

[Install]
WantedBy=multi-user.target
UNIT
    install -m 0644 -o root -g root "$tmp/spug-agent.service" /etc/systemd/system/spug-agent.service
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload
    fi
fi

cat <<EOF
Installed spug-agent. Check the host:
  spug-agent version
  spug-agent preflight
  spug-agent discover

Enroll once in read-only mode. Enter the token at the hidden prompt:
  sudo -u spug-agent /usr/local/bin/spug-agent enroll --api ${SPUG_API_URL:-https://ssl.spug.dev} --name "\$(hostname)" --state-dir /var/lib/spug-agent --token-prompt
Or replace --token-prompt with --token-file /run/spug-enroll.token (owned by spug-agent, mode 0600).

On a systemd host, start the service after enrollment:
  sudo systemctl enable --now spug-agent
EOF
