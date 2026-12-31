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
token_file=
install_code=
re_enroll=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        --discover) DISCOVER=true; discover_set=true ;;
        --no-discover) DISCOVER=false; discover_set=true ;;
        --mode) [ "$#" -ge 2 ] || fail "missing mode"; MODE=$2; mode_set=true; shift ;;
        --api) [ "$#" -ge 2 ] || fail "missing origin"; api=$2; shift ;;
        --name) [ "$#" -ge 2 ] || fail "missing name"; name=$2; shift ;;
        --install-code) [ "$#" -ge 2 ] && [ -n "$2" ] || fail "missing install code"; install_code=$2; shift ;;
        --token-prompt) prompt=true ;;
        --token-file) [ "$#" -ge 2 ] && [ -n "$2" ] || fail "missing token file"; token_file=$2; shift ;;
        --re-enroll) re_enroll=true ;;
        --help|-h)
            cat <<'USAGE'
Usage: install.sh [--mode managed|readonly] [--discover|--no-discover]
                  [--api HTTPS_ORIGIN] [--name HOST]
                  [--install-code CODE | --token-prompt | --token-file PATH] [--re-enroll]
Fresh installs default to managed discovery. Upgrades preserve local policy
unless explicitly changed. A token enrolls and starts a new agent.
--install-code verifies and reuses a valid identity or replaces a revoked one.
Use --re-enroll to force replacement. Token files must be 0600, owned by spug-agent.
USAGE
            exit 0 ;;
        *) fail "unknown option" ;;
    esac
    shift
done
case "$MODE" in managed|readonly) ;; *) fail "invalid mode" ;; esac
[ "$prompt" = false ] || [ -z "$token_file" ] || fail "choose --token-prompt or --token-file"
[ -z "$install_code" ] || { [ "$prompt" = false ] && [ -z "$token_file" ]; } || fail "choose only one install credential"
[ "$re_enroll" = false ] || [ "$prompt" = true ] || [ -n "$token_file" ] || [ -n "$install_code" ] || fail "--re-enroll requires --token-prompt, --token-file or --install-code"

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
for path in /var /var/lib /var/lib/spug-agent /var/lib/spug-http01 /var/lib/spug-agent/snapshots /var/lib/spug-agent/identity.json /var/lib/spug-agent/agent.key /etc/ssl/spug /etc/spug/agent.yaml; do
    [ ! -L "$path" ] || fail "refusing symlink at $path"
done
# The agent writes its credentials and receipts here. Only challenges are public.
install -d -m 0750 -o spug-agent -g spug-agent /var/lib/spug-agent
install -d -m 0700 -o root -g root /var/lib/spug-agent/snapshots
install -d -m 0755 -o spug-agent -g spug-agent /var/lib/spug-http01
install -d -m 0755 -o spug-agent -g spug-agent /etc/ssl/spug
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
        /^agent_mode:/ { foundMode=1; if (m=="true") { print "agent_mode: " mode; next } }
        /^discover_unmanaged_enabled:/ { foundDiscovery=1; if (d=="true") { print "discover_unmanaged_enabled: " discover; next } }
        /^\{\}[[:space:]]*$/ { next }
        { print }
        END {
            if (!foundMode) print "agent_mode: " (m=="true" ? mode : "readonly")
            if (!foundDiscovery) print "discover_unmanaged_enabled: " (d=="true" ? discover : "false")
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
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressDeny=any
IPAddressAllow=127.0.0.0/8 ::1/128
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_CHOWN CAP_FOWNER CAP_KILL CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/etc/spug/managed /etc/ssl/spug /var/lib/spug-agent/snapshots
ReadWritePaths=-/run/nginx.pid -/run/openresty.pid -/run/apache2 -/run/httpd
ReadWritePaths=-/run/nginx -/www/server/nginx/client_body_temp -/www/server/nginx/proxy_temp -/www/server/nginx/fastcgi_temp -/www/server/nginx/uwsgi_temp -/www/server/nginx/scgi_temp
ReadWritePaths=-/www/server/nginx/proxy_temp_dir -/www/server/nginx/proxy_cache_dir -/www/server/nginx/fastcgi_cache_dir
ReadWritePaths=-/usr/local/nginx -/usr/local/openresty/nginx -/www/server/openresty/nginx -/opt/nginx -/var/tmp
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
ReadWritePaths=/var/lib/spug-agent /var/lib/spug-http01 /etc/ssl/spug
ReadOnlyPaths=/var/lib/spug-agent/snapshots
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
UNIT
for unit in spug-agent.service spug-agent-helper.socket spug-agent-helper.service; do
    install -m 0644 -o root -g root "$tmp/$unit" "/etc/systemd/system/$unit"
done
# Allow the host resolvers used by nginx -T/-t. Never copy arbitrary
# resolv.conf tokens, networks or systemd directives into the drop-in.
dns_dir=/etc/systemd/system/spug-agent-helper.service.d
[ ! -L "$dns_dir" ] && [ ! -L "$dns_dir/dns.conf" ] || fail "unsafe DNS drop-in path"
if [ -r /etc/resolv.conf ]; then
    LC_ALL=C awk '
        function ipv4(ip, a, i) {
            if (split(ip, a, /[.]/) != 4) return 0
            for (i = 1; i <= 4; i++)
                if (a[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || a[i]+0 > 255) return 0
            return 1
        }
        function ipv6(ip, a, n, i, compressed, tail) {
            if (ip !~ /:/ || ip ~ /:::|::.*::|^:[^:]|[^:]:$/) return 0
            if (ip ~ /[.]/) {
                tail = ip
                sub(/^.*:/, "", tail)
                if (!ipv4(tail)) return 0
                split(tail, a, /[.]/)
                sub(/[^:]+$/, sprintf("%x:%x", a[1]*256+a[2], a[3]*256+a[4]), ip)
            }
            # Skip unspecified and loopback addresses, including IPv4-mapped forms.
            if (ip ~ /^[0:]+1?$/ || tolower(ip) ~ /^[0:]+ffff:(7f[0-9a-f][0-9a-f]:[0-9a-f]+|0+:0+)$/) return 0
            compressed = sub(/::/, ":", ip)
            sub(/^:/, "", ip)
            sub(/:$/, "", ip)
            n = split(ip, a, ":")
            if (!n || (compressed ? n >= 8 : n != 8)) return 0
            for (i = 1; i <= n; i++)
                if (a[i] !~ /^[0-9a-fA-F]+$/ || length(a[i]) > 4) return 0
            return 1
        }
        $1 == "nameserver" && (NF == 2 || $3 ~ /^[#;]/) && !seen[$2]++ {
            if (ipv4($2) && $2 !~ /^127[.]/ && $2 != "0.0.0.0") bits = 32
            else if (ipv6($2)) bits = 128
            else next
            if (!printed++) print "[Service]"
            print "IPAddressAllow=" $2 "/" bits
        }
    ' /etc/resolv.conf > "$tmp/dns.conf"
fi
if [ -s "$tmp/dns.conf" ]; then
    install -d -m 0755 -o root -g root "$dns_dir"
    install -m 0644 -o root -g root "$tmp/dns.conf" "$dns_dir/dns.conf"
else
    rm -f "$dns_dir/dns.conf"
fi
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
state=/var/lib/spug-agent
if [ -n "$install_code" ] && [ "$re_enroll" = false ] && [ -f "$state/identity.json" ]; then
    [ -f "$state/agent.key" ] || fail "missing agent.key, check local credentials"
    verification=$(/usr/local/bin/spug-agent verify-identity --api "$api" --name "$name") ||
        fail "Identity check failed. Check the network and API. Existing credentials were preserved."
    case "$verification" in
        unauthorized) re_enroll=true ;;
        "Verified host "*) printf '%s\n' "$verification" ;;
        *) fail "Unexpected identity check response. Existing credentials were preserved." ;;
    esac
fi
if [ -n "$install_code" ] && { [ "$re_enroll" = true ] || [ ! -f "$state/identity.json" ]; }; then
    token_file="$tmp/install-code"
    (umask 077; printf '%s\n' "$install_code" > "$token_file")
    unset install_code
    chmod 0600 "$token_file"
    chown spug-agent:spug-agent "$token_file"
    # Allow traversal to the private file without making the directory writable.
    chgrp spug-agent "$tmp"
    chmod 0710 "$tmp"
fi
if [ "$re_enroll" = false ] && [ -f "$state/identity.json" ]; then
    printf '%s\n' "Already enrolled. Updated binaries and /etc/spug/agent.yaml, preserving existing credentials. Use --re-enroll only to force replacement."
    systemctl enable --now spug-agent
    systemctl restart spug-agent
elif [ "$prompt" = true ] || [ -n "$token_file" ]; then
    if [ "$prompt" = true ]; then
        [ -r /dev/tty ] && ( : </dev/tty ) 2>/dev/null || fail "no terminal available, use --token-file with a private file owned by spug-agent"
    elif [ ! -f "$token_file" ] || [ -L "$token_file" ]; then
        fail "--token-file requires a private regular file owned by spug-agent"
    fi
    if [ "$re_enroll" = true ]; then
        # mktemp creates a root-only directory on the same filesystem.
        backup=$(mktemp -d "$state/.enrollment.XXXXXXXX")
        systemctl stop spug-agent.service
        recover_registration() {
            # setup saves the new identity before the initial discovery, which
            # can fail separately. Never undo a completed enrollment.
            if [ ! -f "$state/identity.json" ]; then
                for file in agent.key identity.json; do
                    if [ -f "$backup/$file" ]; then
                        mv -f "$backup/$file" "$state/"
                    fi
                done
                printf '%s\n' "Re-enrollment failed. Restored previous credentials if present." >&2
            fi
            if [ -f "$state/identity.json" ] && [ -f "$state/agent.key" ]; then
                systemctl enable --now spug-agent
            fi
        }
        trap 'cleanup; recover_registration' EXIT
        printf 'Previous credentials backed up in %s\n' "$backup"
        for file in identity.json agent.key; do
            if [ -f "$state/$file" ]; then
                mv "$state/$file" "$backup/"
            fi
        done
    fi
    setup_status=0
    if [ "$prompt" = true ]; then
        /usr/local/bin/spug-agent setup --api "$api" --name "$name" --token-prompt </dev/tty || setup_status=$?
    else
        /usr/local/bin/spug-agent setup --api "$api" --name "$name" --token-file "$token_file" || setup_status=$?
    fi
    if [ "$setup_status" -ne 0 ]; then
        # A completed registration can outlive a failed first discovery.
        [ -s "$state/identity.json" ] && [ -s "$state/agent.key" ] || exit "$setup_status"
        printf '%s\n' "Setup reported an error after registration. Check the agent logs." >&2
    fi
    trap cleanup EXIT
    systemctl enable --now spug-agent
    [ "$setup_status" -eq 0 ] || exit "$setup_status"
else
    cat <<'EOF'
Installed spug-agent and spug-agent-helper. To enroll once, run
  sudo -u spug-agent /usr/local/bin/spug-agent setup --api https://ssl.spug.dev --name "$(hostname)" --state-dir /var/lib/spug-agent --token-prompt
  sudo systemctl enable --now spug-agent
For unattended enrollment use --token-file with a private file owned by spug-agent.
EOF
fi
