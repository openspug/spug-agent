package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestHelperUnit(t *testing.T) {
	unit := read(t, "spug-agent-helper.service")
	if !strings.Contains(read(t, "install.sh"), "spug-agent-helper.service\" <<'UNIT'\n"+unit+"UNIT\n") {
		t.Fatal("installer and packaged unit differ")
	}
	if strings.Contains(unit, "PrivateNetwork=") || strings.Contains(unit, "/www/server/nginx/sbin") || strings.Contains(unit, "-/www/server/nginx ") {
		t.Fatal("helper must share host DNS without making Baota binaries writable")
	}
	for _, line := range []string{
		"User=root", "Group=root", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		"IPAddressDeny=any", "IPAddressAllow=127.0.0.0/8 ::1/128",
		"CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_CHOWN CAP_FOWNER CAP_KILL CAP_NET_BIND_SERVICE",
		"NoNewPrivileges=true", "PrivateTmp=true", "ProtectHome=true", "ProtectSystem=strict",
		"ProtectKernelTunables=true", "ProtectKernelModules=true", "ProtectControlGroups=true",
		"RestrictSUIDSGID=true", "LockPersonality=true", "UMask=0077",
		"ReadWritePaths=-/www/server/nginx/proxy_temp_dir -/www/server/nginx/proxy_cache_dir -/www/server/nginx/fastcgi_cache_dir",
	} {
		if !strings.Contains(unit, "\n"+line+"\n") {
			t.Errorf("missing %s", line)
		}
	}
	socket := read(t, "spug-agent-helper.socket")
	if !strings.Contains(socket, "\nSocketUser=spug-agent\n") || !strings.Contains(socket, "\nSocketMode=0600\n") {
		t.Fatal("helper socket permissions changed")
	}
}

func TestAgentUnitAndState(t *testing.T) {
	script := read(t, "install.sh")
	unit := read(t, "spug-agent.service")
	if !strings.Contains(script, "spug-agent.service\" <<'UNIT'\n"+unit+"UNIT\n") {
		t.Fatal("installer and packaged agent unit differ")
	}
	for _, line := range []string{
		"UMask=0027",
		"ReadWritePaths=/var/lib/spug-agent /var/lib/spug-http01 /etc/ssl/spug",
		"ReadOnlyPaths=/var/lib/spug-agent/snapshots",
	} {
		if !strings.Contains(unit, "\n"+line+"\n") {
			t.Errorf("missing %s", line)
		}
	}
	for _, line := range []string{
		"install -d -m 0750 -o spug-agent -g spug-agent /var/lib/spug-agent",
		"install -d -m 0700 -o root -g root /var/lib/spug-agent/snapshots",
		"install -d -m 0755 -o spug-agent -g spug-agent /var/lib/spug-http01",
	} {
		if !strings.Contains(script, "\n"+line+"\n") {
			t.Errorf("missing %s", line)
		}
	}
	_, checks, found := strings.Cut(script, "install -d -m 0700 -o root -g root /etc/spug/managed\n")
	checks, _, end := strings.Cut(checks, "install -d -m 0750")
	if !found || !end {
		t.Fatal("directory checks missing")
	}
	dir := t.TempDir()
	if err := os.Symlink("missing", filepath.Join(dir, "spug-http01")); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-s")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader("set -eu\nfail() { echo \"$*\"; exit 1; }\n" +
		strings.NewReplacer("/var/lib/", "./", "/var", "./var", "/etc", "./etc").Replace(checks))
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "refusing symlink at ./spug-http01") {
		t.Fatalf("expected refusal of public root symlink: %v %s", err, out)
	}
}

func TestDNSDropIn(t *testing.T) {
	_, script, found := strings.Cut(read(t, "install.sh"), "dns_dir=/etc/systemd/system/spug-agent-helper.service.d")
	script, _, end := strings.Cut(script, "systemctl daemon-reload")
	if !found || !end {
		t.Fatal("DNS installer section missing")
	}
	script = `set -eu
tmp=.
dns_dir=helper.d
install() {
    if [ "$1" = -d ]; then mkdir -p "$8"; else cp "$7" "$8"; fi
}
` + strings.ReplaceAll(script, "/etc/resolv.conf", "./resolv.conf")
	dir := t.TempDir()
	apply := func(config string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "resolv.conf"), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-s")
		cmd.Dir, cmd.Stdin = dir, strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	servers := `# nameserver 10.0.0.1
nameserver 100.100.2.136 # Cloud resolver
nameserver 1.2.3.4 IPAddressAllow=any
`
	for _, ip := range strings.Fields(`
		100.100.2.136 2001:db8::53 2001:db8:0:0:0:0:0:a ::ffff:192.0.2.3 1::
		127.0.0.53 ::1 0:0:0:0:0:0:0:0001 ::ffff:127.0.0.1 ::FFFF:7f00:35
		1.2.3 256.2.3.4 01.02.03.04 1.2.3.4/0 1.2.3.4#invalid any
		:123:456 2001:db8:1 12345::1 1:2:3:4:5:6:7:8:9 1:2:3::4:5:6:7:8
		a::b::c :::123 ::ffff:1.2.3.999 ::1%eth0 ::/0 1::/32
	`) {
		servers += "nameserver " + ip + "\n"
	}
	apply(servers)
	path := filepath.Join(dir, "helper.d", "dns.conf")
	if got := read(t, path); got != `[Service]
IPAddressAllow=100.100.2.136/32
IPAddressAllow=2001:db8::53/128
IPAddressAllow=2001:db8:0:0:0:0:0:a/128
IPAddressAllow=::ffff:192.0.2.3/128
IPAddressAllow=1::/128
` {
		t.Fatalf("unexpected DNS allowlist %q", got)
	}
	apply("nameserver 127.0.0.53\nnameserver ::1\n")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("stale DNS allowlist")
	}
}

func TestInstaller(t *testing.T) {
	// Run only the argument, policy and service logic, with no host paths, downloads or privileges.
	script := read(t, "install.sh")
	args, _, haveArgs := strings.Cut(script, `[ "$(uname -s)"`)
	_, config, haveConfig := strings.Cut(script, "config=/etc/spug/agent.yaml")
	config, _, haveEnd := strings.Cut(config, "[ -d /etc/systemd/system ]")
	_, services, haveServices := strings.Cut(script, "systemctl daemon-reload")
	if !haveArgs || !haveConfig || !haveEnd || !haveServices {
		t.Fatal("installer section boundaries changed")
	}
	script = args + `
tmp=.
config=policy
cleanup() { :; }
install() { cp "$7" "$8"; }
systemctl() { echo "$*"; }
chgrp() { :; }
chown() { [ "$1" = spug-agent:spug-agent ] && [ "$(cat "$2")" = spug_agt_test ]; }
agent() {
    if [ "$1" = verify-identity ]; then
        case "$5" in
            verified) echo "Verified host verified (agent_id=id) -> $3/app/servers" ;;
            unavailable) return 1 ;;
            *) echo unauthorized ;;
        esac
    fi
    if [ "$1" = setup ]; then
        [ ! -e identity.json ] && [ ! -e agent.key ] || exit 2
        echo "$*"
        printf newkey > agent.key
        if [ "$5" = enroll-failed ]; then return 1; fi
        printf newid > identity.json
        if [ "$5" = discovery-failed ]; then return 1; fi
    fi
}
` + config + services
	script = strings.NewReplacer("/usr/local/bin/spug-agent", "agent", "/dev/tty", "missing-tty",
		"/var/lib/spug-agent", ".", "/etc/polkit-1", "./polkit").Replace(script)
	const managed = "agent_mode: managed\ndiscover_unmanaged_enabled: true\n"
	const readonly = "agent_mode: readonly\ndiscover_unmanaged_enabled: false\n"
	for _, tc := range []struct {
		name, before, flags, after, failure string
	}{
		{"legacy", "hooks: {}\n", "", "hooks: {}\n" + readonly, ""},
		{"preserve", managed, "--token-prompt", managed, ""},
		{"switch", readonly, "--mode managed --discover", managed, ""},
		{"insert", "{}\n", "--mode managed --discover", managed, ""},
		{"reuse", readonly, "--mode managed --discover --name verified --install-code spug_agt_test", managed, ""},
		{"revoked", managed, "--name revoked --install-code spug_agt_test", managed, ""},
		{"auto-restore", managed, "--name enroll-failed --install-code spug_agt_test", managed, ""},
		{"network", managed, "--name unavailable --install-code spug_agt_test", "", "Existing credentials were preserved"},
		{"ambiguous code", managed, "--token-prompt --install-code spug_agt_test", "", "choose only one"},
		{"ambiguous file", managed, "--token-file private --install-code spug_agt_test", "", "choose only one"},
		{"reenroll", managed, "--re-enroll --token-file private", managed, ""},
		{"enroll-failed", managed, "--re-enroll --token-file private --name enroll-failed", managed, ""},
		{"fresh-scan-failed", managed, "--token-file private --name discovery-failed", managed, ""},
		{"discovery-failed", managed, "--re-enroll --token-file private --name discovery-failed", managed, ""},
		{"no file", managed, "--re-enroll --token-file missing", "", "--token-file requires"},
		{"no tty", managed, "--re-enroll --token-prompt", "", "use --token-file"},
		{"no token", managed, "--re-enroll", "", "requires --token-prompt"},
		{"ambiguous", managed, "--token-prompt --token-file private", "", "choose --token-prompt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for path, contents := range map[string]string{"policy": tc.before, "identity.json": "id", "agent.key": "key", "private": "token"} {
				if tc.name == "fresh-scan-failed" && (path == "agent.key" || path == "identity.json") {
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, path), []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", append([]string{"-s", "--"}, strings.Fields(tc.flags)...)...)
			cmd.Dir, cmd.Stdin = dir, strings.NewReader(script)
			out, err := cmd.CombinedOutput()
			log := string(out)
			if strings.Contains(log, "spug_agt_test") {
				t.Fatal("install code in child arguments or output")
			}
			if tc.name == "reuse" && !strings.Contains(log, "Verified host verified (agent_id=id)") {
				t.Fatal(log)
			}
			if tc.name == "network" && (read(t, filepath.Join(dir, "identity.json")) != "id" || read(t, filepath.Join(dir, "agent.key")) != "key") {
				t.Fatal("credentials lost")
			}
			if tc.failure != "" {
				if err == nil || !strings.Contains(log, tc.failure) || strings.Contains(log, "stop spug-agent.service") {
					t.Fatalf("expected %q before stopping the service: %v %s", tc.failure, err, log)
				}
				return
			}
			if tc.name == "auto-restore" || tc.name == "enroll-failed" || tc.name == "discovery-failed" || tc.name == "fresh-scan-failed" {
				prefix := ""
				if tc.name != "enroll-failed" && tc.name != "auto-restore" {
					prefix = "new"
				}
				if err == nil || !strings.Contains(log, "enable --now spug-agent\n") ||
					read(t, filepath.Join(dir, "identity.json")) != prefix+"id" || read(t, filepath.Join(dir, "agent.key")) != prefix+"key" {
					t.Fatalf("failed setup left incorrect credentials or service state: %v %s", err, log)
				}
				return
			}
			if err != nil || !strings.Contains(log, "restart spug-agent-helper.service") || read(t, filepath.Join(dir, "policy")) != tc.after {
				t.Fatalf("policy or service update failed: %v %s", err, log)
			}
			if tc.name == "reenroll" || tc.name == "revoked" {
				file := "private"
				if tc.name == "revoked" {
					file = "./install-code"
					info, err := os.Stat(filepath.Join(dir, file))
					if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || read(t, filepath.Join(dir, "identity.json")) != "newid" {
						t.Fatal(err, log)
					}
				}
				backups, _ := filepath.Glob(filepath.Join(dir, ".enrollment.*"))
				if len(backups) != 1 || read(t, filepath.Join(backups[0], "identity.json")) != "id" || read(t, filepath.Join(backups[0], "agent.key")) != "key" ||
					!strings.Contains(log, "stop spug-agent.service") || !strings.Contains(log, "--token-file "+file+"\nenable --now spug-agent\n") {
					t.Fatal(log)
				}
				if info, err := os.Stat(backups[0]); err != nil || info.Mode().Perm() != 0700 {
					t.Fatal("expected private credential backup")
				}
			} else if strings.Contains(log, "setup ") || !strings.Contains(log, "enable --now spug-agent\nrestart spug-agent\n") || read(t, filepath.Join(dir, "identity.json")) != "id" {
				t.Fatal(log)
			}
		})
	}
}
