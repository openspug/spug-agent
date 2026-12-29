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
	for _, line := range []string{"PrivateNetwork=true", "RestrictAddressFamilies=AF_UNIX", "NoNewPrivileges=true", "ProtectHome=true", "ProtectSystem=strict"} {
		if !strings.Contains(unit, "\n"+line+"\n") {
			t.Errorf("missing %s", line)
		}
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
agent() {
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
		{"reenroll", managed, "--re-enroll --token-file private", managed, ""},
		{"enroll-failed", managed, "--re-enroll --token-file private --name enroll-failed", managed, ""},
		{"discovery-failed", managed, "--re-enroll --token-file private --name discovery-failed", managed, ""},
		{"no file", managed, "--re-enroll --token-file missing", "", "--token-file requires"},
		{"no tty", managed, "--re-enroll --token-prompt", "", "use --token-file"},
		{"no token", managed, "--re-enroll", "", "requires --token-prompt"},
		{"ambiguous", managed, "--token-prompt --token-file private", "", "choose --token-prompt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for path, contents := range map[string]string{"policy": tc.before, "identity.json": "id", "agent.key": "key", "private": "token"} {
				if err := os.WriteFile(filepath.Join(dir, path), []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", append([]string{"-s", "--"}, strings.Fields(tc.flags)...)...)
			cmd.Dir, cmd.Stdin = dir, strings.NewReader(script)
			out, err := cmd.CombinedOutput()
			log := string(out)
			if tc.failure != "" {
				if err == nil || !strings.Contains(log, tc.failure) || strings.Contains(log, "stop spug-agent.service") {
					t.Fatalf("expected %q before stopping the service: %v %s", tc.failure, err, log)
				}
				return
			}
			if tc.name == "enroll-failed" || tc.name == "discovery-failed" {
				prefix := ""
				if tc.name == "discovery-failed" {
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
			if tc.name == "reenroll" {
				backups, _ := filepath.Glob(filepath.Join(dir, ".enrollment.*"))
				if len(backups) != 1 || read(t, filepath.Join(backups[0], "identity.json")) != "id" || read(t, filepath.Join(backups[0], "agent.key")) != "key" ||
					!strings.Contains(log, "stop spug-agent.service") || !strings.Contains(log, "--token-file private\nenable --now spug-agent\n") {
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
