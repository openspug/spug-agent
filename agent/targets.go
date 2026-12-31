package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"net/smtp"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/openspug/spug-agent/agent/helper"
	c "github.com/openspug/spug-agent/internal/protocol"
)

type CommandRunner interface {
	Run(context.Context, string, ...string) error
}
type ProtocolVerifier interface {
	Verify(context.Context, string, string, int, [32]byte) error
}

type configError struct {
	file string
	line int
}

func (*configError) Error() string { return "configuration check failed" }

type stderrBuffer []byte

func (b *stderrBuffer) Write(p []byte) (int, error) {
	*b = append(*b, p[:min(len(p), 8192-len(*b))]...)
	return len(p), nil
}

var configLocation = regexp.MustCompile(`(?:^|[[:space:]])(?:/[^/[:space:]:]+)*/([A-Za-z0-9_][A-Za-z0-9_.-]{0,254}):([1-9][0-9]{0,8})(?:[[:space:]]|$)`)

func configFailure(stderr []byte, err error) error {
	if m := configLocation.FindSubmatch(stderr); m != nil {
		line, _ := strconv.Atoi(string(m[2]))
		return &configError{string(m[1]), line}
	}
	return err
}

type systemRunner struct{}
type localVerifier struct {
	addr              string
	interval, timeout time.Duration
	allowExpiredPin   *[32]byte
}

var commands = map[string][2][]string{
	"nginx":   {{"nginx", "-t"}, {"systemctl", "reload", "nginx"}},
	"apache":  {{"apachectl", "configtest"}, {"systemctl", "reload", "apache2.service"}},
	"haproxy": {{"haproxy", "-c", "-f", "/etc/haproxy/haproxy.cfg"}, {"systemctl", "reload", "haproxy"}},
	"postfix": {{"postconf", "-n"}, {"systemctl", "reload", "postfix.service"}},
	"dovecot": {{"doveconf", "-n"}, {"systemctl", "reload", "dovecot.service"}},
}

func program(name string) string {
	if filepath.IsAbs(name) {
		if trustedProgram(name) {
			return name
		}
		return ""
	}
	dirs := []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	if name == "nginx" {
		dirs = append(dirs, "/usr/local/sbin", "/www/server/nginx/sbin", "/usr/local/nginx/sbin",
			"/usr/local/openresty/nginx/sbin", "/www/server/openresty/nginx/sbin", "/opt/nginx/sbin")
	}
	for _, dir := range dirs {
		p, err := filepath.EvalSymlinks(filepath.Join(dir, name))
		if err == nil && trustedProgram(p) {
			return p
		}
	}
	return ""
}

func capabilitiesDetail(cfg config, helperAvailable bool) map[string]c.CapabilityDetail {
	managed := cfg.Mode == "managed" && helperAvailable
	hook := c.CapabilityDetail{Supported: true, Configured: len(cfg.Hooks) > 0, Ready: len(cfg.Hooks) > 0}
	if !hook.Configured {
		hook.Reason = "NO_NAMED_HOOK"
	}
	http := c.CapabilityDetail{Supported: true, Ready: managed}
	if cfg.Mode != "managed" {
		http.Reason = "READONLY_MODE"
	} else if !helperAvailable {
		http.Reason = "HELPER_UNAVAILABLE"
	}
	out := map[string]c.CapabilityDetail{"files_hook": hook, "http_01": http}
	for kind, pair := range commands {
		check := program(pair[0][0]) != ""
		reload := check && program(pair[1][0]) != ""
		out[kind] = c.CapabilityDetail{Supported: true, Detected: check, ConfigTestReady: check, ReloadReady: reload, Ready: reload}
	}
	return out
}

func capabilityReport(cfg config, inventory *helper.Result, fallback ...c.DiscoveredService) ([]string, map[string]c.CapabilityDetail) {
	detail := capabilitiesDetail(cfg, inventory != nil)
	if inventory == nil {
		// A binary or an unprivileged scan proves detection, not readiness.
		for kind := range commands {
			if detail[kind].Detected || slices.ContainsFunc(fallback, func(s c.DiscoveredService) bool { return s.Type == kind }) {
				detail[kind] = c.CapabilityDetail{Supported: true, Detected: true, Reason: "HELPER_UNAVAILABLE"}
			}
		}
	} else if inventory.Report.Services != nil {
		// The helper's verified instance list takes precedence over PATH.
		for kind := range commands {
			detail[kind] = c.CapabilityDetail{Supported: true}
		}
		for _, srv := range inventory.Report.Services {
			d, ok := detail[srv.Type]
			if !ok && srv.Type != "caddy" {
				continue
			}
			d = c.CapabilityDetail{Supported: true, Detected: true}
			if slices.Contains(inventory.Ready, srv.Type) {
				d.ConfigTestReady, d.ReloadReady, d.Ready = true, true, true
				d.AutoTakeoverReady = cfg.Mode == "managed" && (srv.Type == "nginx" || srv.Type == "apache")
			} else if probe := inventory.ProbeErrors[srv.Type]; probe.Code != "" {
				d.Reason = probe.Code
				d.ConfigTestReady = probe.Code == "RELOAD_UNAVAILABLE"
				d.ErrorFile, d.ErrorLine, d.ErrorTarget = probe.ErrorFile, probe.ErrorLine, probe.ErrorTarget
			} else if slices.Contains(inventory.Inactive, srv.Type) {
				d.Reason = "SERVICE_INACTIVE"
			}
			detail[srv.Type] = d
		}
	}
	return readyCapabilities(detail), detail
}

func readyCapabilities(detail map[string]c.CapabilityDetail) []string {
	caps := []string{}
	for _, name := range []string{"nginx", "apache", "caddy", "haproxy", "postfix", "dovecot", "files_hook"} {
		d, ok := detail[name]
		if !ok {
			continue
		}
		if d.Ready {
			caps = append(caps, name)
		} else if d.Reason == "" {
			d.Reason = "NOT_DETECTED"
			if d.Detected {
				d.Reason = "CONFIG_TEST_OR_RELOAD_UNAVAILABLE"
			}
			detail[name] = d
		}
	}
	if detail["http_01"].Ready {
		caps = append(caps, "auto_takeover", "http_01")
	}
	return caps
}

func capabilities(cfg config) []string {
	// Enrollment and V1 predate the helper and use local program discovery.
	return readyCapabilities(capabilitiesDetail(cfg, false))
}

func (systemRunner) Run(ctx context.Context, name string, args ...string) error {
	path := program(name)
	if path == "" || !adminPath(path) {
		return invalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	var stderr stderrBuffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return configFailure(stderr, err)
	}
	return nil
}

func (v localVerifier) Verify(ctx context.Context, domain, protocol string, port int, pin [32]byte) error {
	// Reload only signals the master. Old workers may still accept connections.
	interval, timeout := v.interval, v.timeout
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		err := v.verifyOnce(ctx, domain, protocol, port, pin)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(interval):
		}
	}
}

func (v localVerifier) verifyOnce(ctx context.Context, domain, protocol string, port int, pin [32]byte) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addresses := []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), net.JoinHostPort("::1", strconv.Itoa(port))}
	if v.addr != "" {
		addresses = []string{v.addr}
	}
	var err error
	for _, addr := range addresses {
		var conn net.Conn
		conn, err = new(net.Dialer).DialContext(ctx, "tcp", addr)
		if err != nil {
			continue
		}
		err = v.handshake(ctx, conn, domain, protocol, pin)
		conn.Close()
		return err
	}
	return err
}
func handshake(ctx context.Context, conn net.Conn, domain, protocol string, pin [32]byte) error {
	return (localVerifier{}).handshake(ctx, conn, domain, protocol, pin)
}

func (v localVerifier) handshake(ctx context.Context, conn net.Conn, domain, protocol string, pin [32]byte) error {
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	// Pin the exact prevalidated leaf (including on rollback), independent of public DNS.
	cfg := &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) == 0 || sha256.Sum256(s.PeerCertificates[0].Raw) != pin {
			return mismatch
		}
		leaf := s.PeerCertificates[0]
		if time.Now().Before(leaf.NotBefore) || (!time.Now().Before(leaf.NotAfter) && (v.allowExpiredPin == nil || *v.allowExpiredPin != pin)) {
			return errors.New("live certificate outside validity")
		}
		return leaf.VerifyHostname(domain)
	}}
	switch protocol {
	case "tls":
		return tls.Client(conn, cfg).HandshakeContext(ctx)
	case "smtp":
		client, e := smtp.NewClient(conn, domain)
		if e != nil {
			return e
		}
		if e = client.Hello("localhost"); e != nil {
			return e
		}
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("STARTTLS unavailable")
		}
		return client.StartTLS(cfg)
	}
	return invalidConfig
}

type target struct {
	binding
	actions     [2][]string
	runner      CommandRunner
	verifier    ProtocolVerifier
	download    func() ([]byte, error)
	pendingIDs  []*uuid.UUID
	pending     string
	beforeWrite func() bool
	managed     *managedTarget
}

func (t target) action(ctx context.Context, index int) error {
	if t.managed != nil {
		return t.managed.action(ctx, index)
	}
	cmd := t.actions[index]
	return t.runner.Run(ctx, cmd[0], cmd[1:]...)
}
func (t target) verify(ctx context.Context, pin [32]byte) error {
	return t.verifier.Verify(ctx, t.hostname(), t.Protocol, t.Port, pin)
}
func (cfg config) target(b binding) target {
	actions := commands[b.Target]
	if b.Target == "apache" {
		for _, dir := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
			if _, err := os.Stat(filepath.Join(dir, "apache2.service")); err == nil {
				break
			}
			if _, err := os.Stat(filepath.Join(dir, "httpd.service")); err == nil {
				actions[1] = []string{"systemctl", "reload", "httpd.service"}
				break
			}
		}
	}
	if b.Target == "files_hook" {
		h := cfg.Hooks[b.Hook]
		actions = [2][]string{{h.Check}, {h.Reload}}
	}
	return target{binding: b, actions: actions, runner: systemRunner{}, verifier: localVerifier{addr: b.VerifyAddr}}
}
