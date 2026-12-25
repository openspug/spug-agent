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
	"runtime"
	"strconv"
	"time"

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
type localVerifier struct{ addr string }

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
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		p, err := filepath.EvalSymlinks(filepath.Join(dir, name))
		if err == nil && trustedProgram(p) {
			return p
		}
	}
	return ""
}

func capabilities(cfg config) []string {
	out := []string{}
	if runtime.GOOS != "linux" {
		return out
	}
	for _, t := range []string{"nginx", "apache", "haproxy", "postfix", "dovecot", "files_hook"} {
		pair := commands[t]
		if (t == "files_hook" && len(cfg.Hooks) > 0) || (t != "files_hook" && program(pair[0][0]) != "" && program(pair[1][0]) != "") {
			if c.SupportsTarget(protocolVersion, t, []string{t}) {
				out = append(out, t)
			}
		}
	}
	return out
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
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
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
		err = handshake(ctx, conn, domain, protocol, pin)
		conn.Close()
		return err
	}
	return err
}
func handshake(ctx context.Context, conn net.Conn, domain, protocol string, pin [32]byte) error {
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
		if time.Now().Before(leaf.NotBefore) || time.Now().After(leaf.NotAfter) {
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
	actions  [2][]string
	runner   CommandRunner
	verifier ProtocolVerifier
	download func() ([]byte, error)
}

func (t target) action(ctx context.Context, index int) error {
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
