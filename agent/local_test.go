package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProtocols(t *testing.T) {
	f := issue(t, "ECDSA_P256")
	cert, err := tls.LoadX509KeyPair(filepath.Join(f.Dir, "pending/fullchain.pem"), filepath.Join(f.Dir, "pending/privkey.pem"))
	must(t, err)
	for _, protocol := range []string{"tls", "smtp", "wrong_pin"} {
		t.Run(protocol, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			pin := f.newPin
			kind := protocol
			if protocol == "wrong_pin" {
				pin = f.oldPin
				kind = "tls"
			}
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			var accept func() (net.Conn, error)
			var verify func() error
			if err == nil {
				defer listener.Close()
				accept = listener.Accept
				verify = func() error {
					return (localVerifier{timeout: 200 * time.Millisecond}).Verify(ctx, host, kind, listener.Addr().(*net.TCPAddr).Port, pin)
				}
			} else {
				t.Log("local listener unavailable, exercising protocol over net.Pipe", err)
				left, right := net.Pipe()
				accept = func() (net.Conn, error) { return right, nil }
				verify = func() error { defer left.Close(); return handshake(ctx, left, host, kind, pin) }
			}
			done := make(chan error, 1)
			go func() {
				conn, e := accept()
				if e != nil {
					done <- e
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(4 * time.Second))
				if kind == "smtp" {
					fmt.Fprint(conn, "220 localhost ESMTP\r\n")
					br := bufio.NewReader(conn)
					if s, _ := br.ReadString('\n'); s != "EHLO localhost\r\n" {
						done <- fmt.Errorf("EHLO %q", s)
						return
					}
					fmt.Fprint(conn, "250-localhost\r\n250 STARTTLS\r\n")
					if s, _ := br.ReadString('\n'); s != "STARTTLS\r\n" {
						done <- fmt.Errorf("STARTTLS %q", s)
						return
					}
					fmt.Fprint(conn, "220 Ready\r\n")
				}
				server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12})
				if e = server.HandshakeContext(ctx); e != nil {
					done <- e
					return
				}
				if server.ConnectionState().ServerName != host {
					done <- fmt.Errorf("missing SNI")
					return
				}
				if kind == "smtp" {
					if s, _ := bufio.NewReader(server).ReadString('\n'); s != "EHLO localhost\r\n" {
						done <- fmt.Errorf("no encrypted EHLO")
						return
					}
					_, e = fmt.Fprint(server, "250 localhost\r\n")
				}
				done <- e
			}()
			err = verify()
			srvErr := <-done
			if protocol == "wrong_pin" {
				if err != mismatch {
					t.Fatal("expected pin rejection", err)
				}
				return
			}
			must(t, err)
			must(t, srvErr)
		})
	}
}

func TestLocalConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")
	command := filepath.Join(dir, "check")
	must(t, os.WriteFile(command, []byte("local"), 0755))
	good := "hooks:\n  java-tls:\n    check: " + command + "\n    reload: " + command + "\n"
	must(t, save(path, []byte(good)))
	_, err := readConfig(path)
	must(t, err)
	for _, bad := range []string{strings.ReplaceAll(good, "java-tls", "../x"), strings.ReplaceAll(good, command, "echo"), strings.ReplaceAll(good, command, command+" --args"), good + "    env: x\n", good + "---\nhooks: {}\n", good + "    script: x\n"} {
		must(t, save(path, []byte(bad)))
		if _, e := readConfig(path); e == nil {
			t.Fatal("accepted unsafe hook")
		}
	}
	must(t, save(path, []byte(good)))
	must(t, os.Chmod(path, 0666))
	if _, e := readConfig(path); e == nil {
		t.Fatal("world-writable config")
	}
}

func TestDiscover(t *testing.T) {
	f := issue(t, "ECDSA_P256")
	for _, dir := range []string{"letsencrypt", ".acme.sh", "systemd/certbot.timer"} {
		must(t, directory(filepath.Join(f.Dir, dir)))
	}
	chain := filepath.Join(f.Dir, "pending/fullchain.pem")
	for name, body := range map[string]string{
		"nginx.conf":   "server { server_name " + host + "; ssl_certificate " + chain + "; }",
		"httpd.conf":   "<VirtualHost *:443>\nServerName " + host + "\nSSLCertificateFile " + chain + "\n</VirtualHost>",
		"haproxy.cfg":  "bind *:443 ssl crt " + chain,
		"main.cf":      "myhostname = " + host + "\nsmtpd_tls_cert_file = " + chain,
		"dovecot.conf": "ssl_cert = <" + chain,
	} {
		must(t, save(filepath.Join(f.Dir, name), []byte(body)))
	}
	bin := filepath.Join(f.Dir, "usr/sbin/apache2")
	must(t, os.MkdirAll(filepath.Dir(bin), 0755))
	must(t, os.WriteFile(bin, nil, 0755))
	d := discover(f.Dir)
	if len(d.Sites) != 5 || len(d.Conflicts) != 2 {
		t.Fatalf("%+v", d)
	}
	for _, s := range d.Sites {
		if s.Domain != host || s.NotAfter == nil || s.Conflict != nil {
			t.Fatal(s)
		}
	}
}

func TestDiscoverSymlinkedParent(t *testing.T) {
	f := issue(t, "ECDSA_P256")
	parent := filepath.Join(t.TempDir(), "alias")
	must(t, os.Symlink(f.Dir, parent))
	root := filepath.Join(parent, "pending")
	must(t, save(filepath.Join(root, "nginx.conf"), []byte("server_name "+host+"; ssl_certificate fullchain.pem;")))
	must(t, os.Symlink("../releases/old/fullchain.pem", filepath.Join(root, "outside.pem")))
	must(t, save(filepath.Join(root, "haproxy.cfg"), []byte("bind *:443 ssl crt outside.pem")))

	d := discover(root)
	if d.Skipped != 1 || len(d.Sites) != 1 || d.Sites[0].TargetType != "nginx" || d.Sites[0].NotAfter == nil {
		t.Fatalf("expected only the in-root certificate, got %+v", d)
	}
}

func TestManagedConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	body := "agent_mode: managed\ndiscover_unmanaged_enabled: true\nbindings:\n  81a415ff-63d7-43dc-a7f4-ef96bb888899:\n    domain: edge.example.com\n    authorization_revision: 1\n    deployment_generation: 3\n    target_type: "
	for _, tc := range []struct {
		kind, protocol string
		port           int
	}{{"nginx", "tls", 443}, {"apache", "tls", 443}, {"haproxy", "tls", 443}, {"postfix", "smtp", 25}, {"postfix", "smtp", 587}, {"dovecot", "tls", 993}, {"dovecot", "tls", 995}} {
		must(t, save(path, []byte(fmt.Sprintf("%s%s\n    port: %d\n", body, tc.kind, tc.port))))
		cfg, err := readConfig(path)
		must(t, err)
		if !cfg.Discover || cfg.Mode != "managed" || len(cfg.Bindings) != 1 {
			t.Fatal(cfg)
		}
		for _, b := range cfg.Bindings {
			if b.Dir != "/etc/ssl/spug/"+host || b.Protocol != tc.protocol || b.Port != tc.port {
				t.Fatal(b)
			}
		}
	}
	for _, bad := range []string{"postfix\n    port: 443", "files_hook\n    hook: undefined\n    port: 843", "nginx\n    args: [extra]", "nginx\n    site_dir: /etc/../tmp"} {
		must(t, save(path, []byte(body+bad)))
		if _, err := readConfig(path); err == nil {
			t.Fatal("accepted invalid binding", bad)
		}
	}
}

func TestAsyncReloadAndRollback(t *testing.T) {
	f := issue(t, "ECDSA_P256")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	serve := func(paths ...string) {
		pairs := make([]tls.Certificate, len(paths))
		for i, path := range paths {
			pair, e := tls.LoadX509KeyPair(filepath.Join(f.Dir, path, "fullchain.pem"), filepath.Join(f.Dir, path, "privkey.pem"))
			must(t, e)
			pairs[i] = pair
		}
		go func() {
			for _, pair := range pairs {
				conn, e := listener.Accept()
				if e != nil {
					return
				}
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				_ = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{pair}}).Handshake()
				conn.Close()
			}
		}()
	}
	v := localVerifier{interval: time.Millisecond, timeout: time.Second}
	serve("releases/old", "pending")
	must(t, v.Verify(t.Context(), host, "tls", port, f.newPin))
	serve("pending", "releases/old")
	must(t, v.Verify(t.Context(), host, "tls", port, f.oldPin))
	serve("pending")
	if servesTLS("another.example.com", fmt.Sprint(port)) {
		t.Fatal("unrelated listener blocked greenfield")
	}
	serve("pending")
	if !servesTLS(host, fmt.Sprint(port)) {
		t.Fatal("missed matching certificate")
	}
}
