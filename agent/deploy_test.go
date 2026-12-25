package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	c "github.com/openspug/spug-agent/internal/protocol"
)

const host = "edge.example.com"

type fixture struct {
	binding
	lease          c.DeploymentLease
	roots          *x509.CertPool
	newPin, oldPin [32]byte
}

func issue(t *testing.T, algo string) fixture {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "site")
	csr, err := generateCSR(dir, host, nil, algo)
	must(t, err)
	block, _ := pem.Decode(csr)
	req, err := x509.ParseCertificateRequest(block.Bytes)
	must(t, err)
	must(t, req.CheckSignature())
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "test CA"}, SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	must(t, err)
	root, err := x509.ParseCertificate(der)
	must(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	writeCert := func(path string, n int64) [32]byte {
		cert := &x509.Certificate{SerialNumber: big.NewInt(n), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, DNSNames: req.DNSNames, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		data, e := x509.CreateCertificate(rand.Reader, cert, root, req.PublicKey, caKey)
		must(t, e)
		must(t, directory(filepath.Join(dir, path)))
		must(t, save(filepath.Join(dir, path, "fullchain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data})))
		return sha256.Sum256(data)
	}
	oldPin := writeCert("releases/old", 1)
	key, err := readFile(filepath.Join(dir, "pending", "privkey.pem"), true)
	must(t, err)
	must(t, save(filepath.Join(dir, "releases/old/privkey.pem"), key))
	newPin := writeCert("pending", 2)
	must(t, link(dir, "current", "releases/old"))
	l := c.DeploymentLease{RunID: uuid.New(), BindingID: uuid.New(), LeaseID: uuid.New(), DeploymentJobID: uuid.New(), AttemptNo: 1, LeaseExpiresAt: time.Now().Add(time.Minute), DeploymentGeneration: 1, AuthorizationRevision: 1, TargetSerial: "02", TargetFingerprint: fmt.Sprintf("%x", newPin)}
	return fixture{binding{Domain: host, Dir: dir, Target: "nginx", Topology: "lb_anycast", Protocol: "tls", Port: 443}, l, roots, newPin, oldPin}
}

type fake struct {
	calls            []string
	pins             [][32]byte
	fail, failVerify []int
}

func (f *fake) Run(_ context.Context, cmd string, args ...string) error {
	f.calls = append(f.calls, strings.Join(append([]string{cmd}, args...), " "))
	if slices.Contains(f.fail, len(f.calls)) {
		return invalidConfig
	}
	return nil
}
func (f *fake) Verify(_ context.Context, _ string, _ string, _ int, pin [32]byte) error {
	f.pins = append(f.pins, pin)
	if slices.Contains(f.failVerify, len(f.pins)) {
		return mismatch
	}
	return nil
}
func (f fixture) execute(t *testing.T, m *fake) (target, c.ReceiptRequest) {
	cfg := config{Hooks: map[string]hook{"java": {"/bin/check", "/bin/reload"}}}
	target := cfg.target(f.binding)
	target.runner = m
	target.verifier = m
	return target, target.deploy(t.Context(), f.lease, f.roots, func() bool { return true }, func(string) error { return nil })
}

func TestAdapters(t *testing.T) {
	for _, tc := range []struct{ name, check, reload string }{
		{"nginx", "nginx -t", "systemctl reload nginx"},
		{"apache", "apachectl configtest", "systemctl reload apache2.service"},
		{"haproxy", "haproxy -c -f /etc/haproxy/haproxy.cfg", "systemctl reload haproxy"},
		{"dovecot", "doveconf -n", "systemctl reload dovecot.service"},
		{"postfix", "postconf -n", "systemctl reload postfix.service"},
		{"files_hook", "/bin/check", "/bin/reload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			algo := "ECDSA_P256"
			if tc.name == "haproxy" {
				algo = "RSA_2048"
			}
			f := issue(t, algo)
			f.Target = tc.name
			if tc.name == "haproxy" {
				if _, _, err := f.baseline("current"); err == nil {
					t.Fatal("HAProxy rollback requires a valid combined PEM")
				}
				dir := filepath.Join(f.Dir, "releases/old")
				chain, err := readFile(filepath.Join(dir, "fullchain.pem"), false)
				must(t, err)
				key, err := readFile(filepath.Join(dir, "privkey.pem"), true)
				must(t, err)
				must(t, save(filepath.Join(dir, "combined.pem"), append(chain, key...)))
			}
			f.Hook = "java"
			m := new(fake)
			target, r := f.execute(t, m)
			commandsOK := slices.Equal(m.calls, []string{tc.check, tc.reload})
			if tc.name == "apache" {
				commandsOK = commandsOK || slices.Equal(m.calls, []string{tc.check, "systemctl reload httpd.service"})
			}
			if r.Status != "verified" || !commandsOK || len(m.pins) != 1 || m.pins[0] != f.newPin {
				t.Fatalf("%+v %+v", r, m)
			}
			cur, err := os.Readlink(filepath.Join(f.Dir, "current"))
			must(t, err)
			if cur != "releases/"+f.lease.RunID.String() {
				t.Fatal(cur)
			}
			for _, name := range []string{"fullchain.pem", "cert.pem"} {
				stat, err := os.Stat(filepath.Join(f.Dir, cur, name))
				must(t, err)
				if stat.Mode().Perm() != 0644 {
					t.Fatal(name, stat.Mode())
				}
			}
			key := filepath.Join(f.Dir, cur, "privkey.pem")
			info, err := os.Stat(key)
			must(t, err)
			if info.Mode().Perm() != 0600 {
				t.Fatal(info.Mode())
			}
			if tc.name == "haproxy" {
				path := filepath.Join(f.Dir, cur, "combined.pem")
				data, e := readFile(path, true)
				must(t, e)
				_, e = tls.X509KeyPair(data, data)
				must(t, e)
			}
			must(t, target.rollback(t.Context()))
			if m.pins[1] != f.oldPin {
				t.Fatal("rollback wrong certificate")
			}
		})
	}
}

func TestRollback(t *testing.T) {
	for _, tc := range []struct {
		name, stage, status string
		fail, handshake     []int
		reload              *bool
		calls               int
	}{
		{"crypto", "crypto_verify", "failed", nil, nil, nil, 0},
		{"check", "config_test", "rolled_back", []int{1}, nil, nil, 1},
		{"reload", "webserver_reload", "rolled_back", []int{2}, nil, new(true), 3},
		{"verify", "local_verify", "rolled_back", nil, []int{1}, new(true), 3},
		{"restore", "webserver_reload", "rollback_failed", []int{2, 3}, nil, new(false), 3},
		{"old_handshake", "local_verify", "rollback_failed", nil, []int{1, 2}, new(true), 3},
		{"expired", "preflight", "failed", nil, nil, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := issue(t, "ECDSA_P256")
			if tc.name == "crypto" {
				f.lease.TargetFingerprint = "ff"
			}
			if tc.name == "expired" {
				f.lease.LeaseExpiresAt = time.Now().Add(-time.Second)
			}
			m := &fake{fail: tc.fail, failVerify: tc.handshake}
			_, r := f.execute(t, m)
			if r.Status != tc.status || r.FailedStage == nil || *r.FailedStage != tc.stage || len(m.calls) != tc.calls || (r.ReloadRestored == nil) != (tc.reload == nil) || tc.reload != nil && *tc.reload != *r.ReloadRestored {
				t.Fatalf("%+v %+v", r, m)
			}
			current, e := os.Readlink(filepath.Join(f.Dir, "current"))
			must(t, e)
			if current != "releases/old" {
				t.Fatal(current)
			}
			if tc.status == "failed" {
				if r.SymlinkRestored != nil || r.LocalRollbackHandshakeOK != nil {
					t.Fatal("false evidence")
				}
			} else if !*r.SymlinkRestored || *r.LocalRollbackHandshakeOK != (tc.name != "old_handshake") || m.pins[len(m.pins)-1] != f.oldPin {
				t.Fatal("bad restore evidence")
			}
			if tc.status == "rollback_failed" && r.CommitStatus != "critical_unverified" {
				t.Fatal(r)
			}
		})
	}
}

func TestBundleValidation(t *testing.T) {
	f := issue(t, "ECDSA_P256")
	bad := f.binding
	bad.Sans = []string{"other.example.com"}
	if _, _, e := stage(bad, f.lease, f.roots); e == nil {
		t.Fatal("SAN mismatch")
	}
	if _, _, e := stage(f.binding, f.lease, x509.NewCertPool()); e == nil {
		t.Fatal("untrusted chain")
	}
	path := filepath.Join(f.Dir, "pending/fullchain.pem")
	chain, err := readFile(path, false)
	must(t, err)
	_, err = generateCSR(f.Dir, host, nil, "ECDSA_P256")
	must(t, err)
	must(t, save(path, chain))
	if _, _, e := stage(f.binding, f.lease, f.roots); e == nil {
		t.Fatal("key mismatch")
	}
}

func TestRevokedBeforeReload(t *testing.T) {
	f := issue(t, "ECDSA_P256")
	target := config{}.target(f.binding)
	m := new(fake)
	target.runner = m
	target.verifier = m
	n := 0
	var journal []string
	r := target.deploy(t.Context(), f.lease, f.roots, func() bool { n++; return n < 3 }, func(stage string) error { journal = append(journal, stage); return nil })
	if r.Status != "rolled_back" || r.ReloadRestored != nil || !slices.Equal(m.calls, []string{"nginx -t"}) || !slices.Equal(journal, []string{"symlink_switch", "config_test", "rollback"}) {
		t.Fatal(r, journal, m.calls)
	}
}

func TestDirectWaitsForExternalEvidence(t *testing.T) {
	f := issue(t, "ECDSA_P256")
	f.Topology = "direct_node"
	_, r := f.execute(t, new(fake))
	if r.ExternalVerifyStatus != "pending" || r.Status != "awaiting_external_verify" || r.ServedSerialAfter == nil {
		t.Fatal(r)
	}
}

type brokenConfig struct{}

func (brokenConfig) Run(context.Context, string, ...string) error {
	return configFailure([]byte("nginx: [emerg] secret in /etc/nginx/private/site.conf:42\n"), invalidConfig)
}

func TestConfigLocation(t *testing.T) {
	f := issue(t, "ECDSA_P256")
	target := config{}.target(f.binding)
	target.runner = brokenConfig{}
	target.verifier = new(fake)
	r := target.deploy(t.Context(), f.lease, f.roots, func() bool { return true }, func(string) error { return nil })
	if r.FailedStage == nil || *r.FailedStage != "config_test" || r.ConfigFileBasename == nil || *r.ConfigFileBasename != "site.conf" || r.ErrorLineNumber == nil || *r.ErrorLineNumber != 42 {
		t.Fatal(r)
	}
	if strings.Contains(configFailure([]byte("in /private/site.conf:42"), invalidConfig).Error(), "private") {
		t.Fatal("path leaked")
	}
}

func TestWildcardConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	id := uuid.New()
	body := fmt.Sprintf("agent_mode: managed\nbindings:\n  %s:\n    domain: '*.example.com'\n    authorization_revision: 1\n    deployment_generation: 1\n    target_type: nginx\n", id)
	for _, host := range []string{"", "edge.example.com", "x.y.example.com", "other.net"} {
		value := body
		if host != "" {
			value += "    server_name: " + host + "\n"
		}
		must(t, save(path, []byte(value)))
		cfg, err := readConfig(path)
		if host == "x.y.example.com" || host == "other.net" {
			if err == nil {
				t.Fatal(host)
			}
			continue
		}
		must(t, err)
		b := cfg.Bindings[id]
		if b.Dir != "/etc/ssl/spug/_wildcard.example.com" || host == "" && b.hostname() != "www.example.com" || host != "" && b.hostname() != host {
			t.Fatal(b)
		}
	}
}

func TestGreenfieldDeployAndBaselineSafety(t *testing.T) {
	t.Run("blocked_without_greenfield", func(t *testing.T) {
		f := issue(t, "ECDSA_P256")
		must(t, os.Remove(filepath.Join(f.Dir, "current")))
		_, r := f.execute(t, new(fake))
		if r.Status != "failed" || r.ErrorCode == nil || *r.ErrorCode != "BASELINE_REQUIRED" {
			t.Fatalf("expected BASELINE_REQUIRED, got %+v", r)
		}
	})

	t.Run("allowed_with_allow_greenfield_then_protects_renewal", func(t *testing.T) {
		f := issue(t, "ECDSA_P256")
		must(t, os.Remove(filepath.Join(f.Dir, "current")))
		f.AllowGreenfield = true
		m := new(fake)
		_, r := f.execute(t, m)
		if r.Status != "verified" {
			t.Fatalf("greenfield first deploy failed: %+v", r)
		}
		firstCur, err := os.Readlink(filepath.Join(f.Dir, "current"))
		must(t, err)
		if firstCur != "releases/"+f.lease.RunID.String() {
			t.Fatalf("unexpected current symlink: %s", firstCur)
		}
		// Second deploy now has a real baseline; config_test failure must roll back to first release.
		f.lease.RunID = uuid.New()
		f.lease.DeploymentGeneration = 2
		m2 := &fake{fail: []int{1}}
		_, r2 := f.execute(t, m2)
		if r2.Status != "rolled_back" || r2.SymlinkRestored == nil || !*r2.SymlinkRestored {
			t.Fatalf("expected rollback on second deploy, got %+v", r2)
		}
		afterCur, err := os.Readlink(filepath.Join(f.Dir, "current"))
		must(t, err)
		if afterCur != firstCur {
			t.Fatalf("expected rollback to %s, got %s", firstCur, afterCur)
		}
	})

	t.Run("allowed_with_init_binding_symlink_and_safe_failure", func(t *testing.T) {
		f := issue(t, "ECDSA_P256")
		must(t, os.Remove(filepath.Join(f.Dir, "current")))
		must(t, directory(filepath.Join(f.Dir, "releases", "init")))
		must(t, link(f.Dir, "current", filepath.Join("releases", "init")))
		if _, ok := greenfieldState(f.Dir, false); ok {
			t.Fatal("empty releases/init must not authorize greenfield deployments")
		}
		f.AllowGreenfield = true
		// Simulate config_test failure on greenfield deploy: must restore current -> releases/init without panic.
		mFail := &fake{fail: []int{1}}
		_, rFail := f.execute(t, mFail)
		if rFail.Status != "failed" || rFail.FailedStage == nil || *rFail.FailedStage != "config_test" || rFail.SymlinkRestored == nil || !*rFail.SymlinkRestored {
			t.Fatalf("unexpected greenfield failure receipt: %+v", rFail)
		}
		cur, err := os.Readlink(filepath.Join(f.Dir, "current"))
		must(t, err)
		if cur != filepath.Join("releases", "init") {
			t.Fatalf("expected current restored to releases/init, got %s", cur)
		}
		// Now succeed on retry with fresh RunID.
		f.lease.RunID = uuid.New()
		_, rOK := f.execute(t, new(fake))
		if rOK.Status != "verified" {
			t.Fatalf("expected greenfield init-binding deploy to succeed, got %+v", rOK)
		}
	})

	t.Run("new_site_reload_unverified", func(t *testing.T) {
		f := issue(t, "ECDSA_P256")
		must(t, os.Remove(filepath.Join(f.Dir, "current")))
		f.AllowGreenfield = true
		_, r := f.execute(t, &fake{failVerify: []int{1}})
		if r.Status != "rollback_failed" || r.CommitStatus != "critical_unverified" || r.ReloadRestored == nil || *r.ReloadRestored {
			t.Fatalf("missing release cannot be restored: %+v", r)
		}
	})

	t.Run("missing_rollback_key", func(t *testing.T) {
		f := issue(t, "ECDSA_P256")
		must(t, os.Remove(filepath.Join(f.Dir, "releases/old/privkey.pem")))
		m := new(fake)
		_, r := f.execute(t, m)
		if r.ErrorCode == nil || *r.ErrorCode != "BASELINE_REQUIRED" || len(m.calls) != 0 {
			t.Fatalf("incomplete rollback baseline accepted: %+v", r)
		}
	})

	t.Run("rejects_corrupt_existing_cert_even_when_greenfield_true", func(t *testing.T) {
		f := issue(t, "ECDSA_P256")
		f.AllowGreenfield = true
		// Corrupt existing baseline cert to be invalid PEM while keeping fullchain.pem present.
		must(t, save(filepath.Join(f.Dir, "releases", "old", "fullchain.pem"), []byte("not-a-cert")))
		_, r := f.execute(t, new(fake))
		if r.Status != "failed" || r.ErrorCode == nil || *r.ErrorCode != "BASELINE_REQUIRED" {
			t.Fatalf("expected corrupt existing cert to still trigger BASELINE_REQUIRED, got %+v", r)
		}
	})
}

func TestInitBinding(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "etc", "agent.yaml")
	siteDir1 := filepath.Join(tmp, "certs", "alpha.example.com")
	siteDir2 := issue(t, "ECDSA_P256").Dir
	id1 := uuid.New()
	id2 := uuid.New()

	// Missing --yes must be rejected without writing files.
	err := Run(t.Context(), []string{
		"init-binding",
		"--config", cfgPath,
		"--site-id", id1.String(),
		"--domain", "alpha.example.com",
		"--target", "nginx",
		"--site-dir", siteDir1,
		"--greenfield",
	})
	if err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("expected --yes confirmation error, got %v", err)
	}
	if _, statErr := os.Stat(cfgPath); !os.IsNotExist(statErr) {
		t.Fatal("config should not exist before --yes")
	}
	if _, err := initBinding(initBindingOptions{BindingID: id1.String(), Domain: "alpha.example.com", ConfigPath: cfgPath,
		SiteDir: siteDir1, AuthRevision: 2, DeploymentGen: 1, Yes: true}); err == nil {
		t.Fatal("missing rollback baseline accepted without --greenfield")
	}

	// Pre-create a readonly config with discover enabled to verify merge preservation.
	must(t, os.MkdirAll(filepath.Dir(cfgPath), 0755))
	must(t, savePublicFile(cfgPath, []byte("agent_mode: readonly\ndiscover_unmanaged_enabled: true\n"), 0644))

	// First binding initialization uses the real SNI, even on a wildcard-only site.
	must(t, Run(t.Context(), []string{
		"init-binding",
		"--config", cfgPath,
		"--binding-id", id1.String(),
		"--domain", "*.example.com",
		"--server-name", "alpha.example.com",
		"--verify-addr", "[::1]:8443",
		"--target-group", "root",
		"--target", "nginx",
		"--site-dir", siteDir1,
		"--auth-revision", "1",
		"--deployment-gen", "1",
		"--greenfield",
		"--yes",
	}))

	info, err := os.Stat(cfgPath)
	must(t, err)
	if info.Mode().Perm() != 0644 {
		t.Fatalf("config mode = %o, want 0644", info.Mode().Perm())
	}
	cur, err := os.Readlink(filepath.Join(siteDir1, "current"))
	must(t, err)
	if cur != filepath.Join("releases", "init") {
		t.Fatalf("current symlink = %q, want releases/init", cur)
	}
	if _, err := os.Stat(filepath.Join(siteDir1, "releases", "init")); err != nil {
		t.Fatalf("missing releases/init: %v", err)
	}

	// Second binding initialization merges with first without losing site 1 or discover flag.
	must(t, Run(t.Context(), []string{
		"init-binding",
		"--config", cfgPath,
		"--binding-id", id2.String(),
		"--domain", host,
		"--target", "apache",
		"--site-dir", siteDir2,
		"--auth-revision", "2",
		"--deployment-gen", "3",
		"--yes",
	}))

	cfg, err := readConfig(cfgPath)
	must(t, err)
	if cfg.Mode != "managed" || !cfg.Discover || len(cfg.Bindings) != 2 {
		t.Fatalf("merged config unexpected: %+v", cfg)
	}
	pending, err := os.Stat(filepath.Join(siteDir1, "pending"))
	must(t, err)
	b := cfg.Bindings[id1]
	if pending.Mode().Perm() != 0700 || b.VerifyAddr != "[::1]:8443" || b.TargetGroup != "root" {
		t.Fatal("binding access settings not preserved")
	}
	for _, pair := range [][2]string{{"localhost:0", ""}, {"localhost:65536", ""}, {"no-port", ""}, {"", "bad group"}} {
		invalid := b
		invalid.VerifyAddr, invalid.TargetGroup = pair[0], pair[1]
		cfg.Bindings[id1] = invalid
		if _, err := validateConfig(cfg, cfgPath); err == nil {
			t.Fatal("accepted invalid binding", pair)
		}
	}
	cfg.Bindings[id1] = b
	if !cfg.Bindings[id1].AllowGreenfield || cfg.Bindings[id1].Domain != "*.example.com" || cfg.Bindings[id1].hostname() != "alpha.example.com" {
		t.Fatalf("site 1 lost on merge: %+v", cfg.Bindings[id1])
	}
	if cfg.Bindings[id2].AllowGreenfield || cfg.Bindings[id2].Target != "apache" || cfg.Bindings[id2].Revision != 2 || cfg.Bindings[id2].Generation != 3 {
		t.Fatalf("site 2 unexpected: %+v", cfg.Bindings[id2])
	}
	cur2, err := os.Readlink(filepath.Join(siteDir2, "current"))
	must(t, err)
	if cur2 != filepath.Join("releases", "old") {
		t.Fatalf("existing baseline symlink was overwritten: %s", cur2)
	}

	// Duplicate domain under a different binding UUID must fail cleanly.
	err = Run(t.Context(), []string{
		"init-binding",
		"--config", cfgPath,
		"--site-id", uuid.New().String(),
		"--domain", "*.example.com",
		"--target", "nginx",
		"--site-dir", filepath.Join(tmp, "certs", "alpha-dup"),
		"--yes",
	})
	if err == nil {
		t.Fatal("expected duplicate domain with different binding ID to fail")
	}
}

func TestInitBindingImport(t *testing.T) {
	f := issue(t, "ECDSA_P256")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.yaml")
	site := filepath.Join(dir, "site")
	chain := filepath.Join(f.Dir, "releases/old/fullchain.pem")
	key := filepath.Join(f.Dir, "releases/old/privkey.pem")
	args := []string{"init-binding", "--binding-id", f.lease.BindingID.String(), "--domain", host,
		"--target", "haproxy", "--config", cfgPath, "--site-dir", site, "--yes",
		"--import-from-cert", chain, "--import-from-key", key}
	must(t, Run(t.Context(), args))
	cfg, err := readConfig(cfgPath)
	must(t, err)
	b := cfg.Bindings[f.lease.BindingID]
	dest, leaf, err := b.baseline("current")
	must(t, err)
	if dest != "releases/backup" || sha256.Sum256(leaf.Raw) != f.oldPin || b.AllowGreenfield {
		t.Fatal("unexpected imported baseline")
	}
	for name, mode := range map[string]os.FileMode{"privkey.pem": 0600, "combined.pem": 0600, "cert.pem": 0644, "fullchain.pem": 0644} {
		info, err := os.Stat(filepath.Join(site, dest, name))
		must(t, err)
		if info.Mode().Perm() != mode {
			t.Fatalf("%s: got %o, want %o", name, info.Mode().Perm(), mode)
		}
	}
	if err = Run(t.Context(), args); err == nil {
		t.Fatal("reimport overwrote current")
	}
	// A failed first managed reload must restore and verify the imported certificate.
	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		data, err := readFile(filepath.Join(f.Dir, "pending", name), name == "privkey.pem")
		must(t, err)
		must(t, save(filepath.Join(site, "pending", name), data))
	}
	f.binding = b
	m := &fake{fail: []int{2}}
	_, receipt := f.execute(t, m)
	if receipt.Status != "rolled_back" || !slices.Equal(m.pins, [][32]byte{f.oldPin}) {
		t.Fatalf("imported rollback failed: %+v", receipt)
	}
}

func TestImportTargetGroup(t *testing.T) {
	group, err := user.LookupGroupId(fmt.Sprint(os.Getegid()))
	must(t, err)
	f := issue(t, "ECDSA_P256")
	root := t.TempDir()
	opts := initBindingOptions{
		ConfigPath: filepath.Join(root, "agent.yaml"), SiteDir: filepath.Join(root, "site"),
		BindingID: f.lease.BindingID.String(), Domain: host, Target: "haproxy", TargetGroup: group.Name,
		ImportFromCert: filepath.Join(f.Dir, "pending/fullchain.pem"),
		ImportFromKey:  filepath.Join(f.Dir, "pending/privkey.pem"),
		AuthRevision:   1, DeploymentGen: 1, Yes: true,
	}
	_, err = initBinding(opts)
	must(t, err)
	cfg, err := readConfig(opts.ConfigPath)
	must(t, err)
	b := cfg.Bindings[f.lease.BindingID]
	_, _, err = b.baseline("current")
	must(t, err)
	for _, name := range []string{"privkey.pem", "combined.pem"} {
		info, err := os.Stat(filepath.Join(b.Dir, "current", name))
		must(t, err)
		if info.Mode().Perm() != 0640 {
			t.Fatalf("expected group-readable %s, got %o", name, info.Mode().Perm())
		}
	}
	b.TargetGroup = ""
	if _, _, err = b.baseline("current"); err == nil {
		t.Fatal("group-readable private key accepted without target_group")
	}
}

func TestInitBindingRejectsUnsafeImport(t *testing.T) {
	source := issue(t, "ECDSA_P256")
	cert := filepath.Join(source.Dir, "pending/fullchain.pem")
	key := filepath.Join(source.Dir, "pending/privkey.pem")
	dir := t.TempDir()
	chain, err := readFile(cert, false)
	must(t, err)
	secret, err := readFile(key, true)
	must(t, err)
	mixed := filepath.Join(dir, "mixed.pem")
	must(t, save(mixed, append(chain, secret...)))
	public := filepath.Join(dir, "public.key")
	must(t, save(public, secret))
	must(t, os.Chmod(public, 0644))
	symlink := filepath.Join(dir, "key-link")
	must(t, os.Symlink(key, symlink))
	for _, tc := range []struct {
		name, cert, key, domain string
		greenfield              bool
	}{
		{"no key", cert, "", host, false},
		{"no chain", "", key, host, false},
		{"greenfield", cert, key, host, true},
		{"wrong host", cert, key, "other.example.com", false},
		{"wrong key", cert, filepath.Join(issue(t, "ECDSA_P256").Dir, "pending/privkey.pem"), host, false},
		{"private data in chain", mixed, key, host, false},
		{"insecure key", cert, public, host, false},
		{"symlink", cert, symlink, host, false},
		{"existing backup", cert, key, host, false},
		{"dangling current", cert, key, host, false},
		{"unsafe pending", cert, key, host, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			opts := initBindingOptions{ConfigPath: filepath.Join(root, "agent.yaml"), SiteDir: filepath.Join(root, "site"),
				BindingID: uuid.NewString(), Domain: tc.domain, AuthRevision: 1, DeploymentGen: 1, Yes: true,
				ImportFromCert: tc.cert, ImportFromKey: tc.key, Greenfield: tc.greenfield}
			current := filepath.Join(opts.SiteDir, "current")
			backup := filepath.Join(opts.SiteDir, "releases/backup")
			if tc.name == "existing backup" {
				must(t, directory(backup))
			}
			if tc.name == "dangling current" {
				must(t, directory(opts.SiteDir))
				must(t, os.Symlink("releases/other", current))
			}
			if tc.name == "unsafe pending" {
				must(t, directory(opts.SiteDir))
				must(t, os.Symlink(root, filepath.Join(opts.SiteDir, "pending")))
			}
			if _, err := initBinding(opts); err == nil {
				t.Fatal("unsafe import accepted")
			}
			for _, path := range []string{opts.ConfigPath, filepath.Join(backup, "privkey.pem"), filepath.Join(backup, "fullchain.pem")} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("unexpected file", path)
				}
			}
			if dest, err := os.Readlink(current); tc.name == "dangling current" && dest != "releases/other" || tc.name != "dangling current" && !os.IsNotExist(err) {
				t.Fatal("current modified")
			}
		})
	}
}
