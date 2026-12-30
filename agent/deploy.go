package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	c "github.com/openspug/spug-agent/internal/protocol"
)

func link(dir, name, dest string) error {
	path := filepath.Join(dir, name)
	tmp := path + ".next"
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Symlink(dest, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return nil
}

func (b binding) baseline(name string) (string, *x509.Certificate, error) {
	dest, err := os.Readlink(filepath.Join(b.Dir, name))
	if err != nil || filepath.Dir(dest) != "releases" || filepath.Clean(dest) != dest || strings.HasPrefix(filepath.Base(dest), ".") {
		return "", nil, invalidConfig
	}
	release := filepath.Join(b.Dir, dest)
	for _, dir := range []string{b.Dir, filepath.Join(b.Dir, "releases"), release} {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return "", nil, invalidConfig
		}
	}
	chain, err := readFile(filepath.Join(release, "fullchain.pem"), false)
	if err != nil {
		return "", nil, err
	}
	key, err := readWithGroup(filepath.Join(release, "privkey.pem"), true, b.TargetGroup)
	if err != nil {
		return "", nil, err
	}
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil || pair.Leaf == nil || pair.Leaf.IsCA || pair.Leaf.VerifyHostname(b.hostname()) != nil ||
		time.Now().Before(pair.Leaf.NotBefore) || !b.AllowExpiredBaseline && !time.Now().Before(pair.Leaf.NotAfter) {
		return "", nil, invalidConfig
	}
	if b.Target == "haproxy" {
		pem, err := readWithGroup(filepath.Join(release, "combined.pem"), true, b.TargetGroup)
		if err != nil {
			return "", nil, err
		}
		combined, err := tls.X509KeyPair(pem, pem)
		if err != nil || !pair.Leaf.Equal(combined.Leaf) {
			return "", nil, invalidConfig
		}
	}
	return dest, pair.Leaf, nil
}

// greenfieldState reports whether a site directory is eligible for safe first-time
// certificate initialization without an existing TLS certificate.
// Existing directories containing a certificate are NEVER treated as greenfield.
func greenfieldState(dir string, allowGreenfield bool, names ...string) (string, bool) {
	var name string
	if len(names) > 0 {
		name = names[0]
	}
	return greenfieldAt(dir, allowGreenfield, name, "443")
}

func greenfieldAt(dir string, allowGreenfield bool, name, port string) (string, bool) {
	if !allowGreenfield || servesTLS(name, port) {
		return "", false
	}
	dest, err := os.Readlink(filepath.Join(dir, "current"))
	if err != nil {
		return "", os.IsNotExist(err)
	}
	if dest != filepath.Join("releases", "init") {
		return "", false
	}
	targetDir := filepath.Join(dir, dest)
	info, err := os.Lstat(targetDir)
	if err != nil || !info.IsDir() {
		return "", false
	}
	if entries, err := os.ReadDir(targetDir); err != nil || len(entries) != 0 {
		return "", false
	}
	return dest, true
}

// Even an expired certificate for this hostname needs a
// restorable baseline. Never send application data on this probe.
func servesTLS(name, port string) bool {
	for _, host := range []string{"127.0.0.1", "::1"} {
		// An mTLS server may present a certificate and then reject our client.
		live := false
		cfg := &tls.Config{ServerName: name, InsecureSkipVerify: true, VerifyConnection: func(st tls.ConnectionState) error {
			live = len(st.PeerCertificates) > 0 && st.PeerCertificates[0].VerifyHostname(name) == nil
			return nil
		}}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", net.JoinHostPort(host, port), cfg)
		if err == nil {
			conn.Close()
		}
		if live {
			return true
		}
	}
	return false
}

func (t target) restoreGreenfield(old string, r *c.ReceiptRequest) {
	var restored bool
	if old != "" {
		restored = link(t.Dir, "current", old) == nil && syncDir(t.Dir) == nil
	} else {
		err := os.Remove(filepath.Join(t.Dir, "current"))
		restored = (err == nil || os.IsNotExist(err)) && syncDir(t.Dir) == nil
	}
	r.SymlinkRestored = &restored
	if !restored {
		r.Status = "rollback_failed"
		r.CommitStatus = "critical_unverified"
	}
}

func failure(l c.DeploymentLease, stage, code string) c.ReceiptRequest {
	commit := "pending"
	if code == "INTERRUPTED_VERIFY_MANUALLY" {
		commit = "critical_unverified"
	}
	return c.ReceiptRequest{RunID: l.RunID, LeaseID: l.LeaseID, AttemptNo: l.AttemptNo, AuthorizationRevision: l.AuthorizationRevision, DeploymentGeneration: l.DeploymentGeneration, Status: "failed", CommitStatus: commit, FailedStage: &stage, ErrorCode: &code, ExternalVerifyStatus: "pending"}
}

func (t target) restore(ctx context.Context, old string, cert *x509.Certificate, reload bool, r *c.ReceiptRequest) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 35*time.Second)
	defer cancel()
	restored := link(t.Dir, "current", old) == nil && syncDir(t.Dir) == nil
	r.SymlinkRestored = &restored
	configRestored := restored
	if restored && t.managed != nil {
		configRestored = t.managed.restore(ctx, reload) == nil
		if reload {
			r.ReloadRestored = &configRestored
		}
	} else if restored && reload {
		configRestored = t.action(ctx, 1) == nil
		r.ReloadRestored = &configRestored
	}
	pin := sha256.Sum256(cert.Raw)
	expired := !time.Now().Before(cert.NotAfter)
	if expired && t.AllowExpiredBaseline {
		if local, ok := t.verifier.(localVerifier); ok {
			local.allowExpiredPin = &pin
			t.verifier = local
		}
	}
	// A running worker may still serve the old leaf while the on-disk
	// configuration is broken. It cannot attest to a failed restoration.
	ok := (t.managed == nil || configRestored) && t.verify(ctx, pin) == nil
	r.LocalRollbackHandshakeOK = &ok
	if ok {
		r.ServedSerialAfter = new(serial(cert))
		r.ServedFingerprintAfter = new(fmt.Sprintf("%x", pin))
	}
	switch {
	case !ok || !configRestored:
		r.Status, r.CommitStatus = "rollback_failed", "critical_unverified"
	case expired && t.AllowExpiredBaseline:
		if *r.FailedStage == "preflight" {
			r.FailedStage = new("rollback")
		}
		r.Status, r.CommitStatus = "restored_expired", "restored_expired"
	default:
		r.Status, r.CommitStatus = "rolled_back", "rolled_back"
	}
}

func (t target) deploy(ctx context.Context, l c.DeploymentLease, roots *x509.CertPool, approved func() bool, checkpoint func(string) error) c.ReceiptRequest {
	lock, err := lockDir(t.Dir)
	if err != nil {
		return failure(l, "preflight", "SITE_LOCKED")
	}
	defer lock.Close()
	valid := func() bool {
		return ctx.Err() == nil && time.Now().Before(l.LeaseExpiresAt) && approved() && time.Now().Before(l.LeaseExpiresAt)
	}
	if !valid() {
		return failure(l, "preflight", c.ErrStaleDeploymentContext)
	}
	if t.download != nil {
		if err = t.ensureBundle(l, roots); err != nil {
			return failure(l, "download_bundle", "INVALID_BUNDLE")
		}
	}
	release, pin, err := stage(t.binding, l, roots, t.pending)
	if err != nil {
		return failure(l, "crypto_verify", "INVALID_BUNDLE")
	}
	old, cert, err := t.baseline("current")
	if err == nil && t.managed != nil && !t.managed.acceptBaseline(cert) {
		return failure(l, "preflight", "BASELINE_MISMATCH")
	}
	greenfield := false
	if err != nil {
		if initOld, ok := greenfieldAt(t.Dir, t.AllowGreenfield, t.hostname(), strconv.Itoa(t.Port)); ok {
			greenfield = true
			old = initOld
			cert = nil
		} else {
			return failure(l, "preflight", "BASELINE_REQUIRED")
		}
	}
	if !valid() {
		return failure(l, "preflight", c.ErrStaleDeploymentContext)
	}
	if err = checkpoint("symlink_switch"); err != nil {
		return failure(l, "preflight", "JOURNAL_FAILED")
	}
	if !greenfield {
		if link(t.Dir, "previous", old) != nil {
			return failure(l, "symlink_switch", "SWITCH_FAILED")
		}
	}
	if link(t.Dir, "current", release) != nil {
		return failure(l, "symlink_switch", "SWITCH_FAILED")
	}
	rollback := func(stage, code string, reload bool) c.ReceiptRequest {
		r := failure(l, stage, code)
		_ = checkpoint("rollback") // Never delay restoration on a journal failure.
		if greenfield {
			t.restoreGreenfield(old, &r)
			if t.managed != nil && t.managed.params.LocalVhostID != "" {
				restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 35*time.Second)
				defer cancel()
				ok := *r.SymlinkRestored && t.managed.restore(restoreCtx, reload) == nil
				if reload {
					r.ReloadRestored = &ok
				}
				if !ok {
					r.Status, r.CommitStatus, r.LocalRollbackHandshakeOK = "rollback_failed", "critical_unverified", new(false)
				}
			} else if reload {
				// No previous TLS release exists to reload or verify.
				r.Status, r.CommitStatus, r.ReloadRestored = "rollback_failed", "critical_unverified", new(false)
			}
			return r
		}
		t.restore(ctx, old, cert, reload, &r)
		return r
	}
	if syncDir(t.Dir) != nil {
		return rollback("symlink_switch", "SYNC_FAILED", false)
	}
	if checkpoint("config_test") != nil {
		return rollback("config_test", "JOURNAL_FAILED", false)
	}
	if t.managed != nil && t.managed.params.LocalVhostID != "" && !valid() {
		return rollback("config_test", c.ErrStaleDeploymentContext, false)
	}
	if err = t.action(ctx, 0); err != nil {
		r := rollback("config_test", "CONFIG_TEST_FAILED", false)
		var loc *configError
		if errors.As(err, &loc) {
			r.ConfigFileBasename = &loc.file
			r.ErrorLineNumber = &loc.line
		}
		return r
	}
	if !valid() {
		return rollback("preflight", c.ErrStaleDeploymentContext, false)
	}
	if checkpoint("webserver_reload") != nil {
		return rollback("webserver_reload", "JOURNAL_FAILED", false)
	}
	if !time.Now().Before(l.LeaseExpiresAt) {
		return rollback("preflight", c.ErrLeaseExpired, false)
	}
	if t.action(ctx, 1) != nil {
		return rollback("webserver_reload", "RELOAD_FAILED", true)
	}
	if checkpoint("local_verify") != nil {
		return rollback("local_verify", "JOURNAL_FAILED", true)
	}
	if t.verify(ctx, pin) != nil {
		return rollback("local_verify", "HANDSHAKE_FAILED", true)
	}
	r := c.ReceiptRequest{RunID: l.RunID, LeaseID: l.LeaseID, AttemptNo: l.AttemptNo, DeploymentGeneration: l.DeploymentGeneration, AuthorizationRevision: l.AuthorizationRevision, ServedSerialAfter: &l.TargetSerial, Status: "awaiting_external_verify", CommitStatus: "awaiting_external_verify", ExternalVerifyStatus: "pending"}
	if t.Topology != "direct_node" {
		r.Status = "verified"
		r.CommitStatus = "committed"
		r.ExternalVerifyStatus = "skipped_non_direct"
	}
	return r
}

func (t target) rollback(ctx context.Context) error {
	lock, err := lockDir(t.Dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	old, cert, err := t.baseline("previous")
	if err != nil {
		return errors.New("no valid previous release")
	}
	if err = link(t.Dir, "current", old); err != nil {
		return err
	}
	if syncDir(t.Dir) != nil || t.action(ctx, 0) != nil || t.action(ctx, 1) != nil || t.verify(ctx, sha256.Sum256(cert.Raw)) != nil {
		return errors.New("rollback unverified")
	}
	return nil
}
