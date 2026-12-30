package agent

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/openspug/spug-agent/agent/helper"
	c "github.com/openspug/spug-agent/internal/protocol"
)

// The deployment task deliberately omits the approved SAN set and the
// original fingerprint. Bind these to the local vhost at preparation time.
type takeover struct {
	BindingID                                  uuid.UUID
	Domain, Target, LocalVhostID, ConfigDigest string
	SANs                                       []string
	Fingerprint, Serial                        string
}

func (a client) siteDir(id uuid.UUID) string {
	base := a.siteRoot
	if base == "" {
		base = "/etc/ssl/spug"
	}
	return filepath.Join(base, id.String())
}

func (a client) prepareBinding(ctx context.Context, cfg config, t c.AgentTaskV2, r *c.ReceiptV2Request) error {
	if _, manual := cfg.Bindings[t.BindingID]; manual || t.OperationID == nil || *t.OperationID != t.TaskID ||
		t.LocalVhostID == "" || t.ConfigDigest == "" || (t.TargetType != "nginx" && t.TargetType != "apache") {
		return invalidConfig
	}
	name, _ := c.VerificationEndpoint(t.Domain, t.TargetType, t.VerifyServerName, t.VerifyPort)
	dns, err := names(t.Domain, t.SANs)
	if err != nil || name == "" {
		return invalidConfig
	}
	if t.DCVPlan == "http_01_agent" && (c.HasWildcard(dns) || a.inventory == nil || !slices.ContainsFunc(a.inventory.Report.Sites, func(site c.DiscoveredSiteV2) bool {
		return site.LocalVhostID == t.LocalVhostID && site.HTTP01Eligible != nil && *site.HTTP01Eligible
	})) {
		return invalidConfig
	}
	p := helper.Params{BindingID: t.BindingID, SiteID: t.SiteID, LocalVhostID: t.LocalVhostID, ConfigDigest: t.ConfigDigest, TargetType: t.TargetType, RecoveryMode: t.RecoveryMode, AuthorizationRevision: t.AuthorizationRevision}
	out, err := a.rpc(ctx, "import_baseline", p)
	if err != nil {
		return err
	}
	if out.SnapshotID == "" || out.ConfigDigest != t.ConfigDigest {
		return invalidConfig
	}
	dir := a.siteDir(t.SiteID)
	meta := takeover{BindingID: t.BindingID, Domain: t.Domain, Target: t.TargetType, LocalVhostID: t.LocalVhostID, ConfigDigest: t.ConfigDigest, SANs: dns, Fingerprint: out.BaselineFingerprint, Serial: out.BaselineSerial}
	switch t.RecoveryMode {
	case "expired_tls", "valid_tls":
		b := binding{Dir: dir, Domain: t.Domain, ServerName: name, Target: t.TargetType, AllowExpiredBaseline: t.RecoveryMode == "expired_tls"}
		_, cert, err := b.baseline("current")
		if err != nil || !meta.matches(cert) || b.AllowExpiredBaseline != (!time.Now().Before(cert.NotAfter)) {
			return mismatch
		}
	case "http_only":
		if meta.Fingerprint != "" || meta.Serial != "" {
			return mismatch
		}
	default:
		return invalidConfig
	}
	if err = saveJSON(filepath.Join(dir, "takeover.json"), meta); err != nil {
		return err
	}
	r.SnapshotID, r.ConfigDigest = out.SnapshotID, out.ConfigDigest
	r.BaselineFingerprint, r.BaselineSerial = meta.Fingerprint, meta.Serial
	return nil
}

func (m takeover) matches(cert *x509.Certificate) bool {
	return fmt.Sprintf("%x", sha256.Sum256(cert.Raw)) == m.Fingerprint && c.NormalizeSerial(m.Serial) == serial(cert)
}

func (a client) taskBinding(cfg config, t c.AgentTaskV2) (binding, *takeover, error) {
	b, manual := cfg.Bindings[t.BindingID]
	if manual {
		if b.Domain != t.Domain || b.Target != t.TargetType || b.Revision != t.AuthorizationRevision || t.LocalVhostID != "" {
			return b, nil, invalidConfig
		}
		return b, nil, nil
	}
	dir := a.siteDir(t.SiteID)
	var meta takeover
	if t.LocalVhostID == "" || loadJSON(filepath.Join(dir, "takeover.json"), &meta) != nil || meta.BindingID != t.BindingID ||
		meta.Domain != t.Domain || meta.Target != t.TargetType || meta.LocalVhostID != t.LocalVhostID || meta.ConfigDigest != t.ConfigDigest {
		return b, nil, invalidConfig
	}
	b = binding{Dir: dir, Target: t.TargetType, Domain: t.Domain, Sans: meta.SANs, Protocol: "tls", Revision: t.AuthorizationRevision, Generation: 1,
		AllowGreenfield: t.RecoveryMode == "http_only", AllowExpiredBaseline: t.RecoveryMode == "expired_tls"}
	return b, &meta, nil
}

func (a client) prepareTaskCSR(ctx context.Context, cfg config, t c.AgentTaskV2) (c.AgentCSRV2Request, error) {
	var in c.AgentCSRV2Request
	if (t.OperationID == nil) == (t.OrderID == nil) || t.OperationID != nil && *t.OperationID != t.TaskID || t.OrderID != nil && *t.OrderID != t.TaskID {
		return in, invalidConfig
	}
	b, _, err := a.taskBinding(cfg, t)
	_, configured := cfg.Bindings[t.BindingID]
	if configured && err != nil {
		return in, err
	}
	if t.OrderID != nil && t.LocalVhostID == "" {
		if cfg.Mode != "managed" || a.readonly || a.lastHeartbeat.AgentMode != "managed" {
			return in, errors.New("READONLY_MODE_DENIED")
		}
		id, e := c.LocalSiteID(t.Domain)
		if e != nil {
			return in, invalidConfig
		}
		dir := filepath.Join(filepath.Dir(a.siteDir(t.SiteID)), id)
		if !configured {
			for _, other := range cfg.Bindings {
				if other.Dir == dir || other.Domain == t.Domain {
					return in, errors.New("LOCAL_BINDING_REQUIRED")
				}
			}
			b = binding{Dir: dir, Domain: t.Domain, Sans: t.SANs}
		}
		if _, statErr := os.Lstat(b.Dir); !configured || os.IsNotExist(statErr) {
			if b.Dir != dir {
				return in, errors.New("LOCAL_BINDING_REQUIRED")
			}
			if _, e = a.rpc(ctx, "init_site_dir", helper.Params{SiteID: t.SiteID, BindingID: t.BindingID, Domain: t.Domain, AuthorizationRevision: t.AuthorizationRevision}); e != nil {
				return in, e
			}
		}
	} else if err != nil {
		return in, err
	}
	req, err := prepareCSR(b, c.AgentCSRTask{OrderID: t.TaskID, BindingID: t.BindingID, SiteID: t.SiteID, Domain: t.Domain, SANs: t.SANs, KeyAlgorithm: t.KeyAlgorithm})
	if err != nil {
		return in, err
	}
	return c.AgentCSRV2Request{OperationID: t.OperationID, OrderID: t.OrderID, BindingID: t.BindingID, LeaseID: t.LeaseID, AuthorizationRevision: t.AuthorizationRevision,
		CSRPEM: req.CSRPEM, PublicKeySHA256: req.PublicKeySHA256}, nil
}

type managedTarget struct {
	client   client
	params   helper.Params
	meta     takeover
	snapshot string
	recovery string
}

func (m *managedTarget) acceptBaseline(cert *x509.Certificate) bool {
	if m.params.LocalVhostID == "" {
		return true
	}
	if m.recovery == "expired_tls" {
		return !time.Now().Before(cert.NotAfter) && m.meta.matches(cert)
	}
	return m.recovery == "valid_tls"
}

func (m *managedTarget) action(ctx context.Context, index int) error {
	if index == 1 {
		_, err := m.client.rpc(ctx, "reload_instance", m.params)
		return err
	}
	var out helper.Result
	var err error
	if m.params.LocalVhostID != "" {
		out, err = m.client.rpc(ctx, "apply_tls_snippet", m.params)
		m.snapshot = out.SnapshotID
	}
	if err == nil {
		out, err = m.client.rpc(ctx, "test_config", m.params)
	}
	if err != nil && out.ErrorFile != "" {
		return &configError{out.ErrorFile, out.ErrorLine}
	}
	return err
}

func (m *managedTarget) restore(ctx context.Context, reload bool) error {
	if m.snapshot == "" {
		if reload {
			return m.action(ctx, 1)
		}
		return nil
	}
	p := m.params
	p.SnapshotID, p.Reload = m.snapshot, reload
	_, err := m.client.rpc(ctx, "restore_snapshot", p)
	return err
}

func (a client) deployV2(ctx context.Context, cfg config, t c.AgentTaskV2, dir string, r c.ReceiptV2Request, verify func() error) error {
	l := t.Deployment
	if l == nil || l.RunID != t.TaskID || l.LeaseID != t.LeaseID || l.BindingID != t.BindingID || l.AuthorizationRevision != t.AuthorizationRevision ||
		l.DeploymentJobID == uuid.Nil || l.AttemptNo < 1 || !l.LeaseExpiresAt.Equal(t.ExpiresAt) {
		return invalidConfig
	}
	file := filepath.Join(dir, t.TaskID.String()+".v2")
	for _, suffix := range []string{".ack", ".stale", ""} {
		if _, err := os.Lstat(file + suffix); err == nil {
			if suffix == ".stale" {
				return errors.New("stale receipt requires reconciliation")
			}
			if suffix == ".ack" {
				return nil
			}
			if err = loadJSON(file, &r); err != nil {
				return err
			}
			return a.sendV2(ctx, file, r)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	saveReceipt := func(evidence c.ReceiptRequest) error {
		r.Status, r.Deployment = evidence.Status, &evidence
		return saveJSON(file, r)
	}
	checkpoint := func(stage string) error { return saveReceipt(failure(*l, stage, "INTERRUPTED_VERIFY_MANUALLY")) }
	b, meta, err := a.taskBinding(cfg, t)
	gens, genErr := loadGenerations(dir)
	gen := gens[t.BindingID]
	name, port := c.VerificationEndpoint(t.Domain, t.TargetType, t.VerifyServerName, t.VerifyPort)
	if err != nil || genErr != nil || l.DeploymentGeneration < max(b.Generation, gen.AppliedGeneration) || t.AuthorizationRevision < gen.AuthorizationRevision ||
		name == "" || !slices.Contains([]string{"direct_node", "lb_anycast", "cdn_proxy"}, t.VerifyTopology) || t.CertificateID == nil || *t.CertificateID == uuid.Nil {
		code := "LOCAL_PREFLIGHT_FAILED"
		if err != nil && t.LocalVhostID == "" {
			code = "LOCAL_BINDING_REQUIRED"
		}
		if err = saveReceipt(failure(*l, "preflight", code)); err != nil {
			return err
		}
		return a.sendV2(ctx, file, r)
	}
	b.ServerName, b.Port, b.Topology = name, port, t.VerifyTopology
	b.AllowGreenfield = b.AllowGreenfield && gen.AppliedGeneration == 0
	target := a.targetFor(cfg, t.BindingID, b)
	target.pendingIDs = []*uuid.UUID{t.OperationID, t.OrderID}
	if meta != nil {
		target.managed = &managedTarget{client: a, params: helper.Params{BindingID: t.BindingID, LocalVhostID: t.LocalVhostID}, meta: *meta, recovery: t.RecoveryMode}
	}
	var requestErr error
	target.download = func() ([]byte, error) {
		data, e := a.download(ctx, *t.CertificateID, *l)
		requestErr = e
		return data, e
	}
	approved := func() bool {
		requestErr = verify()
		return requestErr == nil
	}
	target.beforeWrite = approved
	evidence := target.deploy(ctx, *l, a.roots, approved, checkpoint)
	if evidence.Status == "verified" || evidence.Status == "awaiting_external_verify" {
		if err = saveGeneration(dir, t.BindingID, t.AuthorizationRevision, l.DeploymentGeneration); err != nil {
			return err
		}
	}
	if err = saveReceipt(evidence); err != nil {
		return err
	}
	if _, limited := requestErr.(throttled); limited {
		return requestErr
	}
	return a.sendV2(ctx, file, r)
}
