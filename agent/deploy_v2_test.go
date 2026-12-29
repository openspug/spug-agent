package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openspug/spug-agent/agent/helper"
	c "github.com/openspug/spug-agent/internal/protocol"
)

func expiredBaseline(t *testing.T, dir string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	leaf := &x509.Certificate{DNSNames: []string{host}, SerialNumber: big.NewInt(243), NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	must(t, err)
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	certPEM, keyPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})
	must(t, save(filepath.Join(dir, "fullchain.pem"), certPEM))
	must(t, save(filepath.Join(dir, "privkey.pem"), keyPEM))
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	must(t, err)
	return pair
}

func TestExpiredBaselineAndPinnedHandshake(t *testing.T) {
	dir := t.TempDir()
	pair := expiredBaseline(t, dir)
	opts := initBindingOptions{Domain: host, BindingID: uuid.NewString(), ConfigPath: filepath.Join(dir, "agent.yaml"), SiteDir: filepath.Join(dir, "site"),
		Yes: true, AuthRevision: 1, DeploymentGen: 1, ImportCert: filepath.Join(dir, "fullchain.pem"), ImportKey: filepath.Join(dir, "privkey.pem")}
	if _, err := initBinding(opts); err == nil {
		t.Fatal("implicit expired baseline")
	}
	opts.AllowExpiredBaseline = true
	_, err := initBinding(opts)
	must(t, err)
	pin := sha256.Sum256(pair.Leaf.Raw)
	for _, tc := range []struct {
		name    string
		allowed *[32]byte
		sni     string
		ok      bool
	}{
		{"normal", nil, host, false}, {"exact", &pin, host, true}, {"wrong_pin", new([32]byte{}), host, false}, {"wrong_host", &pin, "other.example.net", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			left, right := net.Pipe()
			defer left.Close()
			go func() {
				defer right.Close()
				_ = tls.Server(right, &tls.Config{Certificates: []tls.Certificate{pair}}).HandshakeContext(ctx)
			}()
			err := (localVerifier{allowExpiredPin: tc.allowed}).handshake(ctx, left, tc.sni, "tls", pin)
			if (err == nil) != tc.ok {
				t.Fatal(err)
			}
		})
	}
}

func TestGreenfieldRefusesLiveHTTPS(t *testing.T) {
	pair := expiredBaseline(t, t.TempDir())
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}}
	listener, err := tls.Listen("tcp4", "127.0.0.1:443", cfg)
	if err != nil {
		t.Logf("loopback 443 unavailable (%v), exercising the same probe on an ephemeral TLS port", err)
		listener, err = tls.Listen("tcp4", "127.0.0.1:0", cfg)
		if err != nil {
			t.Skipf("no local listeners available: %v", err)
		}
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.(*tls.Conn).HandshakeContext(t.Context())
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	must(t, err)
	if _, ok := greenfieldAt(t.TempDir(), true, host, port); ok {
		t.Fatal("live expired TLS treated as a new site")
	}
}

func TestV2ExpiredDeployment(t *testing.T) {
	for _, fail := range []string{"", "test_config", "local_verify", "rollback", "snapshot"} {
		t.Run("failure_"+fail, func(t *testing.T) {
			f := issue(t, "ECDSA_P256")
			pair := expiredBaseline(t, filepath.Join(f.Dir, "releases/old"))
			oldPin := sha256.Sum256(pair.Leaf.Raw)
			fingerprint := fmt.Sprintf("%x", oldPin)
			site, op, order, certID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
			base := filepath.Dir(f.Dir)
			siteDir := filepath.Join(base, site.String())
			must(t, os.Rename(f.Dir, siteDir))
			pending := filepath.Join(siteDir, "pending")
			chain, err := readFile(filepath.Join(pending, "fullchain.pem"), false)
			must(t, err)
			must(t, os.Remove(filepath.Join(pending, "fullchain.pem")))
			must(t, pendingDirectory(filepath.Join(pending, op.String())))
			must(t, os.Rename(filepath.Join(pending, "privkey.pem"), filepath.Join(pending, op.String(), "privkey.pem")))
			_, err = newCSR(filepath.Join(pending, order.String()), []string{host}, "ECDSA_P256")
			must(t, err)
			dir := t.TempDir()
			must(t, directory(filepath.Join(dir, "receipts")))
			path := filepath.Join(dir, "agent.yaml")
			must(t, save(path, []byte("agent_mode: managed\n")))
			cfg, err := readConfig(path)
			must(t, err)
			task := c.AgentTaskV2{TaskID: op, OperationID: &op, SiteID: site, BindingID: f.lease.BindingID, AuthorizationRevision: 1, LeaseID: uuid.New(), ExpiresAt: f.lease.LeaseExpiresAt,
				Domain: host, LocalVhostID: "edge", TargetType: "nginx", Type: "prepare_binding", ConfigDigest: "original", RecoveryMode: "expired_tls", VerifyServerName: host, VerifyPort: 443, VerifyTopology: "direct_node"}
			var calls []string
			var rec c.ReceiptV2Request
			sent := 0
			a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				enc := json.NewEncoder(w)
				switch r.URL.Path {
				case "/agent/v2/leases/verify":
					enc.Encode(c.LeaseVerifyResponse{Authorized: true})
				case "/agent/v1/certificates/" + certID.String() + "/bundle":
					enc.Encode(c.AgentBundleResponse{CertificateID: certID, SerialNumber: f.lease.TargetSerial, SHA256Fingerprint: f.lease.TargetFingerprint, CertPEM: string(chain)})
				case "/agent/v2/tasks/" + task.TaskID.String() + "/receipt":
					must(t, json.NewDecoder(r.Body).Decode(&rec))
					if task.Type == "deploy" {
						sent++
						if sent == 1 {
							w.WriteHeader(503)
							return
						}
					}
					enc.Encode(c.ActionResponse{Status: "accepted"})
				default:
					t.Fatal(r.URL)
				}
			})
			a.siteRoot, a.roots, a.lastHeartbeat.AgentMode = base, f.roots, "managed"
			a.checkAdmin = func(string) bool { return true }
			verify := &fake{}
			if fail == "local_verify" || fail == "rollback" {
				verify.failVerify = []int{1}
			}
			if fail == "rollback" {
				verify.failVerify = append(verify.failVerify, 2)
			}
			a.makeTarget = func(cfg config, b binding) target {
				if b.hostname() != host || b.Port != 443 {
					t.Fatal(b)
				}
				target := cfg.target(b)
				target.verifier = verify
				return target
			}
			a.helperRPC = func(_ context.Context, method string, p helper.Params) (helper.Result, error) {
				calls = append(calls, method)
				switch method {
				case "import_baseline":
					return helper.Result{SnapshotID: "original", ConfigDigest: "original", BaselineFingerprint: fingerprint, BaselineSerial: "f3"}, nil
				case "apply_tls_snippet":
					return helper.Result{SnapshotID: "pre-apply"}, nil
				case "restore_snapshot":
					if p.SnapshotID != "pre-apply" || p.Reload != (fail != "test_config" && fail != "snapshot") {
						t.Fatal(p)
					}
					if fail == "snapshot" {
						return helper.Result{}, invalidConfig
					}
				case "test_config":
					if fail == "test_config" || fail == "snapshot" {
						return helper.Result{ErrorFile: "nginx.conf", ErrorLine: 27}, invalidConfig
					}
				case "reload_instance":
				default:
					t.Fatal(method)
				}
				return helper.Result{}, nil
			}
			must(t, a.executeV2(t.Context(), cfg, dir, path, task))
			if rec.Status != "prepared" || rec.BaselineFingerprint != fingerprint || rec.BaselineSerial != "f3" {
				t.Fatal(rec)
			}
			task.Type, task.TaskID, task.LeaseID, task.OrderID, task.CertificateID, task.Deployment = "deploy", f.lease.RunID, f.lease.LeaseID, &order, &certID, &f.lease
			if err = a.executeV2(t.Context(), cfg, dir, path, task); err != apiStatus(503) {
				t.Fatal(err)
			}
			actionCount := len(calls)
			must(t, a.replayV2(t.Context(), filepath.Join(dir, "receipts")))
			must(t, a.executeV2(t.Context(), cfg, dir, path, task))
			if len(calls) != actionCount || sent != 2 {
				t.Fatal("action replayed", calls, sent)
			}
			r := rec.Deployment
			if r == nil || rec.Status != r.Status || r.RunID != task.TaskID || r.LeaseID != task.LeaseID || r.AuthorizationRevision != task.AuthorizationRevision {
				t.Fatal(rec)
			}
			current, err := os.Readlink(filepath.Join(siteDir, "current"))
			must(t, err)
			if fail == "" {
				if r.Status != "awaiting_external_verify" || current != "releases/"+task.TaskID.String() || !slices.Equal(calls, []string{"import_baseline", "apply_tls_snippet", "test_config", "reload_instance"}) {
					t.Fatal(r, calls)
				}
			} else if fail == "rollback" || fail == "snapshot" {
				if r.Status != "rollback_failed" || r.ServedFingerprintAfter != nil || r.LocalRollbackHandshakeOK == nil || *r.LocalRollbackHandshakeOK {
					t.Fatal(r)
				}
			} else if r.Status != "restored_expired" || r.CommitStatus != "restored_expired" || r.ServedFingerprintAfter == nil || *r.ServedFingerprintAfter != fingerprint ||
				r.ServedSerialAfter == nil || *r.ServedSerialAfter != "f3" || r.SymlinkRestored == nil || !*r.SymlinkRestored || current != "releases/old" || r.ExternalVerifyStatus != "pending" ||
				calls[len(calls)-1] != "restore_snapshot" || verify.pins[len(verify.pins)-1] != oldPin || (r.ReloadRestored == nil) != (fail == "test_config") {
				t.Fatal(r, calls)
			}
		})
	}
}

func TestV2ManualDeployment(t *testing.T) {
	f := issue(t, "ECDSA_P256")
	f.Revision, f.Generation = 1, 1
	cfg := config{Mode: "managed", Bindings: map[uuid.UUID]binding{f.lease.BindingID: f.binding}}
	order, certID := uuid.New(), uuid.New()
	task := c.AgentTaskV2{Type: "deploy", TaskID: f.lease.RunID, LeaseID: f.lease.LeaseID, BindingID: f.lease.BindingID,
		SiteID: uuid.New(), AuthorizationRevision: 1, ExpiresAt: f.lease.LeaseExpiresAt, Domain: host, TargetType: "nginx",
		OrderID: &order, CertificateID: &certID, Deployment: &f.lease, VerifyServerName: host, VerifyPort: 443, VerifyTopology: "lb_anycast"}
	var result c.ReceiptV2Request
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent/v2/tasks/"+task.TaskID.String()+"/receipt" {
			t.Fatal(r.URL.Path)
		}
		must(t, json.NewDecoder(r.Body).Decode(&result))
		json.NewEncoder(w).Encode(c.ActionResponse{Status: "accepted"})
	})
	a.roots = f.roots
	actions := &fake{}
	a.makeTarget = func(cfg config, b binding) target {
		tgt := cfg.target(b)
		tgt.runner, tgt.verifier = actions, actions
		return tgt
	}
	// A manual binding can deploy a pre-upgrade, flat pending key. Its
	// journal must agree with the leaf, even when the local key pairs.
	pending := filepath.Join(f.Dir, "pending")
	journal := filepath.Join(pending, "csr.json")
	req := c.AgentCSRRequest{OrderID: order, BindingID: task.BindingID, PublicKeySHA256: "wrong"}
	must(t, saveJSON(journal, req))
	if _, _, err := stage(f.binding, f.lease, f.roots, pending); err != mismatch {
		t.Fatal("ignored CSR digest", err)
	}
	cert, err := leaf(filepath.Join(pending, "fullchain.pem"))
	must(t, err)
	req.PublicKeySHA256 = fmt.Sprintf("%x", sha256.Sum256(cert.RawSubjectPublicKeyInfo))
	must(t, saveJSON(journal, req))
	r := c.ReceiptV2Request{Type: task.Type, BindingID: task.BindingID, LeaseID: task.LeaseID, AuthorizationRevision: 1}
	dir := filepath.Join(t.TempDir(), "receipts")
	must(t, directory(dir))
	must(t, a.deployV2(t.Context(), cfg, task, dir, r, func() error { return nil }))
	if result.Status != "verified" || len(actions.calls) != 2 || len(actions.pins) != 1 || actions.pins[0] != f.newPin {
		t.Fatal(result, actions)
	}
}
