package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	c "github.com/openspug/spug-agent/internal/protocol"
	signing "github.com/openspug/spug-agent/internal/protocol"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func TestToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	must(t, os.WriteFile(path, []byte("secret\n"), 0600))
	for _, mode := range []os.FileMode{0600, 0400, 0604, 0640, 0700} {
		must(t, os.Chmod(path, mode))
		s, err := token(path, false, nil)
		if (err == nil) != (mode == 0600 || mode == 0400) || err == nil && s != "secret" {
			t.Errorf("mode %o", mode)
		}
	}
	if s, err := token("", true, strings.NewReader("secret\n")); err != nil || s != "secret" {
		t.Fatal("prompt")
	}
	for _, args := range [][]string{{"enroll", "--token", "secret"}, {"enroll", "--token=secret"}, {"enroll", "--token-prompt", "--token-file", path}, {"enroll"}} {
		if Run(t.Context(), args) == nil {
			t.Fatal("unsafe token accepted")
		}
	}
}

func TestSignedReplay(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	path := filepath.Join(dir, "agent.yaml")
	must(t, save(path, []byte("agent_mode: readonly\n")))
	id := uuid.New()
	guard := signing.NewNonceGuard(50)
	var pub ed25519.PublicKey
	var calls []string
	var received [][]byte
	mode := "managed"
	lease := c.DeploymentLease{RunID: uuid.New(), LeaseID: uuid.New(), DeploymentJobID: uuid.New(), BindingID: uuid.New(), AttemptNo: 1, LeaseExpiresAt: time.Now().Add(time.Minute)}
	handler := recorder(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/v2/heartbeat" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		method := filepath.Base(r.URL.Path)
		calls = append(calls, method)
		raw, _ := io.ReadAll(r.Body)
		enc := json.NewEncoder(w)
		if r.Method != "POST" || r.URL.Path != "/agent/v1/"+method {
			t.Error("bad endpoint")
		}
		if method == "enroll" {
			var req c.EnrollRequest
			if json.Unmarshal(raw, &req) != nil || req.Token != "one-time" || len(req.Ed25519PublicKey) != 32 {
				t.Error("bad enroll")
			}
			pub = req.Ed25519PublicKey
			w.WriteHeader(201)
			enc.Encode(c.EnrollResponse{AgentID: id, AgentMode: "readonly"})
			return
		}
		msg := signing.AgentRequest{Method: "POST", RequestURI: r.RequestURI, AgentID: r.Header.Get("X-Agent-ID"), Timestamp: r.Header.Get("X-Timestamp"), Nonce: r.Header.Get("X-Nonce"), Body: raw}
		sig, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Signature"))
		if msg.AgentID != id.String() || !signing.VerifyAgentRequest(pub, msg, sig, time.Now(), guard) || bytes.Contains(raw, []byte("one-time")) {
			t.Error("bad signature, nonce or body")
		}
		switch method {
		case "heartbeat":
			enc.Encode(c.HeartbeatResponse{AgentMode: mode})
		case "receipts":
			received = append(received, raw)
			if len(received) == 1 {
				w.WriteHeader(503)
				return
			}
			enc.Encode(c.ActionResponse{Status: "accepted"})
		case "poll":
			enc.Encode(c.PollResponse{Lease: &lease})
		default:
			t.Error("unexpected request")
		}
	})
	a := client{identity: identity{API: "https://agent.test"}, transport: handler}
	must(t, a.enroll(t.Context(), dir, "edge", "one-time", []string{}))
	if a.enroll(t.Context(), dir, "edge", "again", nil) == nil {
		t.Fatal("re-enrollment")
	}
	key, err := readFile(filepath.Join(dir, "agent.key"), true)
	must(t, err)
	if !bytes.Equal(ed25519.PrivateKey(key).Public().(ed25519.PublicKey), pub) {
		t.Fatal("identity mismatch")
	}
	must(t, a.run(t.Context(), dir, path, true))
	must(t, save(path, []byte("agent_mode: managed\n")))
	mode = "readonly"
	must(t, a.run(t.Context(), dir, path, true))
	var stored identity
	must(t, loadJSON(filepath.Join(dir, "identity.json"), &stored))
	if stored.AgentMode != "managed" || !a.readonly {
		t.Fatal("local mode must be synced without overriding remote readonly")
	}
	mode = "managed"
	must(t, directory(filepath.Join(dir, "receipts")))
	file := filepath.Join(dir, "receipts", lease.RunID.String()+".json")
	must(t, saveJSON(file, failure(lease, "crypto_verify", "INVALID_BUNDLE")))
	if err = a.run(t.Context(), dir, path, true); err == nil {
		t.Fatal("missing transmission error")
	}
	restarted := client{transport: a.transport}
	must(t, restarted.run(context.Background(), dir, path, true))

	if !slices.Equal(calls, []string{"enroll", "heartbeat", "heartbeat", "heartbeat", "receipts", "heartbeat", "receipts", "poll", "receipts"}) || len(received) != 3 || !bytes.Equal(received[0], received[1]) || !bytes.Equal(received[1], received[2]) {
		t.Fatal(calls)
	}
	if _, err = os.Stat(file + ".ack"); err != nil {
		t.Fatal(err)
	}
}

type recorder http.HandlerFunc

func (h recorder) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	r.RequestURI = r.URL.RequestURI()
	h(w, r)
	return w.Result(), nil
}

func testClient(t *testing.T, h recorder) client {
	_, key, err := signing.GenerateAgentKey()
	must(t, err)
	return client{identity: identity{API: "https://agent.test", EnrollResponse: c.EnrollResponse{AgentID: uuid.New()}}, key: key, transport: h}
}

func TestDaemonCadence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")
	must(t, save(path, []byte("agent_mode: readonly\ndiscover_unmanaged_enabled: true\n")))
	hb := c.HeartbeatResponse{AgentMode: "readonly"}
	var beats, discoveries, polls int
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/v2/heartbeat" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch filepath.Base(r.URL.Path) {
		case "heartbeat":
			beats++
			json.NewEncoder(w).Encode(hb)
		case "discovery":
			discoveries++
			json.NewEncoder(w).Encode(c.ActionResponse{Status: "accepted"})
		case "poll":
			polls++
			json.NewEncoder(w).Encode(c.PollResponse{})
		default:
			t.Fatal(r.URL)
		}
	})
	a.scanRoot = t.TempDir()
	step := func() { must(t, a.cycle(t.Context(), dir, path, false)) }
	for range 10 {
		step()
	}
	if beats != 1 || discoveries != 1 || polls != 0 || !a.readonly ||
		time.Until(a.nextDiscovery) < 4*time.Minute || time.Until(a.nextHeartbeat) < 25*time.Second {
		t.Fatalf("idle activity: %d heartbeats, %d discoveries, %d polls", beats, discoveries, polls)
	}
	a.nextHeartbeat = time.Time{}
	step()
	if beats != 2 || discoveries != 1 {
		t.Fatal("unnecessary discovery")
	}
	hb.AgentMode = "managed"
	hb.DesiredStateVersion++
	must(t, save(path, []byte("agent_mode: managed\ndiscover_unmanaged_enabled: true\n")))
	step()
	step()
	if beats != 3 || discoveries != 2 || polls != 2 || a.readonly {
		t.Fatal("missed management change")
	}
	a.nextDiscovery = time.Time{}
	step()
	if discoveries != 3 {
		t.Fatal("missed periodic discovery")
	}
}

func TestRateLimitRetry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for header, want := range map[string]time.Duration{
		"45": 45 * time.Second, now.Add(time.Minute).Format(http.TimeFormat): time.Minute,
		"999999": 5 * time.Minute, "-1": 0, "invalid": 0, now.Add(-time.Minute).Format(http.TimeFormat): 0,
	} {
		if got := retryAfter(header, now); got != want {
			t.Fatal(header, got)
		}
	}
	for attempt, base := range []time.Duration{10, 20, 40, 80, 80} {
		delay := cycleDelay(false, throttled{}, attempt)
		if delay < base*time.Second || delay >= base*time.Second*6/5 {
			t.Fatal("backoff", attempt, delay)
		}
	}
	if delay := cycleDelay(true, nil, 0); delay < 30*time.Second || delay >= 36*time.Second {
		t.Fatal("idle delay", delay)
	}

	dir := t.TempDir()
	file := filepath.Join(dir, uuid.NewString()+".json")
	must(t, saveJSON(file, c.ReceiptRequest{RunID: uuid.New()}))
	var bodies [][]byte
	var nonces []string
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		must(t, err)
		bodies = append(bodies, body)
		nonces = append(nonces, r.Header.Get("X-Nonce"))
		if len(bodies) == 1 {
			w.Header().Set("Retry-After", "45")
			w.WriteHeader(429)
			return
		}
		json.NewEncoder(w).Encode(c.ActionResponse{Status: "accepted"})
	})
	err := a.replay(t.Context(), dir)
	if delay := cycleDelay(false, err, 0); delay < 45*time.Second || delay >= 54*time.Second || len(bodies) != 1 {
		t.Fatal("ignored retry-after", delay)
	}
	must(t, a.replay(t.Context(), dir))
	must(t, a.replay(t.Context(), dir))
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) || nonces[0] == "" || nonces[0] == nonces[1] {
		t.Fatal("receipt replay must preserve body, use fresh signature and stop after ack")
	}
}

func TestExpiredLeaseDoesNotBlockReclaim(t *testing.T) {
	dir := t.TempDir()
	l := c.DeploymentLease{RunID: uuid.New(), LeaseID: uuid.New(), DeploymentJobID: uuid.New(), BindingID: uuid.New(), AttemptNo: 1}
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(409) })
	must(t, a.execute(t.Context(), config{}, "", dir, c.HeartbeatResponse{}, nil, l, uuid.Nil))
	path := filepath.Join(dir, l.RunID.String()+".json")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("expired lease saved")
	}
	must(t, saveJSON(path, failure(l, "preflight", c.ErrLeaseExpired)))
	must(t, a.replay(t.Context(), dir))
	for _, file := range []string{path, path + ".stale"} {
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatal("preflight blocks reclaim")
		}
	}
}

func TestPermanentReceiptConflict(t *testing.T) {
	dir := t.TempDir()
	receipts := filepath.Join(dir, "receipts")
	must(t, directory(receipts))
	cfg := filepath.Join(dir, "agent.yaml")
	must(t, save(cfg, []byte("agent_mode: managed\n")))
	var leases []c.DeploymentLease
	var paths []string
	for range 4 {
		l := c.DeploymentLease{RunID: uuid.New(), LeaseID: uuid.New(), DeploymentJobID: uuid.New(), BindingID: uuid.New(), AttemptNo: 1}
		leases = append(leases, l)
		path := filepath.Join(receipts, l.RunID.String()+".json")
		paths = append(paths, path)
		r := failure(l, "webserver_reload", "INTERRUPTED_VERIFY_MANUALLY")
		if r.Status != "failed" || r.CommitStatus != "critical_unverified" {
			t.Fatal(r)
		}
		must(t, saveJSON(path, r))
	}
	sent, polls := 0, 0
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/v2/heartbeat" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch filepath.Base(r.URL.Path) {
		case "heartbeat":
			json.NewEncoder(w).Encode(c.HeartbeatResponse{AgentMode: "managed"})
		case "receipts":
			sent++
			if sent <= 3 {
				w.WriteHeader([]int{400, 404, 409}[sent-1])
				return
			}
			json.NewEncoder(w).Encode(c.ActionResponse{Status: "accepted"})
		case "poll":
			polls++
			json.NewEncoder(w).Encode(c.PollResponse{})
		default:
			t.Fatal(r.URL)
		}
	})
	must(t, a.cycle(t.Context(), dir, cfg, true))
	if sent != 4 || polls != 1 {
		t.Fatal(sent, polls)
	}
	for i, path := range paths {
		if _, err := os.Stat(path + ".ack"); err == nil {
			continue
		}
		var saved c.ReceiptRequest
		must(t, loadJSON(path+".stale", &saved))
		if saved.RunID != leases[i].RunID {
			t.Fatal(saved)
		}
		err := a.execute(t.Context(), config{}, cfg, receipts, c.HeartbeatResponse{}, nil, leases[i], uuid.Nil)
		if err == nil || !strings.Contains(err.Error(), "reconciliation") {
			t.Fatal(err)
		}
	}
	must(t, a.cycle(t.Context(), dir, cfg, true))
	if sent != 4 || polls != 2 {
		t.Fatal(sent, polls)
	}
}

func TestRateLimitedDeploymentReplaysOnlyReceipt(t *testing.T) {
	f := issue(t, "ECDSA_P256")
	cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	_, err := initBinding(initBindingOptions{ConfigPath: cfgPath, SiteDir: f.Dir, BindingID: f.lease.BindingID.String(),
		Domain: host, Target: "nginx", AuthRevision: 1, DeploymentGen: 1, Yes: true})
	must(t, err)
	cfg, err := readConfig(cfgPath)
	must(t, err)
	hb := c.HeartbeatResponse{AgentMode: "managed"}
	var sent int
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch filepath.Base(r.URL.Path) {
		case "heartbeat":
			json.NewEncoder(w).Encode(hb)
		case "verify-lease":
			json.NewEncoder(w).Encode(c.LeaseVerifyResponse{Authorized: true})
		case "receipts":
			var rec c.ReceiptRequest
			must(t, json.NewDecoder(r.Body).Decode(&rec))
			if rec.Status != "awaiting_external_verify" || rec.ExternalVerifyStatus != "pending" {
				t.Fatal(rec)
			}
			sent++
			if sent == 1 {
				w.Header().Set("Retry-After", "30")
				w.WriteHeader(429)
				return
			}
			json.NewEncoder(w).Encode(c.ActionResponse{Status: "accepted"})
		default:
			t.Fatal(r.URL)
		}
	})
	m := new(fake)
	a.roots = f.roots
	a.checkAdmin = func(string) bool { return true }
	a.makeTarget = func(cfg config, b binding) target {
		tgt := cfg.target(b)
		tgt.runner, tgt.verifier = m, m
		return tgt
	}
	dir := t.TempDir()
	run := func() error {
		return a.execute(t.Context(), cfg, cfgPath, dir, hb, []string{"nginx"}, f.lease, uuid.New())
	}
	if err = run(); err != (throttled{30 * time.Second}) {
		t.Fatal("expected 429 after reload", err)
	}
	must(t, run())
	must(t, a.replay(t.Context(), dir))
	if sent != 2 || len(m.calls) != 2 || len(m.pins) != 1 {
		t.Fatal("deployment repeated after 429", sent, m.calls)
	}
}

func TestSignedLeaseAndBundle(t *testing.T) {
	f := issue(t, "ECDSA_P256")
	id := uuid.New()
	path := filepath.Join(f.Dir, "pending/fullchain.pem")
	chain, err := readFile(path, false)
	must(t, err)
	must(t, os.Remove(path))
	authorized := false
	gets := 0
	var a client
	a = testClient(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		must(t, err)
		sig, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Signature"))
		must(t, err)
		msg := signing.AgentRequest{Method: r.Method, RequestURI: r.RequestURI, Body: raw, AgentID: a.AgentID.String(), Timestamp: r.Header.Get("X-Timestamp"), Nonce: r.Header.Get("X-Nonce")}
		if !signing.VerifyAgentRequest(a.key.Public().(ed25519.PublicKey), msg, sig, time.Now(), signing.NewNonceGuard(1)) {
			t.Fatal("invalid signature")
		}
		switch r.URL.Path {
		case "/agent/v1/poll":
			w.Header().Set("X-Certificate-ID", id.String())
			json.NewEncoder(w).Encode(c.PollResponse{Lease: &f.lease})
		case "/agent/v1/verify-lease":
			var req c.LeaseVerifyRequest
			must(t, json.Unmarshal(raw, &req))
			if req.LeaseID != f.lease.LeaseID || req.RunID != f.lease.RunID || req.AuthorizationRevision != 1 || req.DeploymentGeneration != 1 || req.AttemptNo != 1 {
				t.Fatal(req)
			}
			json.NewEncoder(w).Encode(c.LeaseVerifyResponse{Authorized: authorized})
		case "/agent/v1/certificates/" + id.String() + "/bundle":
			gets++
			if r.Method != "GET" || len(raw) > 0 {
				t.Fatal("bad GET")
			}
			json.NewEncoder(w).Encode(c.AgentBundleResponse{CertificateID: id, CertPEM: string(chain), SerialNumber: "00:02", SHA256Fingerprint: f.lease.TargetFingerprint})
		default:
			t.Fatal(r.URL)
		}
	})
	var poll pollResult
	must(t, a.post(t.Context(), "poll", c.PollRequest{}, &poll))
	if ok, err := a.verifyLease(t.Context(), f.lease); err != nil || ok {
		t.Fatal("denied lease")
	}
	authorized = true
	if ok, err := a.verifyLease(t.Context(), f.lease); err != nil || !ok {
		t.Fatal("approved lease")
	}
	target := config{}.target(f.binding)
	target.download = func() ([]byte, error) { return a.download(t.Context(), poll.certificateID, *poll.Lease) }
	bad := f.lease
	bad.TargetSerial = "3"
	if target.ensureBundle(bad, f.roots) == nil {
		t.Fatal("accepted wrong serial")
	}
	for range 2 {
		must(t, target.ensureBundle(f.lease, f.roots))
	}
	if gets != 2 {
		t.Fatal(gets)
	}
	if _, _, err = stage(f.binding, f.lease, f.roots, target.pending); err != nil {
		t.Fatal(err)
	}
}

func TestCSRRetry(t *testing.T) {
	b := binding{Dir: filepath.Join(t.TempDir(), "site"), Domain: host}
	task := c.AgentCSRTask{OrderID: uuid.New(), BindingID: uuid.New(), Domain: host, SANs: []string{host}, KeyAlgorithm: "ECDSA_P256"}
	var seen []byte
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/agent/v1/csr" || bytes.Contains(raw, []byte("PRIVATE KEY")) {
			t.Fatal("invalid submission")
		}
		if seen == nil {
			seen = raw
			w.WriteHeader(503)
			return
		}
		if !bytes.Equal(raw, seen) {
			t.Fatal("order key changed")
		}
		json.NewEncoder(w).Encode(c.ActionResponse{Status: "accepted"})
	})
	if a.submitCSR(t.Context(), b, task) == nil {
		t.Fatal("503 ignored")
	}
	must(t, a.submitCSR(t.Context(), b, task))
	info, err := os.Stat(filepath.Join(b.Dir, "pending", task.OrderID.String(), "privkey.pem"))
	must(t, err)
	if info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
	task.KeyAlgorithm = "RSA_2048"
	if _, err = prepareCSR(b, task); err != mismatch {
		t.Fatal("cached CSR accepted for another algorithm", err)
	}
	task.KeyAlgorithm = "ECDSA_P256"
	task.SANs = append(task.SANs, "extra.example.com")
	if a.submitCSR(t.Context(), b, task) == nil {
		t.Fatal("scope mismatch")
	}
	task.SANs = []string{host}
	must(t, save(filepath.Join(b.Dir, "pending", task.OrderID.String(), "privkey.pem"), []byte("invalid")))
	if _, err = prepareCSR(b, task); err != mismatch {
		t.Fatal("cached CSR accepted after key loss", err)
	}
}

func TestDefaultStateDir(t *testing.T) {
	if defaultStateDir != "/var/lib/spug-agent" {
		t.Fatalf("defaultStateDir = %q, want /var/lib/spug-agent", defaultStateDir)
	}
}

func TestConsecutiveRenewalsAndRollbackProtection(t *testing.T) {
	stateDir := t.TempDir()
	must(t, os.Chmod(stateDir, 0700))
	receiptsDir := filepath.Join(stateDir, "receipts")
	must(t, directory(receiptsDir))

	siteDir := filepath.Join(t.TempDir(), "site")
	bindingID := uuid.New()
	cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	cfgBody := fmt.Sprintf(`agent_mode: managed
bindings:
  %s:
    domain: %s
    target_type: nginx
    site_dir: %s
    authorization_revision: 1
    deployment_generation: 1
    verify_topology: lb_anycast
    allow_greenfield: true
`, bindingID, host, siteDir)
	must(t, save(cfgPath, []byte(cfgBody)))
	cfg, err := readConfig(cfgPath)
	must(t, err)

	// Create a test CA and local key via generateCSR.
	csr, err := generateCSR(siteDir, host, nil, "ECDSA_P256")
	must(t, err)
	block, _ := pem.Decode(csr)
	csrParsed, err := x509.ParseCertificateRequest(block.Bytes)
	must(t, err)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	caTmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "test CA"},
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	must(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	must(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	bundles := map[uuid.UUID]c.AgentBundleResponse{}
	issueNext := func(serialNum int64) (uuid.UUID, c.DeploymentLease) {
		certID := uuid.New()
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serialNum),
			NotBefore:    caTmpl.NotBefore,
			NotAfter:     caTmpl.NotAfter,
			DNSNames:     csrParsed.DNSNames,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		der, e := x509.CreateCertificate(rand.Reader, tmpl, caCert, csrParsed.PublicKey, caKey)
		must(t, e)
		leafCert, e := x509.ParseCertificate(der)
		must(t, e)
		pin := sha256.Sum256(der)
		fp := fmt.Sprintf("%x", pin)
		ser := serial(leafCert)
		certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		bundles[certID] = c.AgentBundleResponse{
			CertificateID:     certID,
			SerialNumber:      ser,
			SHA256Fingerprint: fp,
			CertPEM:           certPEM,
		}
		lease := c.DeploymentLease{
			RunID:                 uuid.New(),
			DeploymentJobID:       uuid.New(),
			BindingID:             bindingID,
			AttemptNo:             1,
			LeaseID:               uuid.New(),
			LeaseExpiresAt:        time.Now().Add(time.Minute),
			AuthorizationRevision: 1,
			DeploymentGeneration:  serialNum - 1, // serial 2->gen 1, 3->gen 2, 4->gen 3
			TargetSerial:          ser,
			TargetFingerprint:     fp,
		}
		return certID, lease
	}

	var receipts []c.ReceiptRequest
	makeClient := func() client {
		a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/agent/v1/heartbeat":
				json.NewEncoder(w).Encode(c.HeartbeatResponse{AgentMode: "managed"})
			case r.URL.Path == "/agent/v1/verify-lease":
				json.NewEncoder(w).Encode(c.LeaseVerifyResponse{Authorized: true})
			case r.URL.Path == "/agent/v1/receipts":
				var rec c.ReceiptRequest
				must(t, json.NewDecoder(r.Body).Decode(&rec))
				receipts = append(receipts, rec)
				json.NewEncoder(w).Encode(c.ActionResponse{Status: "accepted"})
			case strings.HasPrefix(r.URL.Path, "/agent/v1/certificates/"):
				parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/agent/v1/certificates/"), "/")
				cid, e := uuid.Parse(parts[0])
				must(t, e)
				json.NewEncoder(w).Encode(bundles[cid])
			default:
				t.Fatalf("unexpected agent API request: %s", r.URL.Path)
			}
		})
		a.checkAdmin = func(string) bool { return true }
		a.roots = roots
		a.makeTarget = func(cfg config, b binding) target {
			tgt := cfg.target(b)
			m := new(fake)
			tgt.runner = m
			tgt.verifier = m
			return tgt
		}
		return a
	}

	hb := c.HeartbeatResponse{AgentMode: "managed"}
	caps := []string{"nginx"}

	// Generation 1 (greenfield initial) -> Generation 2 (renewal #1) -> restart -> Generation 3 (renewal #2).
	a := makeClient()
	cert1, lease1 := issueNext(2)
	must(t, a.execute(t.Context(), cfg, cfgPath, receiptsDir, hb, caps, lease1, cert1))

	cert2, lease2 := issueNext(3)
	must(t, a.execute(t.Context(), cfg, cfgPath, receiptsDir, hb, caps, lease2, cert2))

	// Simulate daemon restart with a brand-new client reading persisted generations.json.
	restarted := makeClient()
	cert3, lease3 := issueNext(4)
	must(t, restarted.execute(t.Context(), cfg, cfgPath, receiptsDir, hb, caps, lease3, cert3))

	if len(receipts) != 3 {
		t.Fatalf("expected 3 receipts, got %d", len(receipts))
	}
	for i, rec := range receipts {
		if rec.Status != "verified" || rec.DeploymentGeneration != int64(i+1) {
			t.Fatalf("receipt %d unexpected: %+v", i, rec)
		}
	}

	// Verify persisted watermark survives restart.
	gens, err := loadGenerations(receiptsDir)
	must(t, err)
	if gens[bindingID].AppliedGeneration != 3 {
		t.Fatalf("applied generation = %d, want 3", gens[bindingID].AppliedGeneration)
	}

	// Generation downgrade (gen 2 < 3) must be rejected after restart!
	downgrade := lease2
	downgrade.RunID = uuid.New()
	downgrade.LeaseID = uuid.New()
	if err := restarted.execute(t.Context(), cfg, cfgPath, receiptsDir, hb, caps, downgrade, cert2); err == nil {
		t.Fatal("expected generation downgrade (2 < 3) to be rejected")
	}

	// Generation downgrade to gen 1 must also be rejected!
	downgrade1 := lease1
	downgrade1.RunID = uuid.New()
	downgrade1.LeaseID = uuid.New()
	if err := restarted.execute(t.Context(), cfg, cfgPath, receiptsDir, hb, caps, downgrade1, cert1); err == nil {
		t.Fatal("expected generation downgrade (1 < 3) to be rejected")
	}

	// Authorization revision mismatch must STILL be strictly rejected even with higher generation!
	badRev := lease3
	badRev.RunID = uuid.New()
	badRev.LeaseID = uuid.New()
	badRev.DeploymentGeneration = 4
	badRev.AuthorizationRevision = 2
	if err := restarted.execute(t.Context(), cfg, cfgPath, receiptsDir, hb, caps, badRev, cert3); err == nil {
		t.Fatal("expected authorization_revision mismatch to be rejected")
	}
	last := receipts[len(receipts)-1]
	if last.RunID != badRev.RunID || last.Status != "failed" || last.FailedStage == nil || *last.FailedStage != "preflight" {
		t.Fatal("missing failed preflight receipt")
	}

	// Lease below configured minimum b.Generation in agent.yaml must also be rejected on fresh state.
	freshReceipts := filepath.Join(t.TempDir(), "receipts")
	must(t, directory(freshReceipts))
	highCfg := cfg
	bHigh := cfg.Bindings[bindingID]
	bHigh.Generation = 5
	highCfg.Bindings = map[uuid.UUID]binding{bindingID: bHigh}
	belowCfg := lease3
	belowCfg.RunID = uuid.New()
	belowCfg.DeploymentGeneration = 4
	if err := restarted.execute(t.Context(), highCfg, cfgPath, freshReceipts, hb, caps, belowCfg, cert3); err == nil {
		t.Fatal("expected lease below configured deployment_generation to be rejected")
	}
}

func TestSetupHeartbeatAndIdentityReuse(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	file := filepath.Join(dir, "code")
	must(t, save(file, []byte("spug_agt_test")))
	id := uuid.New()
	var public ed25519.PublicKey
	var calls []string
	status := 200
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	http.DefaultTransport = recorder(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path)
		raw, err := io.ReadAll(r.Body)
		must(t, err)
		if r.URL.Path == "/agent/v1/enroll" {
			var in c.EnrollRequest
			must(t, json.Unmarshal(raw, &in))
			public = in.Ed25519PublicKey
			w.WriteHeader(201)
			must(t, json.NewEncoder(w).Encode(c.EnrollResponse{AgentID: id, AgentMode: "managed"}))
			return
		}
		msg := signing.AgentRequest{Method: r.Method, RequestURI: r.RequestURI, AgentID: r.Header.Get("X-Agent-ID"), Timestamp: r.Header.Get("X-Timestamp"), Nonce: r.Header.Get("X-Nonce"), Body: raw}
		sig, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Signature"))
		must(t, err)
		if r.URL.Path != "/agent/v2/heartbeat" || msg.AgentID != id.String() || !signing.VerifyAgentRequest(public, msg, sig, time.Now(), signing.NewNonceGuard(1)) {
			t.Fatal("invalid heartbeat")
		}
		w.WriteHeader(status)
		must(t, json.NewEncoder(w).Encode(c.HeartbeatV2Response{HeartbeatResponse: c.HeartbeatResponse{AgentMode: "managed"}}))
	})
	args := []string{"--state-dir", dir, "--config", filepath.Join(dir, "agent.yaml"), "--api", "https://agent.test", "--name", "edge"}
	must(t, Run(t.Context(), append([]string{"setup", "--no-discover", "--token-file", file}, args...)))
	if !slices.Equal(calls, []string{"/agent/v1/enroll", "/agent/v2/heartbeat"}) {
		t.Fatal(calls)
	}
	must(t, Run(t.Context(), append([]string{"verify-identity"}, args...)))
	if len(calls) != 3 || calls[2] != "/agent/v2/heartbeat" {
		t.Fatal(calls)
	}
	for _, code := range []int{401, 503} {
		status = code
		var a client
		if err := a.verifyIdentity(t.Context(), dir, "https://agent.test", config{Mode: "managed"}); err != apiStatus(code) || a.AgentID != id {
			t.Fatal(code, err)
		}
	}
}

func TestInstallCodeErrors(t *testing.T) {
	for _, code := range []string{"INSTALL_CODE_USED", "INSTALL_CODE_EXPIRED", "INSTALL_CODE_REVOKED", "UNAUTHORIZED"} {
		a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(401)
			must(t, json.NewEncoder(w).Encode(c.APIError{ErrorCode: code, Hint: "Generate a new install command."}))
		})
		err := a.post(t.Context(), "enroll", c.EnrollRequest{Token: "spug_agt_test"}, new(c.EnrollResponse))
		if err == nil || !strings.Contains(err.Error(), code) || !strings.Contains(err.Error(), "Generate a new install command.") || strings.Contains(err.Error(), "spug_agt_test") {
			t.Fatal(err)
		}
	}
}
