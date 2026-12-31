package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openspug/spug-agent/agent/helper"
	c "github.com/openspug/spug-agent/internal/protocol"
	signing "github.com/openspug/spug-agent/internal/protocol"
)

func TestV2Setup(t *testing.T) {
	for _, mode := range []string{"managed", "readonly"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			must(t, os.Chmod(dir, 0700))
			path := filepath.Join(dir, "agent.yaml")
			cfg, err := setupConfig(path, true, mode, true, true, true)
			must(t, err)
			if cfg.Mode != mode || !cfg.Discover {
				t.Fatal(cfg)
			}
			other, err := setupConfig(path, true, "managed", false, false, false)
			must(t, err)
			if other.Mode != mode || !other.Discover {
				t.Fatal("implicit change", other)
			}
			a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				var enroll c.EnrollRequest
				must(t, json.NewDecoder(r.Body).Decode(&enroll))
				if r.URL.Path != "/agent/v1/enroll" || enroll.AgentMode != mode || enroll.AgentVersion != "2.0.0" {
					t.Fatal(enroll.AgentMode)
				}
				json.NewEncoder(w).Encode(c.EnrollResponse{AgentID: uuid.New(), AgentMode: mode})
			})
			a.AgentMode = mode
			must(t, a.enroll(t.Context(), dir, "edge", "one-time", capabilities(cfg)))
			var saved identity
			must(t, loadJSON(filepath.Join(dir, "identity.json"), &saved))
			if saved != a.identity {
				t.Fatal(saved)
			}
		})
	}
	d := capabilitiesDetail(config{Mode: "managed"}, true)
	if !d["http_01"].Ready || d["files_hook"].Ready || d["files_hook"].Reason != "NO_NAMED_HOOK" {
		t.Fatal(d)
	}
}

func TestV2SignedTasks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")
	mode := "managed"
	policy := func() { must(t, save(path, []byte("agent_mode: "+mode+"\ndiscover_unmanaged_enabled: true\n"))) }
	policy()
	op := uuid.New()
	task := c.AgentTaskV2{TaskID: op, OperationID: &op, SiteID: uuid.New(), BindingID: uuid.New(), LeaseID: uuid.New(), AuthorizationRevision: 3,
		LocalVhostID: "edge", Domain: host, SANs: []string{host}, TargetType: "nginx", ConfigDigest: "digest", RecoveryMode: "http_only", KeyAlgorithm: "ECDSA_P256",
		VerifyServerName: host, VerifyPort: 443, VerifyTopology: "direct_node", ExpiresAt: time.Now().Add(time.Minute), Type: "prepare_binding"}
	var a client
	var receipts []c.ReceiptV2Request
	var csrs []c.AgentCSRV2Request
	var beats []c.HeartbeatV2Request
	var scans, verified int
	var running string
	var repairs []bool
	rescan, authorized := false, true
	guard := signing.NewNonceGuard(100)
	a = testClient(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		must(t, err)
		sig, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Signature"))
		must(t, err)
		msg := signing.AgentRequest{Method: r.Method, RequestURI: r.URL.RequestURI(), AgentID: r.Header.Get("X-Agent-ID"), Timestamp: r.Header.Get("X-Timestamp"), Nonce: r.Header.Get("X-Nonce"), Body: raw}
		if !signing.VerifyAgentRequest(a.key.Public().(ed25519.PublicKey), msg, sig, time.Now(), guard) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
			t.Fatal("unsafe request")
		}
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case "/agent/v2/heartbeat":
			var in c.HeartbeatV2Request
			must(t, json.Unmarshal(raw, &in))
			if len(beats) > 0 && (in.AgentMode != mode || in.AgentVersion != "2.0.0" || !slices.Contains(in.Capabilities, "nginx") || in.CapabilitiesDetail["nginx"].AutoTakeoverReady != (mode == "managed") || slices.Contains(in.Capabilities, "http_01") != (mode == "managed")) {
				t.Fatal(in)
			}
			beats = append(beats, in)
			enc.Encode(c.HeartbeatV2Response{HeartbeatResponse: c.HeartbeatResponse{AgentMode: mode}, DiscoverEnabled: true, RescanRequested: rescan})
			return
		case "/agent/v2/discovery":
			var report c.DiscoveryV2Request
			must(t, json.Unmarshal(raw, &report))
			if report.Status == "running" {
				if report.BatchID != "start" || len(report.Sites) != 0 {
					t.Fatal(report)
				}
				running = report.ScanID
				break
			}
			if report.ScanID != running || report.SkippedCount != 2 || len(report.Services) != 1 || len(report.Diagnostics) != 1 || len(report.Certificates) != 1 || len(report.Sites) != 1 {
				t.Fatal(report)
			}
			scans++
		case "/agent/v2/tasks/poll":
			if string(raw) != "{}" {
				t.Fatal(string(raw))
			}
			enc.Encode(c.PollV2Response{Tasks: []c.AgentTaskV2{task}})
			return
		case "/agent/v2/leases/verify":
			var in c.LeaseVerifyV2Request
			must(t, json.Unmarshal(raw, &in))
			if in.TaskID != task.TaskID || in.LeaseID != task.LeaseID || in.AuthorizationRevision != 3 || in.BindingID != task.BindingID || in.Type != task.Type {
				t.Fatal(in)
			}
			verified++
			enc.Encode(c.LeaseVerifyResponse{Authorized: authorized})
			return
		case "/agent/v2/csr":
			var in c.AgentCSRV2Request
			must(t, json.Unmarshal(raw, &in))
			block, _ := pem.Decode([]byte(in.CSRPEM))
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			must(t, err)
			if csr.CheckSignature() != nil || in.PublicKeySHA256 != fmt.Sprintf("%x", sha256.Sum256(csr.RawSubjectPublicKeyInfo)) || (in.OperationID == nil) == (in.OrderID == nil) || in.LeaseID != task.LeaseID {
				t.Fatal("bad CSR")
			}
			csrs = append(csrs, in)
		case "/agent/v2/tasks/" + task.TaskID.String() + "/receipt":
			var in c.ReceiptV2Request
			must(t, json.Unmarshal(raw, &in))
			if in.LeaseID != task.LeaseID || in.Type != task.Type || in.BindingID != task.BindingID || in.AuthorizationRevision != 3 {
				t.Fatal(in)
			}
			receipts = append(receipts, in)
		default:
			t.Fatal(r.URL.Path)
		}
		enc.Encode(c.ActionResponse{Status: "accepted"})
	})
	a.checkAdmin = func(string) bool { return true }
	a.siteRoot = t.TempDir()
	a.helperRPC = func(_ context.Context, method string, p helper.Params) (helper.Result, error) {
		if method == "inspect_instances" {
			return helper.Result{Ready: []string{"nginx"}, Report: c.DiscoveryV2Request{
				ScanID: uuid.NewString(), Status: "partial", SkippedCount: 2, Diagnostics: []c.DiscoveryDiagnostic{{Code: "PARSE_ERROR", Count: 2}},
				Services: []c.DiscoveredService{{InstanceID: "ng", Type: "nginx"}}, Certificates: []c.DiscoveredCertificate{{Fingerprint: strings.Repeat("a", 64)}},
				Sites: []c.DiscoveredSiteV2{{DiscoveredSite: c.DiscoveredSite{Domain: host, LocalVhostID: "edge", TargetType: "nginx", HTTP01Eligible: new(true)}}},
			}}, nil
		}
		if verified == 0 || p.BindingID != task.BindingID || p.LocalVhostID != "edge" {
			t.Fatal("helper before lease", p)
		}
		switch method {
		case "import_baseline":
			must(t, directory(a.siteDir(p.SiteID)))
			return helper.Result{SnapshotID: "snapshot", ConfigDigest: p.ConfigDigest}, nil
		case "ensure_http01_route":
			return helper.Result{}, nil
		case "check_drift":
			repairs = append(repairs, p.Repair)
			if p.Repair {
				return helper.Result{Status: "repaired"}, nil
			}
			return helper.Result{Status: "detected"}, nil
		default:
			t.Fatal(method)
			return helper.Result{}, invalidConfig
		}
	}
	step := func() {
		t.Helper()
		verified = 0
		task.LeaseID = uuid.New()
		must(t, a.cycle(t.Context(), dir, path, false))
	}
	step()
	if len(receipts) != 1 || receipts[0].Status != "prepared" || receipts[0].SnapshotID != "snapshot" || receipts[0].BaselineFingerprint != "" || receipts[0].BaselineSerial != "" {
		t.Fatal(receipts)
	}
	task.Type = "prepare_csr"
	step()
	keyPath := filepath.Join(a.siteDir(task.SiteID), "pending", op.String(), "privkey.pem")
	key, err := readFile(keyPath, true)
	must(t, err)
	step()
	order := uuid.New()
	task.TaskID, task.OperationID, task.OrderID = order, nil, &order
	step()
	next, err := readFile(filepath.Join(a.siteDir(task.SiteID), "pending", order.String(), "privkey.pem"), true)
	must(t, err)
	same, err := readFile(keyPath, true)
	must(t, err)
	if len(csrs) != 3 || csrs[0].PublicKeySHA256 != csrs[1].PublicKeySHA256 || csrs[0].PublicKeySHA256 == csrs[2].PublicKeySHA256 || bytes.Equal(key, next) || !bytes.Equal(key, same) {
		t.Fatal("order isolation/replay")
	}
	task.Type, task.TaskID, task.Token, task.KeyAuthorization = "http01_present", uuid.New(), "example_1", "example_1.thumb-print"
	step()
	task.Type = "http01_cleanup"
	step()
	task.Type, task.TaskID = "check_drift", task.BindingID
	step()
	if scans != 1 {
		t.Fatal(scans)
	}
	rescan = true
	a.nextHeartbeat = time.Time{}
	step()
	if scans != 2 || len(beats) != 4 || len(beats[2].DriftReports) != 1 || beats[2].DriftReports[0].Status != "repaired" || len(beats[3].DriftReports) != 0 {
		t.Fatal(beats)
	}
	rescan = false
	mode = "readonly"
	policy()
	a.nextHeartbeat = time.Time{}
	step()
	if !slices.Equal(repairs, []bool{true, true, false}) || len(beats[4].DriftReports) != 0 {
		t.Fatal(repairs, beats)
	}
	for i, want := range []string{"prepared", "provisioned", "cleaned", "repaired", "repaired", "detected"} {
		if receipts[i].Status != want {
			t.Fatal(receipts)
		}
	}
	task.Type, task.TaskID = "prepare_csr", uuid.New()
	step()
	if last := receipts[len(receipts)-1]; last.ErrorCode != "READONLY_MODE_DENIED" || last.Status != "failed" {
		t.Fatal(last)
	}
	authorized = false
	if err = a.cycle(t.Context(), dir, path, false); err == nil || len(repairs) != 3 {
		t.Fatal("unauthorized action")
	}
}

func TestChallengeRoots(t *testing.T) {
	for _, state := range []string{defaultStateDir, defaultStateDir + "/./"} {
		root, parts := challengeRoot(state)
		if root != "/var/lib/spug-http01" || len(parts) != 0 || challengeBase(state) != root {
			t.Fatalf("unexpected production challenge root %q %v", root, parts)
		}
	}
	state := t.TempDir()
	root, parts := challengeRoot(state)
	if root != state || !slices.Equal(parts, []string{"http01"}) || challengeBase(state) != filepath.Join(state, "http01") {
		t.Fatalf("unexpected custom challenge root %q %v", root, parts)
	}
}

func TestChallengeLifecycle(t *testing.T) {
	dir, id := t.TempDir(), uuid.New()
	oldMask := syscall.Umask(0027)
	defer syscall.Umask(oldMask)
	for _, bad := range []string{"../x", "/temp", "x\x00y", ".", "x.y", "", "a+b", "ab="} {
		if writeChallenge(dir, id, bad, bad+".thumb") == nil || removeChallenge(dir, id, bad) == nil {
			t.Fatal(bad)
		}
	}
	results := make(chan error, 2)
	for _, name := range []string{"one", "two"} {
		go func() { results <- writeChallenge(dir, id, name, name+".thumb") }()
	}
	must(t, <-results)
	must(t, <-results)
	base := filepath.Join(dir, "http01")
	binding := filepath.Join(base, id.String())
	wellKnown := filepath.Join(binding, ".well-known")
	parent := filepath.Join(wellKnown, "acme-challenge")
	for path, want := range map[string]os.FileMode{
		base: 0755, binding: 0755, wellKnown: 0755, parent: 0755, filepath.Join(parent, "two"): 0644,
	} {
		info, err := os.Stat(path)
		must(t, err)
		if info.Mode().Perm() != want {
			t.Fatal(path, info.Mode())
		}
	}
	must(t, removeChallenge(dir, id, "one"))
	must(t, cleanChallenges(dir, time.Now().Add(14*time.Minute)))
	if b, err := os.ReadFile(filepath.Join(parent, "two")); err != nil || string(b) != "two.thumb" {
		t.Fatal(err)
	}
	must(t, cleanChallenges(dir, time.Now().Add(16*time.Minute)))
	if _, err := os.Stat(filepath.Join(parent, "two")); !os.IsNotExist(err) {
		t.Fatal("TTL")
	}
	outside := t.TempDir()
	link := filepath.Join(outside, "linked-state")
	must(t, os.Symlink(dir, link))
	if writeChallenge(link, id, "one", "one.thumb") == nil {
		t.Fatal("followed challenge root symlink")
	}
	must(t, os.Symlink(outside, filepath.Join(parent, "one")))
	if writeChallenge(dir, id, "one", "one.thumb") == nil || removeChallenge(dir, id, "one") == nil {
		t.Fatal("followed link")
	}
	other := uuid.New()
	must(t, os.Symlink(outside, filepath.Join(dir, "http01", other.String())))
	if writeChallenge(dir, other, "one", "one.thumb") == nil {
		t.Fatal("directory symlink")
	}
}

func TestDiscoveryBatches(t *testing.T) {
	now := time.Now()
	report := c.DiscoveryV2Request{ScanID: uuid.NewString(), Status: "partial", FinishedAt: &now, SkippedCount: 2,
		Services:     []c.DiscoveredService{{InstanceID: "ng", Type: "nginx"}},
		Diagnostics:  []c.DiscoveryDiagnostic{{Code: "PARSE_ERROR", Count: 2}},
		Certificates: []c.DiscoveredCertificate{{Fingerprint: strings.Repeat("a", 64)}}}
	for i := range 6500 {
		site := c.DiscoveredSite{Domain: fmt.Sprintf("web-%d.example.com", i), TargetType: "nginx", LocalVhostID: fmt.Sprintf("web-%d", i), ConfigDigest: strings.Repeat("b", 64)}
		report.Sites = append(report.Sites, c.DiscoveredSiteV2{DiscoveredSite: site, InstanceID: "ng"})
	}
	var batches, sites, services, certs, diagnostics, skipped int
	var finished bool
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		var part c.DiscoveryV2Request
		must(t, json.NewDecoder(r.Body).Decode(&part))
		if finished || r.ContentLength > 1<<20 || r.URL.Path != "/agent/v2/discovery" || part.ScanID != report.ScanID || part.BatchID != fmt.Sprintf("batch-%d", batches) {
			t.Fatal("invalid batch", part.BatchID, r.ContentLength)
		}
		finished = part.Status == report.Status && part.FinishedAt != nil
		if !finished && (part.Status != "running" || part.FinishedAt != nil) {
			t.Fatal(part.Status)
		}
		services += len(part.Services)
		if services != 1 {
			t.Fatal("expected service metadata before site data")
		}
		for _, site := range part.Sites {
			if site.LocalVhostID != report.Sites[sites].LocalVhostID {
				t.Fatal("out-of-order site")
			}
			sites++
		}
		batches++
		certs += len(part.Certificates)
		diagnostics += len(part.Diagnostics)
		skipped += part.SkippedCount
		json.NewEncoder(w).Encode(c.ActionResponse{Status: "accepted"})
	})
	must(t, a.sendDiscovery(t.Context(), report))
	if batches < 2 || !finished || sites != len(report.Sites) || certs != 1 || diagnostics != 1 || skipped != 2 {
		t.Fatal(batches, sites, certs, diagnostics, skipped)
	}
}

func TestHeartbeatNoDowngradeOnError(t *testing.T) {
	for _, status := range []int{401, 403, 500} {
		a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/agent/v2/heartbeat" {
				t.Fatal(r.URL.Path)
			}
			w.WriteHeader(status)
		})
		if err := a.syncV2(t.Context(), config{Mode: "managed"}, true); err != apiStatus(status) {
			t.Fatal(err)
		}
	}
}

func TestDiscoveryOptOutKeepsRenewalCapabilities(t *testing.T) {
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		var in c.HeartbeatV2Request
		must(t, json.NewDecoder(r.Body).Decode(&in))
		if r.URL.Path != "/agent/v2/heartbeat" || !slices.Contains(in.Capabilities, "http_01") || !in.CapabilitiesDetail["http_01"].Ready {
			t.Fatal(r.URL.Path, in)
		}
		json.NewEncoder(w).Encode(c.HeartbeatV2Response{HeartbeatResponse: c.HeartbeatResponse{AgentMode: "managed"}, DiscoverEnabled: true, RescanRequested: true})
	})
	a.helperRPC = func(_ context.Context, method string, p helper.Params) (helper.Result, error) {
		if method != "inspect_instances" || !p.ProbeOnly {
			t.Fatal("unexpected scan")
		}
		return helper.Result{}, nil
	}
	must(t, a.syncV2(t.Context(), config{Mode: "managed"}, true))
}

func TestV2RechecksFailedServicesAndReportsRescanImmediately(t *testing.T) {
	var checks, scans int
	var ready []bool
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case "/agent/v2/heartbeat":
			var in c.HeartbeatV2Request
			must(t, json.NewDecoder(r.Body).Decode(&in))
			ready = append(ready, in.CapabilitiesDetail["nginx"].Ready)
			mode := "managed"
			if len(ready) == 6 {
				mode = "readonly"
			}
			// The control plane keeps rescan_requested set until discovery arrives.
			enc.Encode(c.HeartbeatV2Response{HeartbeatResponse: c.HeartbeatResponse{AgentMode: mode}, DiscoverEnabled: true, RescanRequested: len(ready) >= 3})
		case "/agent/v2/discovery":
			scans++
			enc.Encode(c.ActionResponse{Status: "accepted"})
		default:
			t.Fatal(r.URL.Path)
		}
	})
	a.helperRPC = func(_ context.Context, method string, p helper.Params) (helper.Result, error) {
		checks++
		inv := helper.Result{Report: c.DiscoveryV2Request{ScanID: uuid.NewString(), Services: []c.DiscoveredService{{Type: "nginx"}}}}
		if checks == 2 {
			inv.Ready = []string{"nginx"}
		}
		return inv, nil
	}
	for range 3 {
		a.nextHeartbeat = time.Time{}
		must(t, a.syncV2(t.Context(), config{Mode: "managed", Discover: true}, false))
	}
	if checks != 3 || scans != 6 || !slices.Equal(ready, []bool{false, false, false, true, true, false}) || !a.readonly {
		t.Fatal(checks, scans, ready, a.readonly)
	}
}

func TestInactiveServiceDoesNotTriggerReinspection(t *testing.T) {
	inv := &helper.Result{Report: c.DiscoveryV2Request{Services: []c.DiscoveredService{{Type: "nginx"}, {Type: "postfix"}}}, Ready: []string{"nginx"}, Inactive: []string{"postfix"}}
	caps, details := capabilityReport(config{Mode: "managed"}, inv)
	d := details["postfix"]
	if !inventoryReady(inv) || !d.Detected || d.Ready || d.Reason != "SERVICE_INACTIVE" || slices.Contains(caps, "postfix") {
		t.Fatal(d, caps)
	}
	inv.ProbeErrors = map[string]helper.ProbeError{"nginx": {Code: "CONFIG_TEST_FAILED"}}
	if inventoryReady(inv) {
		t.Fatal("missed failing probe")
	}
}

func TestDiscoverySilentUntilProbeRecovery(t *testing.T) {
	var checks, beats int
	var reports []string
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case "/agent/v2/heartbeat":
			beats++
			enc.Encode(c.HeartbeatV2Response{HeartbeatResponse: c.HeartbeatResponse{AgentMode: "managed"}, DiscoverEnabled: true})
		case "/agent/v2/discovery":
			var in c.DiscoveryV2Request
			must(t, json.NewDecoder(r.Body).Decode(&in))
			reports = append(reports, in.Status)
			enc.Encode(c.ActionResponse{Status: "accepted"})
		default:
			t.Fatal(r.URL.Path)
		}
	})
	a.helperRPC = func(context.Context, string, helper.Params) (helper.Result, error) {
		checks++
		inv := helper.Result{Report: c.DiscoveryV2Request{Status: "partial", Services: []c.DiscoveredService{{Type: "nginx"}}}}
		if checks == 4 {
			inv.Ready, inv.Report.Status = []string{"nginx"}, "completed"
		}
		return inv, nil
	}
	for i := range 5 {
		a.nextHeartbeat = time.Time{}
		must(t, a.syncV2(t.Context(), config{Mode: "managed", Discover: true}, false))
		if i < 3 && len(reports) != 2 {
			t.Fatal("repeated unready discovery", reports)
		}
	}
	if checks != 4 || beats != 7 || !slices.Equal(reports, []string{"running", "partial", "running", "completed"}) {
		t.Fatal(checks, beats, reports)
	}
}

func TestPreflightReportsLocalIdentityAndProbeDiagnostics(t *testing.T) {
	dir, id := t.TempDir(), uuid.New()
	must(t, saveJSON(filepath.Join(dir, "identity.json"), c.EnrollResponse{AgentID: id}))
	cfg := config{Mode: "managed", Discover: true, Bindings: map[uuid.UUID]binding{uuid.New(): {Domain: host, Target: "nginx"}}}
	hostname, err := os.Hostname()
	must(t, err)
	a := client{}
	a.helperRPC = func(_ context.Context, method string, _ helper.Params) (helper.Result, error) {
		if method != "inspect_instances" {
			t.Fatal(method)
		}
		probe := helper.ProbeError{Code: "CONFIG_TEST_UPSTREAM_HOST_NOT_FOUND", ErrorFile: "proxy.conf", ErrorLine: 6, ErrorTarget: "localhost"}
		return helper.Result{ProbeErrors: map[string]helper.ProbeError{"nginx": probe}, Report: c.DiscoveryV2Request{
			Services: []c.DiscoveredService{{Type: "nginx"}}, Sites: []c.DiscoveredSiteV2{{}, {}}, Status: "partial", SkippedCount: 3,
			Diagnostics: []c.DiscoveryDiagnostic{
				{Code: probe.Code, Count: 1, ErrorFile: probe.ErrorFile, ErrorLine: probe.ErrorLine, ErrorTarget: probe.ErrorTarget},
				{Code: probe.Code, Count: 2, ErrorTarget: "other.invalid"},
			},
		}}, nil
	}
	view := a.preflight(t.Context(), dir, cfg, true)
	if !view.ConfigOK || !view.HelperOK || !view.Enrolled || view.AgentID != id || view.Hostname != hostname ||
		!view.DiscoverUnmanagedEnabled || view.BindingCount != 1 || view.LastDiscoveryStatus != "partial" ||
		view.LastDiscoverySkipped != 3 || view.DiscoveredSiteCount != 2 || len(view.LastDiscoveryDiagnostics) != 2 {
		t.Fatal(view)
	}
	d, diag := view.CapabilitiesDetail["nginx"], view.LastDiscoveryDiagnostics[0]
	if d.Ready || d.Reason != "CONFIG_TEST_DNS_BLOCKED" || d.ErrorFile != "proxy.conf" || d.ErrorLine != 6 || d.ErrorTarget != "localhost" ||
		diag.Code != d.Reason || diag.ErrorFile != d.ErrorFile || diag.ErrorLine != d.ErrorLine || diag.ErrorTarget != d.ErrorTarget ||
		view.LastDiscoveryDiagnostics[1].Code != "CONFIG_TEST_UPSTREAM_HOST_NOT_FOUND" {
		t.Fatal(view)
	}
	a.helperRPC = func(context.Context, string, helper.Params) (helper.Result, error) {
		return helper.Result{}, os.ErrNotExist
	}
	view = a.preflight(t.Context(), t.TempDir(), cfg, true)
	data, err := json.Marshal(view)
	must(t, err)
	if !view.ConfigOK || view.HelperOK || view.Enrolled || view.LastDiscoveryStatus != "failed" ||
		!slices.Contains(view.LastDiscoveryDiagnostics, c.DiscoveryDiagnostic{Code: "HELPER_UNAVAILABLE", Count: 1}) {
		t.Fatal(view)
	}
	var out map[string]any
	must(t, json.Unmarshal(data, &out))
	for _, key := range []string{"agent_id", "id", "last_heartbeat_at", "status"} {
		if _, present := out[key]; present {
			t.Fatal("unexpected control-plane field", key)
		}
	}
}

func TestHelperUnavailableWithDetectedNginx(t *testing.T) {
	root := t.TempDir()
	must(t, os.WriteFile(filepath.Join(root, "nginx.conf"), []byte("http { server { server_name edge.example.com; } }"), 0644))
	var beats, scans int
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case "/agent/v2/heartbeat":
			beats++
			var in c.HeartbeatV2Request
			must(t, json.NewDecoder(r.Body).Decode(&in))
			d := in.CapabilitiesDetail["nginx"]
			if beats > 1 && (!d.Detected || d.Ready || d.ConfigTestReady || d.ReloadReady || d.AutoTakeoverReady || d.Reason != "HELPER_UNAVAILABLE" || slices.Contains(in.Capabilities, "nginx")) {
				t.Fatal("incorrect helper failure report", in)
			}
			enc.Encode(c.HeartbeatV2Response{HeartbeatResponse: c.HeartbeatResponse{AgentMode: "managed"}, DiscoverEnabled: true})
		case "/agent/v2/discovery":
			scans++
			var report c.DiscoveryV2Request
			must(t, json.NewDecoder(r.Body).Decode(&report))
			if report.Status == "running" {
				enc.Encode(c.ActionResponse{Status: "accepted"})
				return
			}
			if report.Status != "partial" || len(report.Sites) != 1 || !slices.Contains(report.Diagnostics, c.DiscoveryDiagnostic{Code: "HELPER_UNAVAILABLE", Count: 1}) {
				t.Fatal(report)
			}
			enc.Encode(c.ActionResponse{Status: "accepted"})
		default:
			t.Fatal(r.URL.Path)
		}
	})
	a.scanRoot = root
	a.helperRPC = func(_ context.Context, _ string, _ helper.Params) (helper.Result, error) {
		return helper.Result{}, fmt.Errorf("socket failure: private data")
	}
	cfg := config{Mode: "managed", Discover: true}
	must(t, a.syncV2(t.Context(), cfg, true))
	a.nextHeartbeat = time.Time{}
	must(t, a.syncV2(t.Context(), cfg, false))
	if beats != 3 || scans != 2 || a.inventory != nil {
		t.Fatal(beats, scans, a.inventory)
	}
}

func TestInspectErrorDoesNotLogRawRPCData(t *testing.T) {
	for err, want := range map[error]string{
		fmt.Errorf("UNSAFE_LOCAL_CONFIGURATION"):               "UNSAFE_LOCAL_CONFIGURATION",
		fmt.Errorf("private path: %w", os.ErrNotExist):         "SOCKET_NOT_FOUND",
		fmt.Errorf("UNSAFE_LOCAL_CONFIGURATION\nprivate data"): "HELPER_UNAVAILABLE",
	} {
		if got := inspectError(err); got != want {
			t.Fatal(got)
		}
	}
}

func TestNginxCapabilityRequiresVerifiedInstance(t *testing.T) {
	cfg := config{Mode: "managed"}
	inv := helper.Result{Report: c.DiscoveryV2Request{Services: []c.DiscoveredService{}}}
	_, detail := capabilityReport(cfg, &inv)
	if detail["nginx"].Reason != "NOT_DETECTED" {
		t.Fatal(detail)
	}
	inv.Report.Services = []c.DiscoveredService{{Type: "nginx"}}
	caps, detail := capabilityReport(cfg, &inv)
	if slices.Contains(caps, "nginx") || detail["nginx"].AutoTakeoverReady || detail["nginx"].Reason != "CONFIG_TEST_OR_RELOAD_UNAVAILABLE" {
		t.Fatal(caps, detail)
	}
	inv.Ready = []string{"nginx"}
	for _, mode := range []string{"managed", "readonly"} {
		cfg.Mode = mode
		caps, detail := capabilityReport(cfg, &inv)
		if !slices.Contains(caps, "nginx") || !detail["nginx"].Ready || detail["nginx"].AutoTakeoverReady != (mode == "managed") {
			t.Fatal(mode, caps, detail)
		}
	}
	// A stopped standard install can fail its probe alongside a healthy Baota master.
	inv.Report.Services = []c.DiscoveredService{{Type: "nginx", InstallKind: "bt_panel"}, {Type: "nginx", InstallKind: "standard"}}
	inv.ProbeErrors = map[string]helper.ProbeError{"nginx": {Code: "CONFIG_TEST_FAILED", ErrorFile: "nginx.conf"}}
	caps, detail = capabilityReport(config{Mode: "managed"}, &inv)
	d := detail["nginx"]
	if !slices.Contains(caps, "nginx") || !d.Ready || !d.ConfigTestReady || !d.ReloadReady || !d.AutoTakeoverReady || d.Reason != "" || d.ErrorFile != "" {
		t.Fatal(caps, d)
	}
}

func TestManualWildcardCSR(t *testing.T) {
	id := uuid.New()
	task := c.AgentTaskV2{Type: "prepare_csr", OrderID: &id, TaskID: id, SiteID: uuid.New(), BindingID: uuid.New(), AuthorizationRevision: 1, Domain: "*.example.org", SANs: []string{"*.example.org"}, KeyAlgorithm: "ECDSA_P256"}
	a := client{siteRoot: t.TempDir(), lastHeartbeat: c.HeartbeatResponse{AgentMode: "managed"}}
	calls := 0
	a.helperRPC = func(_ context.Context, method string, p helper.Params) (helper.Result, error) {
		calls++
		if method != "init_site_dir" || p.Domain != task.Domain || p.BindingID != task.BindingID || p.SiteID != task.SiteID {
			t.Fatal(method, p)
		}
		return helper.Result{}, directory(filepath.Join(a.siteRoot, "_wildcard.example.org"))
	}
	if _, err := a.prepareTaskCSR(t.Context(), config{Mode: "readonly"}, task); err == nil || err.Error() != "READONLY_MODE_DENIED" || calls != 0 {
		t.Fatal(err, calls)
	}
	req, err := a.prepareTaskCSR(t.Context(), config{Mode: "managed"}, task)
	must(t, err)
	if calls != 1 || !strings.Contains(req.CSRPEM, "CERTIFICATE REQUEST") || strings.Contains(req.CSRPEM, "PRIVATE KEY") {
		t.Fatal("CSR boundary")
	}
	_, err = readFile(filepath.Join(a.siteRoot, "_wildcard.example.org/pending", id.String(), "privkey.pem"), true)
	must(t, err)
}

func TestPollTriggersScanBeforeNextHeartbeat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	must(t, save(path, []byte("agent_mode: managed\ndiscover_unmanaged_enabled: true\n")))
	var events []string
	a := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case "/agent/v2/tasks/poll":
			w.Header().Set("X-Rescan-Requested", "true")
			enc.Encode(c.PollV2Response{Tasks: []c.AgentTaskV2{}})
		case "/agent/v2/heartbeat":
			enc.Encode(c.HeartbeatV2Response{HeartbeatResponse: c.HeartbeatResponse{AgentMode: "managed"}, DiscoverEnabled: true})
		case "/agent/v2/discovery":
			var report c.DiscoveryV2Request
			must(t, json.NewDecoder(r.Body).Decode(&report))
			events = append(events, report.Status)
			enc.Encode(c.ActionResponse{Status: "accepted"})
		default:
			t.Fatal(r.URL.Path)
		}
	})
	a.v2, a.discoverEnabled = true, true
	a.lastHeartbeat.AgentMode = "managed"
	a.nextHeartbeat = time.Now().Add(time.Minute)
	a.nextDiscovery = a.nextHeartbeat
	a.helperRPC = func(_ context.Context, method string, _ helper.Params) (helper.Result, error) {
		events = append(events, method)
		return helper.Result{Report: c.DiscoveryV2Request{Status: "completed"}}, nil
	}
	must(t, a.cycle(t.Context(), t.TempDir(), path, false))
	if !slices.Equal(events, []string{"running", "inspect_instances", "completed"}) {
		t.Fatal(events)
	}
}
