package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/openspug/spug-agent/agent/helper"
	c "github.com/openspug/spug-agent/internal/protocol"
)

func (a client) rpc(ctx context.Context, method string, p helper.Params) (helper.Result, error) {
	if a.helperRPC != nil {
		return a.helperRPC(ctx, method, p)
	}
	return helper.Call(ctx, helper.DefaultSocket, method, p)
}

func inspectError(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "SOCKET_NOT_FOUND"
	case errors.Is(err, os.ErrPermission):
		return "SOCKET_PERMISSION_DENIED"
	case errors.Is(err, context.DeadlineExceeded):
		return "HELPER_TIMEOUT"
	}
	switch code := err.Error(); code {
	case "UNSAFE_LOCAL_CONFIGURATION", "INVALID_HELPER_RESPONSE", "RESPONSE_TOO_LARGE", "HELPER_FAILED":
		return code
	}
	return "HELPER_UNAVAILABLE"
}

func (a *client) inspect(ctx context.Context) {
	a.inventory = nil
	inv, err := a.rpc(ctx, "inspect_instances", helper.Params{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "spug-agent-helper inspect_instances failed (%s)\n", inspectError(err))
		return
	}
	// Only blame the helper's DNS policy if the host can resolve the same name.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for kind, probe := range inv.ProbeErrors {
		if probe.Code != "CONFIG_TEST_UPSTREAM_HOST_NOT_FOUND" || probe.ErrorTarget == "" ||
			!c.ValidDiagnosticLocation(probe.ErrorFile, probe.ErrorLine, probe.ErrorTarget) {
			continue
		}
		if hosts, err := net.DefaultResolver.LookupHost(ctx, probe.ErrorTarget); err == nil && len(hosts) > 0 {
			for i, d := range inv.Report.Diagnostics {
				if d.Code == probe.Code && d.ErrorTarget == probe.ErrorTarget {
					inv.Report.Diagnostics[i].Code = "CONFIG_TEST_DNS_BLOCKED"
				}
			}
			probe.Code = "CONFIG_TEST_DNS_BLOCKED"
			inv.ProbeErrors[kind] = probe
		}
	}
	a.inventory = &inv
	a.fallbackServices = nil
}

func inventoryReady(inv *helper.Result) bool {
	if inv == nil || len(inv.ProbeErrors) > 0 {
		return false
	}
	for _, service := range inv.Report.Services {
		if !slices.Contains(inv.Ready, service.Type) && !slices.Contains(inv.Inactive, service.Type) {
			return false
		}
	}
	return true
}

func (a *client) heartbeatV2(ctx context.Context, cfg config) (bool, error) {
	caps, detail := capabilityReport(cfg, a.inventory, a.fallbackServices...)
	in := c.HeartbeatV2Request{HeartbeatRequest: c.HeartbeatRequest{AgentVersion: version, Capabilities: caps}, AgentMode: cfg.Mode, CapabilitiesDetail: detail}
	for _, r := range a.drift {
		if r.Status != "repaired" || cfg.Mode == "managed" && !a.readonly {
			in.DriftReports = append(in.DriftReports, r)
		}
	}
	var hb c.HeartbeatV2Response
	if err := a.post(ctx, "v2/heartbeat", in, &hb); err != nil {
		return false, err
	}
	if hb.AgentMode != "managed" && hb.AgentMode != "readonly" {
		return false, invalidConfig
	}
	a.v2 = true
	a.drift = nil
	a.lastHeartbeat = hb.HeartbeatResponse
	a.nextHeartbeat = time.Now().Add(30 * time.Second)
	a.discoverEnabled = hb.DiscoverEnabled
	return hb.RescanRequested, nil
}

// Only a missing V2 heartbeat selects V1. A signature, authorization or
// transport failure must never result in a less restrictive protocol.
func (a *client) syncV2(ctx context.Context, cfg config, once bool) error {
	scanDue := once || !time.Now().Before(a.nextDiscovery)
	heartbeatDue := once || !time.Now().Before(a.nextHeartbeat) || a.readonly && cfg.Mode == "managed" && a.lastHeartbeat.AgentMode == "managed"
	if heartbeatDue {
		if !cfg.Discover {
			a.inventory = nil
			a.fallbackServices = nil
			if _, err := a.rpc(ctx, "inspect_instances", helper.Params{ProbeOnly: true}); err != nil {
				fmt.Fprintf(os.Stderr, "spug-agent-helper probe failed (%s)\n", inspectError(err))
			} else {
				a.inventory = &helper.Result{}
			}
		}
		scanDue = scanDue || !a.discoverEnabled
		rescan, err := a.heartbeatV2(ctx, cfg)
		if err == apiStatus(404) {
			a.v2 = false
			a.nextHeartbeat = time.Time{}
			return nil
		}
		if err != nil {
			return err
		}
		scanDue = scanDue || rescan
	}
	if !a.v2 {
		return nil
	}
	a.readonly = cfg.Mode != "managed" || a.lastHeartbeat.AgentMode != "managed"
	if !cfg.Discover || !a.discoverEnabled {
		a.nextDiscovery = time.Time{}
		return nil
	}
	// Recheck failing probes quietly. Only publish a new run on recovery.
	recovered := false
	if !scanDue && heartbeatDue && !inventoryReady(a.inventory) {
		a.inspect(ctx)
		recovered = inventoryReady(a.inventory)
	}
	if scanDue || recovered {
		a.nextDiscovery = time.Time{}
		start := c.DiscoveryV2Request{ScanID: uuid.NewString(), BatchID: "start", Status: "running", StartedAt: new(time.Now().UTC()),
			Services: []c.DiscoveredService{}, Sites: []c.DiscoveredSiteV2{}, Certificates: []c.DiscoveredCertificate{}, Diagnostics: []c.DiscoveryDiagnostic{}}
		var ack c.ActionResponse
		if err := a.post(ctx, "v2/discovery", start, &ack); err != nil {
			return err
		}
		if !recovered {
			a.inspect(ctx)
		}
		var report c.DiscoveryV2Request
		if a.inventory != nil {
			report = withHooks(a.inventory.Report, cfg)
		} else {
			report = scanSites(a.scanRoot, cfg).Report
			a.fallbackServices = report.Services
			if report.Status == "completed" {
				report.Status = "partial"
			}
			report.Diagnostics = append(report.Diagnostics, c.DiscoveryDiagnostic{Code: "HELPER_UNAVAILABLE", Count: 1})
		}
		if _, err := a.heartbeatV2(ctx, cfg); err != nil {
			return err
		}
		a.readonly = cfg.Mode != "managed" || a.lastHeartbeat.AgentMode != "managed"
		report.ScanID, report.StartedAt = start.ScanID, start.StartedAt
		if err := a.sendDiscovery(ctx, report); err != nil {
			a.nextDiscovery = time.Time{}
			return err
		}
		a.nextDiscovery = time.Now().Add(5 * time.Minute)
	}
	return nil
}

// The signature verifier caps bodies at 1 MiB. Publish services first and
// finish the scan only once every batch of this inventory has been accepted.
func (a client) sendDiscovery(ctx context.Context, report c.DiscoveryV2Request) error {
	batches := []c.DiscoveryV2Request{report}
	for i := 0; i < len(batches); {
		b := batches[i]
		b.BatchID = fmt.Sprintf("batch-%d", i)
		if i < len(batches)-1 {
			b.Status = "running"
			b.FinishedAt = nil
		}
		data, err := json.Marshal(b)
		if err != nil {
			return err
		}
		if len(data) > 1<<20 {
			left, right := b, b
			right.SkippedCount = 0
			right.Diagnostics = nil
			switch {
			case len(b.Services) > 1:
				n := len(b.Services) / 2
				left.Services, right.Services = b.Services[:n], b.Services[n:]
				left.Sites, left.Certificates = nil, nil
			case len(b.Sites) > 1:
				n := len(b.Sites) / 2
				left.Sites, right.Sites = b.Sites[:n], b.Sites[n:]
				left.Certificates, right.Services = nil, nil
			case len(b.Certificates) > 1:
				n := len(b.Certificates) / 2
				left.Certificates, right.Certificates = b.Certificates[:n], b.Certificates[n:]
				right.Services, right.Sites = nil, nil
			default:
				return errors.New("discovery item too large")
			}
			if len(batches) >= 255 {
				return errors.New("discovery exceeds batch limit")
			}
			batches[i] = left
			batches = slices.Insert(batches, i+1, right)
			continue
		}
		var ack c.ActionResponse
		if err = a.post(ctx, "v2/discovery", b, &ack); err != nil {
			return err
		}
		i++
	}
	return nil
}

type pollV2Result struct {
	c.PollV2Response
	rescanRequested bool
}

func (a *client) cycle(ctx context.Context, dir, path string, once bool) error {
	cfg, err := readConfig(path)
	if err != nil {
		return err
	}
	// Expiry must still run while the control plane is unreachable.
	if cfg.Mode == "managed" && a.isAdminPath(path) && !time.Now().Before(a.nextCleanup) {
		if err = cleanChallenges(dir, time.Now()); err != nil {
			return err
		}
		a.nextCleanup = time.Now().Add(time.Minute)
	}
	if err = a.syncV2(ctx, cfg, once); err != nil {
		return err
	}
	if !a.v2 {
		return a.cycleV1(ctx, cfg, dir, path, once)
	}
	receipts := filepath.Join(dir, "receipts")
	if err = directory(receipts); err != nil {
		return err
	}
	if !a.readonly {
		if err = a.replay(ctx, receipts); err != nil {
			return err
		}
	}
	if err = a.replayV2(ctx, receipts); err != nil {
		return err
	}
	var poll pollV2Result
	if err = a.post(ctx, "v2/tasks/poll", struct{}{}, &poll); err != nil {
		return err
	}
	var first error
	for _, task := range poll.Tasks {
		if err = a.executeV2(ctx, cfg, dir, path, task); err != nil {
			if _, limited := err.(throttled); limited {
				return err
			}
			if first == nil {
				first = err
			}
		}
	}
	if poll.rescanRequested && cfg.Discover {
		if !a.discoverEnabled {
			a.nextHeartbeat = time.Time{}
		}
		a.nextDiscovery = time.Time{}
		if first == nil {
			return a.syncV2(ctx, cfg, false)
		}
	}
	return first
}

func (a client) verifyTask(ctx context.Context, t c.AgentTaskV2) error {
	if !time.Now().Before(t.ExpiresAt) {
		return errors.New(c.ErrLeaseExpired)
	}
	var out c.LeaseVerifyResponse
	in := c.LeaseVerifyV2Request{TaskID: t.TaskID, Type: t.Type, BindingID: t.BindingID, LeaseID: t.LeaseID, AuthorizationRevision: t.AuthorizationRevision}
	if err := a.post(ctx, "v2/leases/verify", in, &out); err != nil {
		return err
	}
	if !out.Authorized || !time.Now().Before(t.ExpiresAt) {
		return errors.New(c.ErrLeaseExpired)
	}
	return nil
}

func (a *client) executeV2(ctx context.Context, cfg config, dir, path string, t c.AgentTaskV2) error {
	if t.TaskID == uuid.Nil || t.LeaseID == uuid.Nil || t.SiteID == uuid.Nil || t.BindingID == uuid.Nil || t.AuthorizationRevision <= 0 {
		return invalidConfig
	}
	write := !a.readonly && cfg.Mode == "managed" && a.lastHeartbeat.AgentMode == "managed"
	if !write && t.Type != "check_drift" && t.Type != "prepare_csr" {
		return errors.New("READONLY_MODE_DENIED")
	}
	verify := func() error {
		if err := a.verifyTask(ctx, t); err != nil {
			return err
		}
		latest, err := readConfig(path)
		if err != nil || !reflect.DeepEqual(cfg, latest) || write && !a.isAdminPath(path) {
			return invalidConfig
		}
		return nil
	}
	if err := verify(); err != nil {
		return err
	}
	receipts := filepath.Join(dir, "receipts")
	r := c.ReceiptV2Request{Type: t.Type, BindingID: t.BindingID, AuthorizationRevision: t.AuthorizationRevision, LeaseID: t.LeaseID, Status: "failed"}
	p := helper.Params{BindingID: t.BindingID, LocalVhostID: t.LocalVhostID}
	switch t.Type {
	case "prepare_binding":
		r.ErrorCode = "AGENT_PREPARATION_FAILED"
		if err := a.prepareBinding(ctx, cfg, t, &r); err == nil {
			r.Status, r.ErrorCode = "prepared", ""
		} else if errors.Is(err, mismatch) {
			r.ErrorCode = "BASELINE_MISMATCH"
		} else if errors.Is(err, invalidConfig) {
			r.ErrorCode = "UNSAFE_LOCAL_CONFIGURATION"
		} else if code := err.Error(); code != "" && len(code) <= 64 && strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789") == "" {
			r.ErrorCode = code
		}
	case "prepare_csr":
		if !write {
			r.ErrorCode = "READONLY_MODE_DENIED"
			break
		}
		r.ErrorCode = "CSR_PREPARATION_FAILED"
		if req, err := a.prepareTaskCSR(ctx, cfg, t); err == nil {
			if err = verify(); err != nil {
				return err
			}
			var ack c.ActionResponse
			err = a.post(ctx, "v2/csr", req, &ack)
			if err != apiStatus(400) {
				return err
			}
		} else if err.Error() == "READONLY_MODE_DENIED" || err.Error() == "LOCAL_BINDING_REQUIRED" {
			r.ErrorCode = err.Error()
		}
	case "http01_present":
		r.ErrorCode = "INVALID_CHALLENGE"
		if validChallenge(t.Token, t.KeyAuthorization) {
			r.ErrorCode = "HTTP01_ROUTE_FAILED"
			if _, err := a.rpc(ctx, "ensure_http01_route", p); err == nil {
				if err = verify(); err != nil {
					return err
				}
				r.ErrorCode = "HTTP01_WRITE_FAILED"
				if writeChallenge(dir, t.BindingID, t.Token, t.KeyAuthorization) == nil {
					r.Status, r.ErrorCode = "provisioned", ""
				}
			}
		}
	case "http01_cleanup":
		if err := removeChallenge(dir, t.BindingID, t.Token); err == nil {
			r.Status = "cleaned"
		} else {
			r.ErrorCode = "HTTP01_CLEANUP_FAILED"
		}
	case "check_drift":
		p.Repair = write
		result, err := a.rpc(ctx, "check_drift", p)
		if err == nil && (result.Status == "ok" || result.Status == "detected" || write && result.Status == "repaired") {
			r.Status = result.Status
		} else if write {
			r.ErrorCode = "DRIFT_REPAIR_FAILED"
		} else {
			r.ErrorCode = "DRIFT_CHECK_FAILED"
		}
		a.drift = append(a.drift, c.DriftReport{BindingID: t.BindingID, AuthorizationRevision: t.AuthorizationRevision, Status: r.Status})
	case "deploy":
		return a.deployV2(ctx, cfg, t, receipts, r, verify)
	default:
		return invalidConfig
	}
	file := filepath.Join(receipts, t.TaskID.String()+"."+t.LeaseID.String()+".v2")
	if err := saveJSON(file, r); err != nil {
		return err
	}
	return a.sendV2(ctx, file, r)
}

func (a client) sendV2(ctx context.Context, file string, r c.ReceiptV2Request) error {
	task, _, _ := strings.Cut(filepath.Base(file), ".")
	if _, err := uuid.Parse(task); err != nil {
		return invalidConfig
	}
	var ack c.ActionResponse
	if err := a.post(ctx, "v2/tasks/"+task+"/receipt", r, &ack); err != nil {
		if err == apiStatus(409) || err == apiStatus(400) || err == apiStatus(404) {
			return os.Rename(file, file+".stale")
		}
		return err
	}
	if ack.Status != "accepted" {
		return errors.New("receipt not acknowledged")
	}
	if r.Type == "deploy" {
		return os.Rename(file, file+".ack")
	}
	return os.Remove(file)
}

func (a client) replayV2(ctx context.Context, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".v2" {
			continue
		}
		file := filepath.Join(dir, e.Name())
		var r c.ReceiptV2Request
		if err = loadJSON(file, &r); err != nil {
			return err
		}
		if a.readonly && r.Status == "repaired" {
			continue
		}
		if err = a.sendV2(ctx, file, r); err != nil {
			return err
		}
	}
	return nil
}
