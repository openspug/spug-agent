package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/openspug/spug-agent/agent/helper"
	c "github.com/openspug/spug-agent/internal/protocol"
	signing "github.com/openspug/spug-agent/internal/protocol"
)

type identity struct {
	c.EnrollResponse
	API string `json:"api_url"`
}
type client struct {
	identity
	key                          ed25519.PrivateKey
	transport                    http.RoundTripper
	checkAdmin                   func(string) bool
	makeTarget                   func(config, binding) target
	roots                        *x509.CertPool
	lastHeartbeat                c.HeartbeatResponse
	nextHeartbeat, nextDiscovery time.Time
	readonly                     bool
	scanRoot                     string
	v2                           bool
	discoverEnabled              bool
	nextCleanup                  time.Time
	drift                        []c.DriftReport
	inventory                    *helper.Result
	fallbackServices             []c.DiscoveredService
	helperRPC                    func(context.Context, string, helper.Params) (helper.Result, error)
	siteRoot                     string
}

type generationWatermark struct {
	AuthorizationRevision int64 `json:"authorization_revision"`
	AppliedGeneration     int64 `json:"applied_generation"`
}

func (a client) isAdminPath(path string) bool {
	if a.checkAdmin != nil {
		return a.checkAdmin(path)
	}
	return adminPath(path)
}

func (a client) targetFor(cfg config, id uuid.UUID, b binding) target {
	if a.makeTarget != nil {
		return a.makeTarget(cfg, b)
	}
	target := cfg.target(b)
	if stat, err := os.Lstat(helper.DefaultSocket); a.inventory != nil || err == nil && stat.Mode()&os.ModeSocket != 0 {
		target.managed = &managedTarget{client: a, params: helper.Params{BindingID: id, TargetType: b.Target}}
	}
	return target
}

func generationsPath(receipts string) string {
	return filepath.Join(filepath.Dir(receipts), "generations.json")
}

func loadGenerations(receipts string) (map[uuid.UUID]generationWatermark, error) {
	out := map[uuid.UUID]generationWatermark{}
	err := loadJSON(generationsPath(receipts), &out)
	if os.IsNotExist(err) {
		return out, nil
	}
	return out, err
}

func saveGeneration(receipts string, bindingID uuid.UUID, authRev, gen int64) error {
	m, err := loadGenerations(receipts)
	if err != nil {
		return err
	}
	cur := m[bindingID]
	if gen > cur.AppliedGeneration || authRev != cur.AuthorizationRevision {
		if gen > cur.AppliedGeneration {
			cur.AppliedGeneration = gen
		}
		cur.AuthorizationRevision = authRev
		m[bindingID] = cur
		return saveJSON(generationsPath(receipts), m)
	}
	return nil
}

type apiStatus int

func (s apiStatus) Error() string { return fmt.Sprintf("agent API HTTP %d", s) }

type throttled struct{ after time.Duration }

func (e throttled) Error() string { return "agent API HTTP 429: rate limited" }

func retryAfter(value string, now time.Time) time.Duration {
	const bound = 5 * time.Minute
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return min(time.Duration(seconds)*time.Second, bound)
	}
	if at, err := http.ParseTime(value); err == nil {
		return min(max(at.Sub(now), 0), bound)
	}
	return 0
}

// Delay the next cycle rather than replaying a request that may carry a lease or a one-time token.
func cycleDelay(readonly bool, err error, consecutive int) time.Duration {
	delay := time.Second
	if limit, ok := err.(throttled); ok {
		delay = max(limit.after, 10*time.Second<<min(consecutive, 3))
	} else if err != nil {
		delay = 10 * time.Second
	} else if readonly {
		delay = 30 * time.Second
	}
	return delay + rand.N(delay/5)
}

type pollResult struct {
	c.PollResponse
	certificateID uuid.UUID
}

func (a client) post(ctx context.Context, method string, in, out any) error {
	return a.request(ctx, http.MethodPost, method, in, out)
}

func (a client) request(ctx context.Context, verb, method string, in, out any) error {
	u, err := url.Parse(a.API)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.ForceQuery || strings.Contains(a.API, "#") || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return errors.New("HTTPS API origin required")
	}
	var data []byte
	if in != nil {
		data, err = json.Marshal(in)
	}
	if err != nil {
		return err
	}
	path := "/agent/v1/" + method
	if strings.HasPrefix(method, "v2/") {
		path = "/agent/" + method
	}
	req, err := http.NewRequestWithContext(ctx, verb, strings.TrimSuffix(a.API, "/")+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if method != "enroll" {
		msg := signing.AgentRequest{Method: verb, RequestURI: req.URL.RequestURI(), AgentID: a.AgentID.String(), Timestamp: time.Now().UTC().Format(time.RFC3339), Nonce: uuid.NewString(), Body: data}
		sig, e := signing.SignAgentRequest(a.key, msg)
		if e != nil {
			return e
		}
		req.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(sig))
		req.Header.Set("X-Agent-ID", msg.AgentID)
		req.Header.Set("X-Timestamp", msg.Timestamp)
		req.Header.Set("X-Nonce", msg.Nonce)
	}
	hc := http.Client{Timeout: 40 * time.Second, Transport: a.transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return errors.New("agent API unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return throttled{retryAfter(resp.Header.Get("Retry-After"), time.Now())}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if method == "enroll" && resp.StatusCode == 401 {
			var failure c.APIError
			if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&failure) == nil {
				switch failure.ErrorCode {
				case "INSTALL_CODE_EXPIRED", "INSTALL_CODE_USED", "INSTALL_CODE_REVOKED", "UNAUTHORIZED":
					return fmt.Errorf("%w: %s: %s", apiStatus(401), failure.ErrorCode, failure.Hint)
				}
			}
		}
		return apiStatus(resp.StatusCode)
	}
	switch poll := out.(type) {
	case *pollResult:
		poll.certificateID, _ = uuid.Parse(resp.Header.Get("X-Certificate-ID"))
	case *pollV2Result:
		poll.rescanRequested = resp.Header.Get("X-Rescan-Requested") == "true"
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	dec.DisallowUnknownFields()
	if dec.Decode(out) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid agent response")
	}
	return nil
}

func hideInput(f *os.File) (func(), error) {
	stty := func(arg string) ([]byte, error) {
		cmd := exec.Command("/bin/stty", arg)
		cmd.Stdin = f
		return cmd.Output()
	}
	state, err := stty("-g")
	if err != nil {
		return nil, err
	}
	if _, err = stty("-echo"); err != nil {
		return nil, err
	}
	return func() { _, _ = stty(strings.TrimSpace(string(state))); fmt.Fprintln(os.Stderr) }, nil
}

func token(file string, prompt bool, stdin io.Reader) (string, error) {
	if (file != "") == prompt {
		return "", errors.New("choose --token-file or --token-prompt")
	}
	var data []byte
	var err error
	if prompt {
		if f, ok := stdin.(*os.File); ok {
			if info, e := f.Stat(); e == nil && info.Mode()&os.ModeCharDevice != 0 {
				fmt.Fprint(os.Stderr, "Enrollment token: ")
				restore, e := hideInput(f)
				if e != nil {
					return "", e
				}
				defer restore()
			}
		}
		line, more, e := bufio.NewReader(stdin).ReadLine()
		if more || e != nil || len(line) >= 4096 {
			return "", errors.New("invalid enrollment token")
		}
		data = line
	} else {
		data, err = readFile(file, true)
	}
	s := strings.TrimSpace(string(data))
	if err != nil || s == "" || len(s) >= 4096 || strings.ContainsAny(s, " \t\r\n") {
		return "", errors.New("expected a single token in a private file or stdin")
	}
	return s, nil
}

func (a *client) enroll(ctx context.Context, dir, name, secret string, caps []string) error {
	if name == "" || a.API == "" {
		return errors.New("missing --api or --name")
	}
	lock, err := lockDir(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	path := filepath.Join(dir, "identity.json")
	if _, err = os.Lstat(path); !os.IsNotExist(err) {
		return errors.New("already enrolled")
	}
	pub, key, err := signing.GenerateAgentKey()
	if err != nil {
		return err
	}
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	if err = save(filepath.Join(dir, "agent.key"), key); err != nil {
		return err
	}
	a.key = key
	requested := a.AgentMode
	req := c.EnrollRequest{AgentMode: requested, Token: secret, Name: name, Hostname: host, OSArch: runtime.GOOS + "/" + runtime.GOARCH, AgentVersion: version, Ed25519PublicKey: pub, Capabilities: caps}
	if err = a.post(ctx, "enroll", req, &a.EnrollResponse); err != nil {
		return err
	}
	if a.AgentID == uuid.Nil || (a.AgentMode != "readonly" && (a.AgentMode != "managed" || requested != "managed")) {
		return errors.New("invalid enrollment")
	}
	local := a.identity
	if requested != "" {
		local.AgentMode = requested
	}
	return saveJSON(path, local)
}

func (a client) heartbeat(ctx context.Context, caps []string) (c.HeartbeatResponse, error) {
	var hb c.HeartbeatResponse
	err := a.post(ctx, "heartbeat", c.HeartbeatRequest{AgentVersion: version, Capabilities: caps}, &hb)
	return hb, err
}

// Retain acknowledged receipts for duplicate leases, even across restarts.
func (a client) send(ctx context.Context, path string, r c.ReceiptRequest) error {
	var ack c.ActionResponse
	if err := a.post(ctx, "receipts", r, &ack); err != nil {
		return err
	}
	if ack.Status != "accepted" && ack.Status != "ok" {
		return errors.New("receipt not acknowledged")
	}
	return save(path+".ack", []byte("accepted"))
}

func (a client) replay(ctx context.Context, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if _, err = os.Lstat(path + ".ack"); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		var r c.ReceiptRequest
		if err = loadJSON(path, &r); err != nil {
			return err
		}
		if err = a.send(ctx, path, r); err != nil {
			switch err {
			case apiStatus(400), apiStatus(404), apiStatus(409):
				if r.Status == "failed" && r.CommitStatus == "pending" && r.FailedStage != nil && *r.FailedStage == "preflight" {
					if err = os.Remove(path); err != nil {
						return err
					}
					if err = syncDir(dir); err != nil {
						return err
					}
					continue
				}
				if _, e := os.Lstat(path + ".stale"); !os.IsNotExist(e) {
					return errors.New("stale evidence already exists")
				}
				if err = os.Rename(path, path+".stale"); err != nil {
					return err
				}
				if err = syncDir(dir); err != nil {
					return err
				}
			default:
				return err
			}
		}
	}
	return nil
}

func (a *client) cycleV1(ctx context.Context, cfg config, dir, path string, once bool) error {
	var err error
	caps := capabilities(cfg)
	if once || !time.Now().Before(a.nextHeartbeat) || a.readonly && cfg.Mode == "managed" {
		hb, err := a.heartbeat(ctx, caps)
		if err != nil {
			return err
		}
		if hb != a.lastHeartbeat {
			a.nextDiscovery = time.Time{}
		}
		a.lastHeartbeat = hb
		a.nextHeartbeat = time.Now().Add(30 * time.Second)
	}
	hb := a.lastHeartbeat
	a.readonly = cfg.Mode == "readonly" || hb.AgentMode == "readonly"
	if !cfg.Discover {
		a.nextDiscovery = time.Time{}
	} else if once || !time.Now().Before(a.nextDiscovery) {
		var result c.ActionResponse
		if err = a.post(ctx, "discovery", c.DiscoveryRequest{Sites: scanSites(a.scanRoot, cfg).Sites}, &result); err != nil {
			return err
		}
		a.nextDiscovery = time.Now().Add(5 * time.Minute)
	}
	if a.readonly {
		return nil
	}
	receipts := filepath.Join(dir, "receipts")
	if err = directory(receipts); err != nil {
		return err
	}
	if err = a.replay(ctx, receipts); err != nil {
		return err
	}
	wait := 25
	if once {
		wait = 0
	}
	var poll pollResult
	if err = a.post(ctx, "poll", c.PollRequest{WaitSeconds: &wait}, &poll); err != nil {
		return err
	}
	// Do not let an unrelated CSR failure strand a claimed deployment.
	if poll.Lease != nil {
		if err = a.execute(ctx, cfg, path, receipts, hb, caps, *poll.Lease, poll.certificateID); err != nil {
			return err
		}
	}
	var first error
	for _, task := range poll.CSRTasks {
		b, ok := cfg.Bindings[task.BindingID]
		if !ok {
			continue
		}
		if !a.isAdminPath(path) || hb.AgentMode != "managed" || os.Geteuid() == 0 {
			return invalidConfig
		}
		if err = a.submitCSR(ctx, b, task); err != nil {
			if _, limited := err.(throttled); limited {
				return err
			}
			if first == nil {
				first = err
			}
		}
	}
	return first
}

func (a client) execute(ctx context.Context, cfg config, path, receipts string, hb c.HeartbeatResponse, caps []string, l c.DeploymentLease, certID uuid.UUID) error {
	if l.RunID == uuid.Nil || l.LeaseID == uuid.Nil || l.DeploymentJobID == uuid.Nil || l.BindingID == uuid.Nil || l.AttemptNo < 1 {
		return errors.New("invalid lease")
	}
	file := filepath.Join(receipts, l.RunID.String()+".json")
	if _, err := os.Lstat(file + ".stale"); !os.IsNotExist(err) {
		return errors.New("stale receipt requires reconciliation")
	}
	var r c.ReceiptRequest
	if err := loadJSON(file, &r); err == nil {
		return a.send(ctx, file, r)
	} else if !os.IsNotExist(err) {
		return err
	}
	if !time.Now().Before(l.LeaseExpiresAt) {
		fmt.Fprintln(os.Stderr, "agent preflight failed:", c.ErrLeaseExpired)
		return nil
	}
	reject := func(code string) error {
		receipt := failure(l, "preflight", code)
		fmt.Fprintln(os.Stderr, "agent preflight failed:", code)
		if err := saveJSON(file, receipt); err != nil {
			return err
		}
		if err := a.send(ctx, file, receipt); err != nil {
			return err
		}
		return invalidConfig
	}
	b, bound := cfg.Bindings[l.BindingID]
	gens, err := loadGenerations(receipts)
	if err != nil {
		return reject("GENERATION_READ_FAILED")
	}
	expectedMinGen := b.Generation
	if st, ok := gens[l.BindingID]; ok {
		expectedMinGen = max(expectedMinGen, st.AppliedGeneration)
		b.AllowGreenfield = false
	}
	if !a.isAdminPath(path) || !bound || cfg.Mode != "managed" || hb.AgentMode != "managed" || l.AuthorizationRevision != b.Revision || l.DeploymentGeneration < expectedMinGen || !c.SupportsTarget(version, b.Target, caps) {
		if bound && (l.AuthorizationRevision != b.Revision || l.DeploymentGeneration < expectedMinGen) {
			return reject(c.ErrStaleDeploymentContext)
		}
		return reject("LOCAL_PREFLIGHT_FAILED")
	}
	var requestErr error
	approved := func() bool {
		latest, e := a.heartbeat(ctx, caps)
		requestErr = e
		current, ce := readConfig(path)
		if !a.isAdminPath(path) || e != nil || ce != nil || latest != hb || !reflect.DeepEqual(cfg, current) {
			return false
		}
		var authorized bool
		authorized, requestErr = a.verifyLease(ctx, l)
		return authorized
	}
	// A crash after the switch must never cause a second reload. Replace this
	// conservative marker atomically with the final evidence before transmission.
	checkpoint := func(stage string) error { return saveJSON(file, failure(l, stage, "INTERRUPTED_VERIFY_MANUALLY")) }
	t := a.targetFor(cfg, l.BindingID, b)
	t.download = func() ([]byte, error) {
		data, err := a.download(ctx, certID, l)
		requestErr = err
		return data, err
	}
	r = t.deploy(ctx, l, a.roots, approved, checkpoint)
	if r.Status == "failed" && r.ErrorCode != nil {
		fmt.Fprintln(os.Stderr, "agent deployment failed:", *r.ErrorCode)
	}
	_, limited := requestErr.(throttled)
	if limited {
		r.ErrorCode = new("AGENT_RATE_LIMITED")
	}
	if r.Status == "verified" || r.Status == "awaiting_external_verify" {
		if err := saveGeneration(receipts, l.BindingID, l.AuthorizationRevision, l.DeploymentGeneration); err != nil {
			return err
		}
	}
	if err := saveJSON(file, r); err != nil {
		return err
	}
	if limited {
		return requestErr
	}
	return a.send(ctx, file, r)
}

func (a client) verifyLease(ctx context.Context, l c.DeploymentLease) (bool, error) {
	var resp c.LeaseVerifyResponse
	req := c.LeaseVerifyRequest{RunID: l.RunID, LeaseID: l.LeaseID, AttemptNo: l.AttemptNo, AuthorizationRevision: l.AuthorizationRevision, DeploymentGeneration: l.DeploymentGeneration}
	err := a.post(ctx, "verify-lease", req, &resp)
	return err == nil && resp.Authorized, err
}

func (a *client) loadIdentity(dir string) error {
	var err error
	if err = loadJSON(filepath.Join(dir, "identity.json"), &a.identity); err != nil {
		return err
	}
	a.key, err = readFile(filepath.Join(dir, "agent.key"), true)
	if err != nil || len(a.key) != ed25519.PrivateKeySize || a.AgentID == uuid.Nil {
		return errors.New("invalid agent identity")
	}
	return nil
}

func (a *client) run(ctx context.Context, dir, path string, once bool) error {
	lock, err := lockDir(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = a.loadIdentity(dir); err != nil {
		return err
	}
	cfg, err := readConfig(path)
	if err != nil {
		return err
	}
	if a.AgentMode != cfg.Mode {
		a.AgentMode = cfg.Mode
		if err = saveJSON(filepath.Join(dir, "identity.json"), a.identity); err != nil {
			return err
		}
	}
	consecutive := 0
	for {
		err = a.cycle(ctx, dir, path, once)
		if once {
			return err
		}
		delay := cycleDelay(a.readonly && !a.v2, err, consecutive)
		if _, limited := err.(throttled); limited {
			consecutive++
		} else {
			consecutive = 0
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "agent cycle failed (%T), retrying\n", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}
