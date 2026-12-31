package helper

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"

	"github.com/google/uuid"
	"github.com/openspug/spug-agent/agent/discovery"
	c "github.com/openspug/spug-agent/internal/protocol"
	"gopkg.in/yaml.v3"
)

// Only these local, fixed errors are exposed by the RPC layer.
type failure string

func (e failure) Error() string { return string(e) }

const (
	denied  failure = "READONLY_MODE_DENIED"
	invalid failure = "INVALID_PARAMETERS"
	unsafe  failure = "UNSAFE_LOCAL_CONFIGURATION"
	stale   failure = "VHOST_CHANGED"
)

type service struct {
	root         string
	uid, gid     int
	run          func(string, ...string) ([]byte, error)
	signalMaster func(discovery.Instance, syscall.Signal) (bool, error)
}

type config struct {
	Mode     string                  `yaml:"agent_mode"`
	Discover bool                    `yaml:"discover_unmanaged_enabled"`
	Bindings map[uuid.UUID]yaml.Node `yaml:"bindings"`
	Hooks    map[string]struct {
		Check  string `yaml:"check"`
		Reload string `yaml:"reload"`
	} `yaml:"hooks"`
}

type manualBinding struct {
	Domain     string `yaml:"domain"`
	ServerName string `yaml:"server_name"`
	Target     string `yaml:"target_type"`
	Hook       string `yaml:"hook"`
}

// Manual bindings predate local vhost IDs. Never guess which instance to
// reload when several instances implement the locally configured target.
func (b manualBinding) instance(inv discovery.Inventory) string {
	var instances []string
	for id, i := range inv.Instances {
		if i.Type == b.Target {
			instances = append(instances, id)
		}
	}
	if len(instances) == 1 {
		return instances[0]
	}
	var match string
	for _, v := range inv.Vhosts {
		if v.Site.TargetType != b.Target || !slices.Contains(v.Site.Domains, b.Domain) && !slices.Contains(v.Site.Domains, b.ServerName) {
			continue
		}
		if match != "" && match != v.Site.InstanceID {
			return ""
		}
		match = v.Site.InstanceID
	}
	return match
}

// AdminPath verifies the complete ownership chain, including the last file.
func AdminPath(path string) bool { return admin(path, "/", 0) }

func admin(path, base string, uid int) bool {
	rel, err := filepath.Rel(base, path)
	if err != nil || !filepath.IsLocal(rel) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	for {
		fi, err := os.Lstat(path)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&0022 != 0 || int(fi.Sys().(*syscall.Stat_t).Uid) != uid {
			return false
		}
		if path == base {
			return true
		}
		path = filepath.Dir(path)
	}
}

func (s *service) trusted(path string) bool {
	return admin(path, s.root, os.Geteuid()) || discovery.TrustedPanelPath(path, s.root, os.Geteuid())
}

func readRegular(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, unsafe
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) > max {
		return nil, unsafe
	}
	return raw, nil
}

func (s *service) config() (config, error) {
	path := filepath.Join(s.root, "etc/spug/agent.yaml")
	if !s.trusted(path) {
		return config{}, unsafe
	}
	raw, err := readRegular(path, 1<<20)
	if err != nil {
		return config{}, unsafe
	}
	cfg := config{Mode: "readonly"}
	d := yaml.NewDecoder(bytes.NewReader(raw))
	d.KnownFields(true)
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF || cfg.Mode != "readonly" && cfg.Mode != "managed" {
		return config{}, unsafe
	}
	return cfg, nil
}

var localID = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,255}$`)
var hookName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func inspectInstances(inv discovery.Inventory) Result {
	out := Result{Report: inv.Report, ProbeErrors: inv.ProbeErrors}
	running := map[string]bool{}
	for _, i := range inv.Instances {
		running[i.Type] = running[i.Type] || i.MasterPID > 0 || i.Ready
		if i.Ready && !slices.Contains(out.Ready, i.Type) {
			out.Ready = append(out.Ready, i.Type)
		}
	}
	for kind, active := range running {
		if !active {
			out.Inactive = append(out.Inactive, kind)
		}
	}
	slices.Sort(out.Inactive)
	slices.Sort(out.Ready)
	return out
}

func (s *service) dispatch(method string, p Params) (Result, error) {
	var out Result
	cfg, err := s.config()
	if err != nil {
		return out, err
	}
	switch method {
	case "inspect_instances", "inspect_vhost", "test_config":
	case "check_drift":
		if p.Repair && cfg.Mode != "managed" {
			return out, denied
		}
	case "init_site_dir", "import_baseline", "ensure_http01_route", "apply_tls_snippet", "reload_instance", "restore_snapshot":
		if cfg.Mode != "managed" {
			return out, denied
		}
	default:
		return out, failure("UNKNOWN_METHOD")
	}
	if method == "init_site_dir" {
		domain, err := c.NormalizeDomain(p.Domain)
		if err != nil || domain != p.Domain || p.BindingID == uuid.Nil || p.SiteID == uuid.Nil || p.AuthorizationRevision <= 0 ||
			p != (Params{Domain: domain, BindingID: p.BindingID, SiteID: p.SiteID, AuthorizationRevision: p.AuthorizationRevision}) {
			return out, invalid
		}
		return out, s.initSiteDir(domain)
	}
	if p.Domain != "" {
		return out, invalid
	}
	for _, id := range []string{p.LocalVhostID, p.InstanceID, p.ConfigDigest, p.SnapshotID, p.TargetType, p.Hook, p.RecoveryMode} {
		if id != "" && !localID.MatchString(id) {
			return out, invalid
		}
	}
	if p.AuthorizationRevision < 0 || p.Repair && method != "check_drift" || p.Reload && method != "restore_snapshot" || p.ProbeOnly && method != "inspect_instances" {
		return out, invalid
	}
	if p.ProbeOnly {
		return out, nil
	}
	reload := method == "reload_instance"
	command := reload || method == "test_config"
	var manual manualBinding
	if command && p.BindingID != uuid.Nil && p.LocalVhostID == "" {
		node, ok := cfg.Bindings[p.BindingID]
		if !ok || node.Decode(&manual) != nil || manual.Target != p.TargetType || p.InstanceID != "" || p.Hook != "" {
			return out, invalid
		}
		if domain, err := c.NormalizeDomain(manual.Domain); err != nil || domain != manual.Domain || (manual.Target == "files_hook") != (manual.Hook != "") {
			return out, unsafe
		}
		p.Hook = manual.Hook
	}
	if p.Hook != "" {
		h, ok := cfg.Hooks[p.Hook]
		if !ok || !hookName.MatchString(p.Hook) || !command || p.LocalVhostID != "" || p.InstanceID != "" || p.TargetType != "" && p.TargetType != "files_hook" {
			return out, invalid
		}
		if cfg.Mode != "managed" {
			return out, denied
		}
		err = s.action(discovery.Instance{Type: "files_hook", Config: h.Check, Binary: h.Reload}, reload, &out)
		return out, err
	}
	inv := discovery.Scan(s.root)
	if method == "inspect_instances" {
		return inspectInstances(inv), nil
	}

	v, found := inv.Vhosts[p.LocalVhostID]
	if found {
		if p.InstanceID != "" && p.InstanceID != v.Site.InstanceID || p.TargetType != "" && p.TargetType != v.Site.TargetType {
			return out, invalid
		}
		p.InstanceID = v.Site.InstanceID
	}
	if command && (p.LocalVhostID == "" || p.BindingID == uuid.Nil) {
		if manual.Target != "" {
			p.InstanceID = manual.instance(inv)
		}
		i, ok := inv.Instances[p.InstanceID]
		if !ok || p.LocalVhostID != "" && !found || p.TargetType != "" && p.TargetType != i.Type {
			return out, invalid
		}
		err = s.action(i, reload, &out)
		return out, err
	}
	if method == "inspect_vhost" {
		if !found || p.ConfigDigest != "" && p.ConfigDigest != v.Site.ConfigDigest {
			return out, stale
		}
		out.ConfigDigest, out.RecoveryMode = v.Site.ConfigDigest, v.Site.RecoveryMode
		if len(v.CertFiles) > 0 {
			pair, err := s.readPair(v.CertFiles, v.KeyFiles, v.Site.Domain)
			defer clear(pair.key)
			if err != nil {
				out.RecoveryMode = "unrecoverable"
			} else {
				out.Matched, out.Fingerprint, out.Serial, out.Expired = true, pair.fingerprint, pair.serial, pair.expired
			}
		}
		return out, nil
	}
	if p.BindingID == uuid.Nil || p.LocalVhostID == "" {
		return out, invalid
	}
	dir := filepath.Join(s.root, "etc/spug/managed", p.BindingID.String())
	b := binding{service: s, dir: dir, id: p.BindingID.String()}
	if method == "import_baseline" {
		if !found || p.SiteID == uuid.Nil || p.ConfigDigest == "" || p.ConfigDigest != v.Site.ConfigDigest || p.RecoveryMode != v.Site.RecoveryMode {
			return out, stale
		}
		if !slices.Contains([]string{"nginx", "apache"}, v.Site.TargetType) || !s.trusted(v.Path) || !s.trusted(filepath.Dir(dir)) {
			return out, unsafe
		}
		return b.prepare(v, p)
	}
	if !s.trusted(dir) || b.load() != nil || b.LocalVhostID != p.LocalVhostID ||
		p.SiteID != uuid.Nil && p.SiteID != b.SiteID || p.ConfigDigest != "" && p.ConfigDigest != b.ConfigDigest {
		return out, failure("BINDING_REQUIRED")
	}
	i, ok := inv.Instances[b.InstanceID]
	if !ok || !s.trusted(b.Path) {
		return out, stale
	}
	if method == "restore_snapshot" {
		err = b.restore(i, p.SnapshotID, p.Reload, &out)
		return out, err
	}
	if !found || v.Path != b.Path || v.Site.InstanceID != b.InstanceID || !slices.Contains(v.Site.Domains, b.Domain) {
		if method == "check_drift" && !p.Repair {
			out.Status = "detected"
			return out, nil
		}
		return out, stale
	}
	if command {
		err = s.action(i, reload, &out)
		return out, err
	}
	return b.update(method, p.Repair, v, i, inv.Vhosts)
}

func (s *service) managed() error {
	cfg, err := s.config()
	if err != nil || cfg.Mode != "managed" {
		return denied
	}
	return nil
}
