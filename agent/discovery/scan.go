// Package discovery resolves local service configurations into public inventory.
// Only Report may be sent outside the host. Full paths, byte offsets and parsed
// directives are exclusively for the local privileged helper.
package discovery

import (
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	c "github.com/openspug/spug-agent/internal/protocol"
)

type Inventory struct {
	Report      c.DiscoveryV2Request
	ProbeErrors map[string]ProbeError `json:"-"`
	Instances   map[string]Instance   `json:"-"`
	Vhosts      map[string]Vhost      `json:"-"`
	Conflicts   []string
}

// ProbeError contains only public evidence from a failed config check.
type ProbeError struct {
	Code        string `json:"code"`
	ErrorFile   string `json:"error_file,omitempty"`
	ErrorLine   int    `json:"error_line,omitempty"`
	ErrorTarget string `json:"error_target,omitempty"`
}

type Instance struct {
	ID, Type, Binary, Config, Prefix, Unit, ReloadStrategy string
	MainPID, MasterPID                                     int
	Ready                                                  bool
	Listeners                                              []int
}

// Offsets are byte ranges [Start, End) in Path. [Open, Close) is the body.
type Vhost struct {
	Site                    c.DiscoveredSiteV2
	HTTPPeer                *Vhost
	Path                    string
	Start, Open, Close, End int
	FileDigest              [32]byte
	CertFiles, KeyFiles     []string
	Directives              []Directive
}

type Directive struct {
	Name, Path string
	Args       []string
	Start, End int
}

type scanner struct {
	Inventory
	root      string
	requested string
	fs        *os.Root
	skips     map[ProbeError]int
	failures  map[string]bool
	seen      map[string]bool
	certs     map[string]*x509.Certificate
	prints    map[string]bool
	conflicts map[string]string
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (s *scanner) skip(code, path string) {
	if path != "" {
		if s.failures[code+":"+path] {
			return
		}
		s.failures[code+":"+path] = true
	}
	s.skips[ProbeError{Code: code}]++
	s.Report.SkippedCount++
}

func (s *scanner) failedProbe(kind string, failure ProbeError) {
	// Keep the first failure for the capability and all locations in the report.
	if _, ok := s.ProbeErrors[kind]; !ok {
		s.ProbeErrors[kind] = failure
	}
	// Only an incomplete web probe invalidates a virtual host inventory.
	switch kind {
	case "nginx", "apache", "caddy":
		s.skips[failure]++
		s.Report.Status = "partial"
	}
}

func (s *scanner) absolute(path string) string {
	path = filepath.Clean(path)
	if path == s.root || strings.HasPrefix(path, s.root+"/") {
		return path
	}
	if s.requested != "" && strings.HasPrefix(path, s.requested+"/") {
		return filepath.Join(s.root, strings.TrimPrefix(path, s.requested))
	}
	return filepath.Join(s.root, path)
}

func (s *scanner) resolve(path string) (string, error) {
	path = filepath.Clean(path)
	real, err := filepath.EvalSymlinks(path)
	if err != nil && s.root != "/" {
		// Absolute links inside a fixture can name paths in the target image.
		if dest, e := os.Readlink(path); e == nil && filepath.IsAbs(dest) {
			real, err = filepath.EvalSymlinks(s.absolute(dest))
		}
	}
	if err != nil {
		return "", err
	}
	if path != real && (panelRoot(path, s.root) != "" || panelRoot(real, s.root) != "") {
		return "", fs.ErrPermission
	}
	rel, err := filepath.Rel(s.root, real)
	if err != nil || !filepath.IsLocal(rel) {
		return "", fs.ErrPermission
	}
	return real, nil
}

// Resolve links (including sites-enabled) before reading. os.Root keeps reads
// inside a scan image even if a symlink changes between resolution and open.
func (s *scanner) read(path string, limit int64) ([]byte, error) {
	real, err := s.resolve(path)
	if err != nil {
		return nil, err
	}
	rel, _ := filepath.Rel(s.root, real)
	f, err := s.fs.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0444 == 0 {
		return nil, fs.ErrPermission
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fs.ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(raw)) > limit {
		return nil, fs.ErrInvalid
	}
	return raw, err
}

func (s *scanner) configError(path string, err error) {
	code := "CONFIG_UNREADABLE"
	if errors.Is(err, fs.ErrPermission) {
		code = "CONFIG_PERMISSION_DENIED"
	}
	s.skip(code, path)
}

var locations = []string{
	"/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/caddy", "/etc/haproxy", "/etc/postfix", "/etc/dovecot",
	"/www/server/nginx/conf", "/www/server/apache/conf", "/www/server/panel/vhost/nginx", "/www/server/panel/vhost/apache", "/www/server/panel/vhost/cert",
	"/www/server/openresty/nginx/conf", "/usr/local/openresty/nginx/conf", "/usr/local/nginx/conf", "/opt/nginx/conf",
	"/opt/1panel/apps/openresty", "/opt/1panel/www/conf.d", "/opt/1panel/www/cert", "/opt/1panel/www/sites",
	"/etc/letsencrypt/live", "/etc/letsencrypt/archive", "/etc/letsencrypt/renewal", "/root/.acme.sh", "/etc/acme.sh",
	"/etc/ssl/spug",
}

func install(path string) string {
	switch {
	case strings.Contains(path, "/www/server/"):
		return "bt_panel"
	case strings.Contains(strings.ToLower(path), "/1panel/"):
		return "1panel"
	case strings.Contains(path, "/openresty/"):
		return "openresty"
	default:
		return "standard"
	}
}

func configType(path string) string {
	name := strings.ToLower(filepath.Base(path))
	switch {
	case name == "nginx.conf" || name == "nginx.cfg":
		return "nginx"
	case name == "httpd.conf" || name == "apache2.conf":
		return "apache"
	case name == "caddyfile":
		return "caddy"
	case name == "haproxy.cfg":
		return "haproxy"
	case name == "main.cf":
		return "postfix"
	case name == "dovecot.conf":
		return "dovecot"
	}
	return ""
}

func (s *scanner) collect() (configs, fragments, certificates []string) {
	roots := locations
	if s.root != "/" {
		roots = []string{s.root}
	}
	for _, root := range roots {
		if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				s.configError(path, err)
				return nil
			}
			name := strings.ToLower(d.Name())
			if name == "letsencrypt" || name == "certbot" || strings.HasPrefix(name, "certbot.") {
				s.tool("certbot")
			}
			if name == ".acme.sh" || name == "acme.sh" {
				s.tool("acme.sh")
			}
			if d.IsDir() {
				if name == "proc" && path == s.absolute("/proc") || name == "sites-available" || name == "mods-available" || name == "conf-available" || name == "node_modules" || name == ".git" {
					return fs.SkipDir
				}
				if strings.Contains(path, "/1panel/www/sites/") && (name == "index" || name == "log" || name == "data") {
					return fs.SkipDir
				}
				return nil
			}
			// These trees store certificates, never configuration sources.
			// In particular /etc/ssl/spug can be owned by the unprivileged agent.
			if strings.Contains(path, "/etc/ssl/spug/") || strings.Contains(path, "/panel/vhost/cert/") || strings.Contains(path, "/1panel/www/sites/") {
				if isCertificate(path) {
					certificates = append(certificates, path)
				}
				return nil
			}
			if strings.Contains(path, "/letsencrypt/renewal/") || strings.Contains(path, "/.acme.sh/") || strings.Contains(path, "/acme.sh/") {
				if strings.HasSuffix(name, ".conf") {
					domain := strings.TrimSuffix(name, ".conf")
					if domain, err := c.NormalizeDomain(domain); err == nil {
						s.conflicts[domain] = conflict(path)
					}
					return nil
				}
			}
			switch {
			case configType(path) != "":
				configs = append(configs, path)
			case isCertificate(path):
				certificates = append(certificates, path)
			case strings.HasSuffix(name, ".conf") || strings.Contains(path, "/sites-enabled/"):
				fragments = append(fragments, path)
			}
			return nil
		})
		if err != nil {
			s.configError(root, err)
		}
	}
	return
}

func (s *scanner) fallback(path string) {
	real, err := s.resolve(path)
	if err != nil {
		s.configError(path, err)
		return
	}
	if s.seen[real] {
		return
	}
	if s.root == "/" && (!s.trusted(real) || !s.trusted(filepath.Dir(path))) {
		s.skip("UNTRUSTED_CONFIG", path)
		return
	}
	kind := configType(real)
	if kind == "" {
		switch {
		case strings.Contains(path, "/apache") || strings.Contains(path, "/httpd"):
			kind = "apache"
		case strings.Contains(path, "/dovecot/"):
			kind = "dovecot"
		case strings.Contains(path, "/postfix/") || strings.Contains(path, "/haproxy/") || strings.Contains(path, "/caddy/"):
			return
		default:
			raw, e := s.read(real, 4<<20)
			if e != nil {
				s.configError(path, e)
				return
			}
			switch {
			case strings.Contains(strings.ToLower(string(raw)), "<virtualhost"):
				kind = "apache"
			case strings.Contains(string(raw), "server") || strings.Contains(path, "nginx") || strings.Contains(path, "openresty") || strings.Contains(path, "/sites-enabled/"):
				kind = "nginx"
			default:
				return
			}
		}
		// A panel may expose a vhost directory even if its main config is
		// unreadable, or refer to it via a container mount.
		for _, svc := range s.Report.Services {
			if svc.Type == kind && svc.InstallKind == install(path) {
				inst := s.Instances[svc.InstanceID]
				s.parse(inst, real)
				return
			}
		}
	}
	s.instance(Instance{Type: kind, Config: real})
}

// Scan uses the live Linux service inventory for root == "". A supplied root
// is a filesystem image, never a source of executables.
func Scan(root string) Inventory {
	start := time.Now().UTC()
	s := scanner{
		Inventory: Inventory{
			Report:    c.DiscoveryV2Request{ScanID: uuid.NewString(), Status: "completed", StartedAt: &start, Services: []c.DiscoveredService{}, Sites: []c.DiscoveredSiteV2{}, Certificates: []c.DiscoveredCertificate{}, Diagnostics: []c.DiscoveryDiagnostic{}},
			Instances: map[string]Instance{}, Vhosts: map[string]Vhost{}, Conflicts: []string{}, ProbeErrors: map[string]ProbeError{},
		},
		skips: map[ProbeError]int{}, failures: map[string]bool{}, seen: map[string]bool{}, certs: map[string]*x509.Certificate{}, prints: map[string]bool{}, conflicts: map[string]string{},
	}
	s.root = "/"
	var err error
	if root != "" {
		s.root, err = filepath.Abs(root)
		if err == nil {
			s.requested = s.root
			s.root, err = filepath.EvalSymlinks(s.root)
		}
	}
	if err == nil {
		s.fs, err = os.OpenRoot(s.root)
	}
	if err != nil {
		s.configError(root, err)
		s.Report.Status = "failed"
	} else {
		defer s.fs.Close()
		configs, fragments, certs := s.collect()
		for _, instance := range s.running() {
			s.instance(instance)
		}
		for _, paths := range [][]string{configs, fragments} {
			for _, path := range paths {
				s.fallback(path)
			}
		}
		s.pairListeners()
		for _, path := range certs {
			s.certificate(path, "disk")
		}
		if s.Report.SkippedCount > 0 {
			s.Report.Status = "partial"
		}
	}
	for failure, count := range s.skips {
		s.Report.Diagnostics = append(s.Report.Diagnostics, c.DiscoveryDiagnostic{
			Code: failure.Code, Count: count, ErrorFile: failure.ErrorFile, ErrorLine: failure.ErrorLine, ErrorTarget: failure.ErrorTarget,
		})
	}
	slices.SortFunc(s.Report.Diagnostics, func(a, b c.DiscoveryDiagnostic) int {
		return cmp.Or(cmp.Compare(a.Code, b.Code), cmp.Compare(a.ErrorFile, b.ErrorFile), cmp.Compare(a.ErrorLine, b.ErrorLine), cmp.Compare(a.ErrorTarget, b.ErrorTarget))
	})
	slices.Sort(s.Conflicts)
	s.Report.FinishedAt = new(time.Now().UTC())
	return s.Inventory
}
