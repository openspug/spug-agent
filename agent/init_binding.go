package agent

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	c "github.com/openspug/spug-agent/internal/protocol"
	"gopkg.in/yaml.v3"
)

type initBindingOptions struct {
	ConfigPath           string
	SiteID               string
	BindingID            string
	Domain               string
	ServerName           string
	VerifyAddr           string
	TargetGroup          string
	Sans                 string
	Target               string
	SiteDir              string
	Hook                 string
	Protocol             string
	Port                 int
	Topology             string
	AuthRevision         int64
	DeploymentGen        int64
	ImportCert           string
	ImportKey            string
	AllowExpiredBaseline bool
	Greenfield           bool
	Yes                  bool
}

func (opts *initBindingOptions) registerImportFlags(flags *flag.FlagSet) {
	flags.BoolVar(&opts.AllowExpiredBaseline, "allow-expired-baseline", false, "allow recovery to the original expired leaf")
	flags.StringVar(&opts.ImportCert, "import-from-cert", "", "existing full chain PEM file")
	flags.StringVar(&opts.ImportKey, "import-from-key", "", "existing private key PEM file")
}

type initBindingResult struct {
	Status          string `json:"status"`
	Config          string `json:"config"`
	BindingID       string `json:"binding_id"`
	Domain          string `json:"domain"`
	TargetType      string `json:"target_type"`
	SiteDir         string `json:"site_dir"`
	AllowGreenfield bool   `json:"allow_greenfield"`
}

func savePublicFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".agent-cfg-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func lookupAgentOwner() (int, int, bool) {
	u, err := user.Lookup("spug-agent")
	if err != nil {
		return 0, 0, false
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, false
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, false
	}
	if g, gErr := user.LookupGroup("spug-agent"); gErr == nil {
		if parsedGid, pErr := strconv.Atoi(g.Gid); pErr == nil {
			gid = parsedGid
		}
	}
	return uid, gid, true
}

func initBinding(opts initBindingOptions) (initBindingResult, error) {
	if !opts.Yes {
		return initBindingResult{}, errors.New("confirmation required: pass --yes to initialize binding and update config")
	}
	rawID := strings.TrimSpace(opts.BindingID)
	if rawID == "" {
		rawID = strings.TrimSpace(opts.SiteID)
	}
	id, err := uuid.Parse(rawID)
	if err != nil || id == uuid.Nil {
		return initBindingResult{}, errors.New("valid --binding-id (UUID) is required")
	}
	domain, err := c.NormalizeDomain(strings.TrimSpace(opts.Domain))
	if err != nil {
		return initBindingResult{}, errors.New("valid --domain is required")
	}
	if opts.AuthRevision < 1 || opts.DeploymentGen < 1 {
		return initBindingResult{}, errors.New("--auth-revision and --deployment-gen must be >= 1")
	}
	targetType := strings.TrimSpace(opts.Target)
	if targetType == "" {
		targetType = "nginx"
	}
	configPath := strings.TrimSpace(opts.ConfigPath)
	if configPath == "" {
		configPath = defaultConfig
	}
	configPath = filepath.Clean(configPath)
	if !filepath.IsAbs(configPath) {
		return initBindingResult{}, errors.New("--config must be an absolute path")
	}
	siteDir := strings.TrimSpace(opts.SiteDir)
	if siteDir == "" {
		siteDir, err = c.SiteCertDir(domain)
		if err != nil {
			return initBindingResult{}, err
		}
	}
	siteDir = filepath.Clean(siteDir)
	if !filepath.IsAbs(siteDir) || siteDir == "/" {
		return initBindingResult{}, errors.New("--site-dir must be a clean absolute path")
	}
	if (configPath == defaultConfig || strings.HasPrefix(siteDir, "/etc/ssl/spug/")) && os.Geteuid() != 0 {
		return initBindingResult{}, errors.New("init-binding requires root privileges for system paths")
	}

	var sans []string
	if strings.TrimSpace(opts.Sans) != "" {
		for _, s := range strings.Split(opts.Sans, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			norm, e := c.NormalizeDomain(s)
			if e != nil {
				return initBindingResult{}, e
			}
			sans = append(sans, norm)
		}
	}

	var cfg config
	if _, statErr := os.Lstat(configPath); os.IsNotExist(statErr) {
		cfg = config{Mode: "managed", Bindings: map[uuid.UUID]binding{}}
	} else {
		cfg, err = readConfig(configPath)
		if err != nil {
			return initBindingResult{}, err
		}
		if cfg.Bindings == nil {
			cfg.Bindings = map[uuid.UUID]binding{}
		}
		cfg.Mode = "managed"
	}

	for existingID, existing := range cfg.Bindings {
		if existingID == id {
			continue
		}
		if existing.Domain == domain || existing.Dir == siteDir {
			return initBindingResult{}, errors.New("another binding already uses this domain or site_dir")
		}
	}

	b := binding{
		Domain:     domain,
		ServerName: strings.TrimSpace(opts.ServerName),
		VerifyAddr: strings.TrimSpace(opts.VerifyAddr), TargetGroup: strings.TrimSpace(opts.TargetGroup),
		Sans:                 sans,
		Target:               targetType,
		Dir:                  siteDir,
		Hook:                 strings.TrimSpace(opts.Hook),
		Protocol:             strings.TrimSpace(opts.Protocol),
		Port:                 opts.Port,
		Revision:             opts.AuthRevision,
		Generation:           opts.DeploymentGen,
		Topology:             strings.TrimSpace(opts.Topology),
		AllowGreenfield:      opts.Greenfield,
		AllowExpiredBaseline: opts.AllowExpiredBaseline,
	}
	cfg.Bindings[id] = b
	cfg, err = validateConfig(cfg, configPath)
	if err != nil {
		return initBindingResult{}, err
	}

	if b.hostname() == "" {
		return initBindingResult{}, errors.New("a concrete --server-name is required for a wildcard")
	}
	if opts.ImportCert != "" || opts.ImportKey != "" {
		if opts.Greenfield || opts.ImportCert == "" || opts.ImportKey == "" {
			return initBindingResult{}, errors.New("use --import-from-cert and --import-from-key together, without --greenfield")
		}
		lock, err := lockDir(siteDir)
		if err != nil {
			return initBindingResult{}, err
		}
		defer lock.Close()
		if err = importBaseline(cfg.Bindings[id], opts.ImportCert, opts.ImportKey); err != nil {
			return initBindingResult{}, err
		}
	}
	// An existing HTTPS site must have a rollback release before entering managed mode.
	if _, empty := greenfieldState(siteDir, opts.Greenfield, b.hostname()); !empty {
		if _, _, err = cfg.Bindings[id].baseline("current"); err != nil {
			return initBindingResult{}, errors.New("existing HTTPS requires a valid current certificate and private key for rollback; use --greenfield only for a new HTTP site")
		}
	}
	// Only an explicitly new site may start with an empty release.
	releasesDir := filepath.Join(siteDir, "releases")
	pendingDir := filepath.Join(siteDir, "pending")
	initDir := filepath.Join(releasesDir, "init")
	for _, d := range []string{siteDir, releasesDir} {
		if err = directory(d); err != nil {
			return initBindingResult{}, err
		}
	}
	if err = pendingDirectory(pendingDir); err != nil {
		return initBindingResult{}, err
	}
	createdInit := false
	if _, statErr := os.Lstat(filepath.Join(siteDir, "current")); os.IsNotExist(statErr) && opts.Greenfield {
		if err = directory(initDir); err != nil {
			return initBindingResult{}, err
		}
		if entries, err := os.ReadDir(initDir); err != nil || len(entries) > 0 {
			return initBindingResult{}, errors.New("greenfield initialization requires an empty releases/init")
		}
		if err = link(siteDir, "current", filepath.Join("releases", "init")); err != nil {
			return initBindingResult{}, err
		}
		if err = syncDir(siteDir); err != nil {
			return initBindingResult{}, err
		}
		createdInit = true
	}

	// Set spug-agent ownership on cert dirs when executed as root.
	if os.Geteuid() == 0 {
		if uid, gid, ok := lookupAgentOwner(); ok {
			if err = os.Chown(pendingDir, uid, gid); err != nil {
				return initBindingResult{}, err
			}
			dirs := []string{siteDir, releasesDir}
			if b.TargetGroup != "" {
				gid, err = groupID(b.TargetGroup)
				if err != nil {
					return initBindingResult{}, err
				}
			}
			if createdInit {
				dirs = append(dirs, initDir)
			}
			for _, d := range dirs {
				if err = os.Chown(d, uid, gid); err != nil {
					return initBindingResult{}, err
				}
			}
		}
	}

	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return initBindingResult{}, err
	}
	if err = saveConfigFile(configPath, raw); err != nil {
		return initBindingResult{}, err
	}
	if _, err = readConfig(configPath); err != nil {
		return initBindingResult{}, err
	}
	return initBindingResult{
		Status:          "initialized",
		Config:          configPath,
		BindingID:       id.String(),
		Domain:          domain,
		TargetType:      targetType,
		SiteDir:         siteDir,
		AllowGreenfield: opts.Greenfield,
	}, nil
}

// importBaseline publishes the relative link only after the complete rollback
// release is durable. Neither an existing backup nor current may be replaced.
func importBaseline(b binding, certPath, keyPath string) error {
	current := filepath.Join(b.Dir, "current")
	if _, err := os.Lstat(current); !os.IsNotExist(err) {
		return errors.New("current already exists or is inaccessible")
	}
	chain, err := readFile(certPath, false)
	if err != nil {
		return err
	}
	key, err := readWithGroup(keyPath, true, b.TargetGroup)
	if err != nil {
		return err
	}
	defer clear(key)
	// Reject combined PEMs, including key material before a valid certificate.
	if bytes.Contains(chain, []byte("PRIVATE KEY")) {
		return invalidConfig
	}
	for rest := bytes.TrimSpace(chain); len(rest) > 0; {
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) || len(block.Headers) > 0 {
			return invalidConfig
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return invalidConfig
		}
		rest = bytes.TrimSpace(tail)
	}
	pair, err := tls.X509KeyPair(chain, key)
	now := time.Now()
	if err != nil || pair.Leaf == nil || pair.Leaf.IsCA || pair.Leaf.VerifyHostname(b.hostname()) != nil || now.Before(pair.Leaf.NotBefore) || !b.AllowExpiredBaseline && !now.Before(pair.Leaf.NotAfter) {
		return errors.New("invalid rollback certificate or key")
	}
	releases := filepath.Join(b.Dir, "releases")
	if err = directory(releases); err != nil {
		return err
	}
	backup := filepath.Join(releases, "backup")
	if err = os.Mkdir(backup, 0700); err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			os.RemoveAll(backup)
		}
	}()
	files := map[string][]byte{"fullchain.pem": chain, "privkey.pem": key}
	if b.Target == "haproxy" {
		files["combined.pem"] = bytes.Join([][]byte{chain, key}, []byte("\n"))
		defer clear(files["combined.pem"])
	}
	for name, data := range files {
		if err = save(filepath.Join(backup, name), data); err != nil {
			return err
		}
	}
	if os.Geteuid() == 0 {
		if uid, gid, ok := lookupAgentOwner(); ok {
			for name := range files {
				if err = os.Lchown(filepath.Join(backup, name), uid, gid); err != nil {
					return err
				}
			}
			if err = os.Lchown(backup, uid, gid); err != nil {
				return err
			}
		}
	}
	if err = syncDir(releases); err != nil {
		return err
	}
	if err = os.Symlink("releases/backup", current); err != nil {
		return err
	}
	published = true
	return syncDir(b.Dir)
}
