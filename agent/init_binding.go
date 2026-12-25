package agent

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/uuid"
	c "github.com/openspug/spug-agent/internal/protocol"
	"gopkg.in/yaml.v3"
)

type initBindingOptions struct {
	ConfigPath     string
	SiteID         string
	BindingID      string
	Domain         string
	ServerName     string
	VerifyAddr     string
	TargetGroup    string
	ImportFromCert string
	ImportFromKey  string
	Sans           string
	Target         string
	SiteDir        string
	Hook           string
	Protocol       string
	Port           int
	Topology       string
	AuthRevision   int64
	DeploymentGen  int64
	Greenfield     bool
	Yes            bool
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

func (b binding) importBaseline(certPath, keyPath string, uid, gid int) error {
	const backup = "releases/backup"
	current := filepath.Join(b.Dir, "current")
	for _, path := range []string{current, filepath.Join(b.Dir, backup)} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("refusing to overwrite current or releases/backup")
		}
	}
	chain, err := readFile(certPath, false)
	if err != nil {
		return err
	}
	if _, err = intermediates(chain); err != nil {
		return errors.New("--import-from-cert must contain only PEM certificates")
	}
	key, err := readFile(keyPath, true)
	if err != nil {
		return err
	}
	if _, err = b.baselineLeaf(chain, key); err != nil {
		return errors.New("import requires a currently valid certificate for the server name and its matching private key")
	}
	if err = pendingDirectory(filepath.Join(b.Dir, "pending")); err != nil {
		return err
	}
	if err = b.writeRelease(backup, chain, key, uid, gid); err != nil {
		return err
	}
	if err = os.Symlink(backup, current); err != nil {
		return err
	}
	return syncDir(b.Dir)
}

func initBinding(opts initBindingOptions) (initBindingResult, error) {
	if !opts.Yes {
		return initBindingResult{}, errors.New("confirmation required: pass --yes to initialize binding and update config")
	}
	importing := opts.ImportFromCert != "" || opts.ImportFromKey != ""
	if importing && (opts.ImportFromCert == "" || opts.ImportFromKey == "" || opts.Greenfield) {
		return initBindingResult{}, errors.New("use --import-from-cert and --import-from-key together, without --greenfield")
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
		Domain:          domain,
		ServerName:      strings.TrimSpace(opts.ServerName),
		VerifyAddr:      strings.TrimSpace(opts.VerifyAddr),
		TargetGroup:     strings.TrimSpace(opts.TargetGroup),
		Sans:            sans,
		Target:          targetType,
		Dir:             siteDir,
		Hook:            strings.TrimSpace(opts.Hook),
		Protocol:        strings.TrimSpace(opts.Protocol),
		Port:            opts.Port,
		Revision:        opts.AuthRevision,
		Generation:      opts.DeploymentGen,
		Topology:        strings.TrimSpace(opts.Topology),
		AllowGreenfield: opts.Greenfield,
	}
	cfg.Bindings[id] = b
	cfg, err = validateConfig(cfg, configPath)
	if err != nil {
		return initBindingResult{}, err
	}

	uid, gid := -1, -1
	if os.Geteuid() == 0 {
		if owner, group, ok := lookupAgentOwner(); ok {
			uid, gid = owner, group
		} else if importing && configPath == defaultConfig {
			return initBindingResult{}, errors.New("install the spug-agent account before importing a certificate")
		}
	}
	if _, empty := greenfieldState(siteDir, opts.Greenfield); !importing && !empty {
		if _, _, err = b.baseline("current"); err != nil {
			return initBindingResult{}, errors.New("existing HTTPS requires a valid current release or --import-from-cert and --import-from-key; use --greenfield only for a new HTTP site")
		}
	}
	// Serialize baseline creation with deployments and manual rollback.
	lock, err := lockDir(siteDir)
	if err != nil {
		return initBindingResult{}, err
	}
	defer lock.Close()
	releasesDir := filepath.Join(siteDir, "releases")
	pendingDir := filepath.Join(siteDir, "pending")
	initDir := filepath.Join(releasesDir, "init")
	if importing {
		err = b.importBaseline(opts.ImportFromCert, opts.ImportFromKey, uid, gid)
	} else if err = directory(releasesDir); err == nil {
		err = pendingDirectory(pendingDir)
	}
	if err != nil {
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
	if uid >= 0 {
		if err = os.Lchown(pendingDir, uid, gid); err != nil {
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
			if err = os.Lchown(d, uid, gid); err != nil {
				return initBindingResult{}, err
			}
		}
	}

	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return initBindingResult{}, err
	}
	if err = savePublicFile(configPath, raw, 0644); err != nil {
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
