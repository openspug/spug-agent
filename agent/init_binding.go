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
	ConfigPath    string
	SiteID        string
	BindingID     string
	Domain        string
	ServerName    string
	Sans          string
	Target        string
	SiteDir       string
	Hook          string
	Protocol      string
	Port          int
	Topology      string
	AuthRevision  int64
	DeploymentGen int64
	Greenfield    bool
	Yes           bool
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
		Domain:          domain,
		ServerName:      strings.TrimSpace(opts.ServerName),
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

	// An existing HTTPS site must have a rollback release before entering managed mode.
	if _, empty := greenfieldState(siteDir, opts.Greenfield); !empty {
		if _, _, err = cfg.Bindings[id].baseline("current"); err != nil {
			return initBindingResult{}, errors.New("existing HTTPS requires a valid current certificate and private key for rollback; use --greenfield only for a new HTTP site")
		}
	}
	// Only an explicitly new site may start with an empty release.
	releasesDir := filepath.Join(siteDir, "releases")
	pendingDir := filepath.Join(siteDir, "pending")
	initDir := filepath.Join(releasesDir, "init")
	for _, d := range []string{siteDir, releasesDir, pendingDir} {
		if err = directory(d); err != nil {
			return initBindingResult{}, err
		}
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
			dirs := []string{siteDir, releasesDir, pendingDir}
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
