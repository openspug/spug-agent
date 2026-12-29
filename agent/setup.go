package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	c "github.com/openspug/spug-agent/internal/protocol"
	"gopkg.in/yaml.v3"
)

func saveConfigFile(path string, raw []byte) error {
	if path != defaultConfig {
		return savePublicFile(path, raw, 0644)
	}
	gid, err := groupID("spug-agent")
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if !adminPath(filepath.Dir(path)) {
		return invalidConfig
	}
	return saveForGroup(path, raw, gid)
}

// An upgrade without explicit switches preserves the administrator's policy.
func setupConfig(path string, setup bool, mode string, discover, explicitMode, explicitDiscovery bool) (config, error) {
	if mode != "managed" && mode != "readonly" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return config{}, invalidConfig
	}
	_, err := os.Lstat(path)
	missing := os.IsNotExist(err)
	var cfg config
	if !missing {
		if cfg, err = readConfig(path); err != nil {
			return cfg, err
		}
		if !explicitMode {
			mode = cfg.Mode
		}
		if !explicitDiscovery {
			discover = cfg.Discover
		}
	}
	if missing || cfg.Mode != mode || cfg.Discover != discover {
		if !setup && !missing || path == defaultConfig && os.Geteuid() != 0 {
			return cfg, errors.New("local policy differs, run spug-agent setup as root with the requested mode")
		}
		cfg.Mode, cfg.Discover = mode, discover
		raw, err := yaml.Marshal(cfg)
		if err != nil {
			return cfg, err
		}
		if err = saveConfigFile(path, raw); err != nil {
			return cfg, err
		}
	}
	return readConfig(path)
}

// Root may install policy, but enrollment, identity storage and all network
// requests run under the dedicated account.
func enrollUnprivileged(ctx context.Context, cmd string, args []string) error {
	uid, gid, ok := lookupAgentOwner()
	if !ok || uid <= 0 || gid <= 0 {
		return invalidConfig
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	child := exec.CommandContext(ctx, exe, append([]string{cmd}, args...)...)
	child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	return child.Run()
}

func (a *client) initialDiscovery(ctx context.Context, cfg config) error {
	if err := a.syncV2(ctx, cfg, true); err != nil || a.v2 {
		return err
	}
	if _, err := a.heartbeat(ctx, capabilities(cfg)); err != nil {
		return err
	}
	var ack c.ActionResponse
	return a.post(ctx, "discovery", c.DiscoveryRequest{Sites: scanSites(a.scanRoot, cfg).Sites}, &ack)
}
