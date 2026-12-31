package agent

import (
	"context"
	"errors"
	"fmt"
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

// Only the initial signed heartbeat decides whether an identity is valid.
// A later inventory error must never cause re-enrollment.
func (a *client) initialSync(ctx context.Context, cfg config) error {
	_, err := a.heartbeatV2(ctx, cfg)
	if err == apiStatus(404) {
		if _, err = a.heartbeat(ctx, capabilities(cfg)); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if !cfg.Discover {
		return nil
	}
	if a.v2 {
		err = a.syncV2(ctx, cfg, false)
	} else {
		var ack c.ActionResponse
		err = a.post(ctx, "discovery", c.DiscoveryRequest{Sites: scanSites(a.scanRoot, cfg).Sites}, &ack)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Initial discovery failed. The agent service will retry.")
	}
	return nil
}

func (a *client) verifyIdentity(ctx context.Context, dir, api string, cfg config) error {
	if err := a.loadIdentity(dir); err != nil {
		return err
	}
	original := a.API
	a.API = api
	if err := a.initialSync(ctx, cfg); err != nil {
		return err
	}
	if original != api {
		return saveJSON(filepath.Join(dir, "identity.json"), a.identity)
	}
	return nil
}
