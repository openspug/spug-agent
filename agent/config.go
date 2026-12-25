package agent

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/google/uuid"
	c "github.com/openspug/spug-agent/internal/protocol"
	"gopkg.in/yaml.v3"
)

// The API gates targets on this compatibility level, independently of GitHub tags.
const protocolVersion = "1.4.4"
const defaultConfig = "/etc/spug/agent.yaml"
const defaultStateDir = "/var/lib/spug-agent"

type config struct {
	Mode     string                `yaml:"agent_mode"`
	Discover bool                  `yaml:"discover_unmanaged_enabled,omitempty"`
	Hooks    map[string]hook       `yaml:"hooks,omitempty"`
	Bindings map[uuid.UUID]binding `yaml:"bindings,omitempty"`
}

type hook struct {
	Check  string `yaml:"check"`
	Reload string `yaml:"reload"`
}
type binding struct {
	Domain          string   `yaml:"domain"`
	ServerName      string   `yaml:"server_name,omitempty"`
	Sans            []string `yaml:"sans,omitempty"`
	Target          string   `yaml:"target_type"`
	Dir             string   `yaml:"site_dir,omitempty"`
	Hook            string   `yaml:"hook,omitempty"`
	Protocol        string   `yaml:"protocol,omitempty"`
	VerifyAddr      string   `yaml:"verify_addr,omitempty"`
	TargetGroup     string   `yaml:"target_group,omitempty"`
	Port            int      `yaml:"port,omitempty"`
	Revision        int64    `yaml:"authorization_revision"`
	Generation      int64    `yaml:"deployment_generation"`
	Topology        string   `yaml:"verify_topology,omitempty"`
	AllowGreenfield bool     `yaml:"allow_greenfield,omitempty"`
}

func (b binding) hostname() string {
	if b.ServerName != "" {
		return b.ServerName
	}
	// The bare apex isn't covered by a wildcard.
	return strings.Replace(b.Domain, "*.", "www.", 1)
}

var groupName = regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_.-]{0,31}$")
var hookName = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,63}$")
var executable = regexp.MustCompile("^/[a-zA-Z0-9_./+-]+$")
var invalidConfig = errors.New("invalid or unsafe local configuration")

// Managed jobs may use only root-controlled configuration and programs.
// Check every parent so an unprivileged account cannot replace the file.
func adminPath(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	for {
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Mode()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
			return false
		}
		if path == "/" {
			return true
		}
		path = filepath.Dir(path)
	}
}

func trustedProgram(path string) bool {
	if !executable.MatchString(path) || filepath.Clean(path) != path {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0 && info.Mode()&0022 == 0
}

func readConfig(path string) (config, error) {
	cfg := config{Mode: "readonly"}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) && path == defaultConfig {
		return cfg, nil
	}
	if path == defaultConfig && !adminPath(path) || err != nil || !info.Mode().IsRegular() || info.Mode()&0022 != 0 || info.Size() > 1<<20 {
		return config{}, invalidConfig
	}
	f, err := os.Open(path)
	if err != nil {
		return config{}, err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF {
		return config{}, invalidConfig
	}
	return validateConfig(cfg, path)
}

func validateConfig(cfg config, path string) (config, error) {
	if cfg.Mode != "readonly" && cfg.Mode != "managed" {
		return config{}, invalidConfig
	}
	for name, h := range cfg.Hooks {
		if path == defaultConfig && (!adminPath(h.Check) || !adminPath(h.Reload)) || !hookName.MatchString(name) || !trustedProgram(h.Check) || !trustedProgram(h.Reload) {
			return config{}, invalidConfig
		}
	}
	used := map[string]bool{}
	for id, b := range cfg.Bindings {
		d, e := c.NormalizeDomain(b.Domain)
		if e != nil || d != b.Domain || id == uuid.Nil || b.Revision < 1 || b.Generation < 1 || used[d] {
			return config{}, invalidConfig
		}
		used[d] = true
		if b.VerifyAddr != "" {
			host, port, err := net.SplitHostPort(b.VerifyAddr)
			n, parseErr := strconv.ParseUint(port, 10, 16)
			if err != nil || host == "" || strings.ContainsAny(host, " /\t\r\n") || parseErr != nil || n == 0 {
				return config{}, invalidConfig
			}
		}
		if b.TargetGroup != "" && !groupName.MatchString(b.TargetGroup) {
			return config{}, invalidConfig
		}
		if b.ServerName != "" {
			host, e := c.NormalizeDomain(b.ServerName)
			if e != nil || host != b.ServerName || strings.Contains(host, "*") || host != d && (!strings.HasPrefix(d, "*.") || !strings.HasSuffix(host, d[1:]) || strings.Count(host, ".") != strings.Count(d, ".")) {
				return config{}, invalidConfig
			}
		}
		if _, e = names(d, b.Sans); e != nil {
			return config{}, e
		}
		if b.Dir == "" {
			b.Dir, _ = c.SiteCertDir(d)
			b.Dir = filepath.Clean(b.Dir)
		}
		if !filepath.IsAbs(b.Dir) || b.Dir == "/" || filepath.Clean(b.Dir) != b.Dir || used[b.Dir] {
			return config{}, invalidConfig
		}
		used[b.Dir] = true
		if b.Topology == "" {
			b.Topology = "direct_node"
		}
		if !slices.Contains([]string{"direct_node", "lb_anycast", "cdn_proxy"}, b.Topology) {
			return config{}, invalidConfig
		}
		if b.Target != "files_hook" && b.Hook != "" {
			return config{}, invalidConfig
		}
		switch b.Target {
		case "nginx", "apache", "haproxy":
			if b.Port == 0 {
				b.Port = 443
			}
			if b.Port != 443 && b.Target != "haproxy" {
				return config{}, invalidConfig
			}
		case "postfix":
			if b.Port == 0 {
				b.Port = 25
			}
			if b.Port != 25 && b.Port != 587 || b.Protocol != "" && b.Protocol != "smtp" {
				return config{}, invalidConfig
			}
			b.Protocol = "smtp"
		case "dovecot":
			if b.Port == 0 {
				b.Port = 993
			}
			if b.Port != 993 && b.Port != 995 {
				return config{}, invalidConfig
			}
		case "files_hook":
			if _, ok := cfg.Hooks[b.Hook]; !ok {
				return config{}, invalidConfig
			}
		default:
			return config{}, invalidConfig
		}
		if b.Protocol == "" {
			b.Protocol = "tls"
		}
		if b.Port < 1 || b.Port > 65535 || b.Protocol != "tls" && (b.Protocol != "smtp" || b.Target != "files_hook" && b.Target != "postfix") {
			return config{}, invalidConfig
		}
		cfg.Bindings[id] = b
	}
	return cfg, nil
}
