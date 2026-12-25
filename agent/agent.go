// Package agent contains the host-only spug-agent entrypoint.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	c "github.com/openspug/spug-agent/internal/protocol"
)

// BuildVersion is the CLI release shown by version and preflight.
var BuildVersion = protocolVersion

func Run(ctx context.Context, args []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(args) == 0 {
		args = []string{"version"}
	}
	cmd, args := args[0], args[1:]
	flags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var dir, api, name, file, root, domain, algo, sans string
	var prompt, once bool
	var initOpts initBindingOptions
	if cmd == "rollback" || cmd == "csr" {
		if len(args) == 0 {
			return errors.New("domain required")
		}
		domain, args = args[0], args[1:]
	}
	if cmd == "run" || cmd == "rollback" || cmd == "enroll" {
		flags.StringVar(&dir, "state-dir", defaultStateDir, "agent state")
	}
	path := defaultConfig
	if cmd == "preflight" || cmd == "run" || cmd == "rollback" || cmd == "csr" || cmd == "init-binding" {
		flags.StringVar(&path, "config", path, "local configuration")
	}
	switch cmd {
	case "version", "preflight", "rollback":
	case "csr":
		flags.StringVar(&algo, "key-algo", "ECDSA_P256", "key algorithm")
		flags.StringVar(&sans, "sans", "", "additional DNS names")
	case "discover":
		flags.StringVar(&root, "scan-dir", "", "configuration root")
	case "run":
		flags.BoolVar(&once, "once", false, "one cycle")
	case "enroll":
		flags.StringVar(&api, "api", "", "HTTPS origin")
		flags.StringVar(&name, "name", "", "host name")
		flags.StringVar(&file, "token-file", "", "0600 file")
		flags.BoolVar(&prompt, "token-prompt", false, "read stdin")
	case "init-binding":
		flags.StringVar(&initOpts.SiteID, "site-id", "", "legacy alias for --binding-id")
		flags.StringVar(&initOpts.BindingID, "binding-id", "", "authorized binding UUID for this host")
		flags.StringVar(&initOpts.Domain, "domain", "", "site domain")
		flags.StringVar(&initOpts.VerifyAddr, "verify-addr", "", "local verification host:port")
		flags.StringVar(&initOpts.TargetGroup, "target-group", "", "group allowed to read deployed keys")
		flags.StringVar(&initOpts.ImportFromCert, "import-from-cert", "", "existing PEM certificate chain")
		flags.StringVar(&initOpts.ImportFromKey, "import-from-key", "", "matching private PEM key")
		flags.StringVar(&initOpts.ServerName, "server-name", "", "authorized TLS name for live verification")
		flags.StringVar(&initOpts.Sans, "sans", "", "optional comma-separated SANs")
		flags.StringVar(&initOpts.Target, "target", "nginx", "service target type")
		flags.StringVar(&initOpts.SiteDir, "site-dir", "", "optional site certificate directory")
		flags.StringVar(&initOpts.Hook, "hook", "", "named hook for files_hook target")
		flags.StringVar(&initOpts.Protocol, "protocol", "", "optional protocol (tls or smtp)")
		flags.IntVar(&initOpts.Port, "port", 0, "optional local verification port")
		flags.StringVar(&initOpts.Topology, "topology", "direct_node", "verification topology")
		flags.Int64Var(&initOpts.AuthRevision, "auth-revision", 1, "authorization revision")
		flags.Int64Var(&initOpts.DeploymentGen, "deployment-gen", 1, "initial deployment generation")
		flags.BoolVar(&initOpts.Greenfield, "greenfield", false, "allow first-time initialization without an existing certificate")
		flags.BoolVar(&initOpts.Yes, "yes", false, "confirm writing local config and cert directories")
	default:
		return errors.New("unsupported agent command")
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return errors.New("invalid agent arguments")
	}
	enc := json.NewEncoder(os.Stdout)
	if cmd == "init-binding" {
		initOpts.ConfigPath = path
		res, e := initBinding(initOpts)
		if e != nil {
			return e
		}
		return enc.Encode(res)
	}
	var a client
	if cmd == "discover" && root != "" {
		return enc.Encode(discover(root))
	}
	if cmd == "run" {
		if runtime.GOOS != "linux" {
			return errors.New("agent daemon requires Linux")
		}
		if os.Geteuid() == 0 {
			return errors.New("run the agent as a dedicated non-root account")
		}
		return a.run(ctx, dir, path, once)
	}
	cfg, err := readConfig(path)
	if cmd == "version" || cmd == "preflight" {
		view := c.AgentView{AgentVersion: BuildVersion, AgentMode: "readonly", OSArch: runtime.GOOS + "/" + runtime.GOARCH, Status: "offline", Capabilities: capabilities(cfg), DiscoveredSites: []c.DiscoveredSite{}}

		if err == nil {
			view.AgentMode = cfg.Mode
		}
		if cmd == "version" {
			return enc.Encode(view)
		}
		if e := enc.Encode(struct {
			c.AgentView
			ConfigOK  bool `json:"config_ok"`
			HookCount int  `json:"hook_count"`
		}{view, err == nil, len(cfg.Hooks)}); e != nil {
			return e
		}
		return err
	}
	if err != nil {
		return err
	}
	if cmd == "discover" {
		return enc.Encode(scanSites("", cfg))
	}
	if cmd == "enroll" {
		secret, e := token(file, prompt, os.Stdin)
		if e != nil {
			return e
		}
		a.API = api
		if e = a.enroll(ctx, dir, name, secret, capabilities(cfg)); e != nil {
			return e
		}
		return enc.Encode(a.identity)
	}
	for _, b := range cfg.Bindings {
		if b.Domain != domain {
			continue
		}
		if cmd == "csr" {
			dns := b.Sans
			if sans != "" {
				dns = strings.Split(sans, ",")
			}
			csr, e := generateCSR(b.Dir, domain, dns, algo)
			if e != nil {
				return e
			}
			_, e = os.Stdout.Write(csr)
			return e
		}
		if cfg.Mode != "managed" || !adminPath(path) {
			return errors.New("managed binding required")
		}
		if err = directory(dir); err != nil {
			return err
		}
		status := c.ActionResponse{Status: "rolled_back"}
		err = cfg.target(b).rollback(ctx)
		if err != nil {
			status.Status = "rollback_failed"
		}
		if e := saveJSON(filepath.Join(dir, "rollback-"+domain+".json"), status); e != nil {
			return e
		}
		if e := enc.Encode(status); e != nil {
			return e
		}
		return err
	}
	return errors.New("unknown local binding")
}
