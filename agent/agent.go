// Package agent contains the host-only spug-agent entrypoint.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/google/uuid"
	c "github.com/openspug/spug-agent/internal/protocol"
)

// BuildVersion is the CLI release shown by version and preflight.
var BuildVersion = version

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
	var prompt, once, discoveryEnabled, noDiscover bool
	var mode string
	var initOpts initBindingOptions
	if cmd == "rollback" || cmd == "csr" {
		if len(args) == 0 {
			return errors.New("domain required")
		}
		domain, args = args[0], args[1:]
	}
	enrolling := cmd == "enroll" || cmd == "setup" || cmd == "verify-identity"
	if cmd == "run" || cmd == "rollback" || cmd == "preflight" || enrolling {
		flags.StringVar(&dir, "state-dir", defaultStateDir, "agent state")
	}
	path := defaultConfig
	if enrolling || cmd == "preflight" || cmd == "run" || cmd == "rollback" || cmd == "csr" || cmd == "init-binding" {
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
	case "enroll", "setup", "verify-identity":
		flags.StringVar(&mode, "mode", "managed", "managed or readonly")
		flags.BoolVar(&discoveryEnabled, "discover", true, "report discovered sites")
		flags.BoolVar(&noDiscover, "no-discover", false, "disable discovery")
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
		initOpts.registerImportFlags(flags)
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
	if enrolling {
		if cmd != "verify-identity" && (file != "") == prompt {
			return errors.New("choose --token-file or --token-prompt")
		}
		if name == "" || api == "" {
			return errors.New("missing --api or --name")
		}
		set := map[string]bool{}
		flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
		if noDiscover && set["discover"] {
			return invalidConfig
		}
		// V1 allowed standalone enrollment into a custom state directory
		// with no installed policy. Keep that case readonly until configured.
		_, statErr := os.Lstat(path)
		legacy := cmd == "enroll" && dir != defaultStateDir && path == defaultConfig && os.IsNotExist(statErr) &&
			!set["mode"] && !set["discover"] && !noDiscover
		var cfg config
		var err error
		if !legacy {
			cfg, err = setupConfig(path, cmd == "setup", mode, discoveryEnabled && !noDiscover, set["mode"], set["discover"] || noDiscover)
		}
		if err != nil {
			return err
		}
		if os.Geteuid() == 0 && path == defaultConfig {
			return enrollUnprivileged(ctx, cmd, args)
		}
		if cmd == "verify-identity" {
			if err = a.verifyIdentity(ctx, dir, api, cfg); err == apiStatus(401) {
				fmt.Println("unauthorized")
				return nil
			} else if err != nil {
				return fmt.Errorf("cannot verify existing agent, check network and API: %w", err)
			}
			fmt.Printf("Verified host %s (agent_id=%s) -> %s/app/servers\n", name, a.AgentID, strings.TrimRight(api, "/"))
			return nil
		}
		secret, e := token(file, prompt, os.Stdin)
		if e != nil {
			return e
		}
		a.API, a.AgentMode = api, cfg.Mode
		if e = a.enroll(ctx, dir, name, secret, capabilities(cfg)); e != nil {
			return e
		}
		if cmd == "setup" {
			if e = a.initialSync(ctx, cfg); e != nil {
				return fmt.Errorf("enrolled but initial heartbeat failed: %w", e)
			}
			fmt.Fprintf(os.Stderr, "Enrolled host %s (agent_id=%s) -> %s/app/servers\n", name, a.AgentID, strings.TrimRight(api, "/"))
		} else if cfg.Discover {
			if err := a.initialSync(ctx, cfg); err != nil {
				fmt.Fprintln(os.Stderr, "Initial heartbeat failed. The agent service will retry.")
			}
		}
		if e = enc.Encode(a.identity); e != nil {
			return e
		}
		if cfg.Mode != "" && a.AgentMode != cfg.Mode {
			return errors.New("enrolled readonly, align the local agent_mode with the enrollment token")
		}
		return nil
	}
	cfg, err := readConfig(path)
	if cmd == "version" {
		view := c.AgentView{AgentVersion: BuildVersion, AgentMode: "readonly", OSArch: runtime.GOOS + "/" + runtime.GOARCH, Status: "offline", Capabilities: capabilities(cfg), DiscoveredSites: []c.DiscoveredSite{}}
		if err == nil {
			view.AgentMode = cfg.Mode
		}
		return enc.Encode(view)
	}
	if cmd == "preflight" {
		if e := enc.Encode(a.preflight(ctx, dir, cfg, err == nil)); e != nil {
			return e
		}
		return err
	}
	if err != nil {
		return err
	}
	if cmd == "discover" {
		a.inspect(ctx)
		if a.inventory != nil {
			report := withHooks(a.inventory.Report, cfg)
			return enc.Encode(localDiscovery{Report: report, Skipped: report.SkippedCount, Conflicts: []string{}})
		}
		return enc.Encode(scanSites("", cfg))
	}
	for id, b := range cfg.Bindings {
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
		err = a.targetFor(cfg, id, b).rollback(ctx)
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

// A local preflight has no control-plane status or heartbeat timestamp.
type preflightReport struct {
	Hostname                 string                        `json:"hostname"`
	OSArch                   string                        `json:"os_arch"`
	AgentVersion             string                        `json:"agent_version"`
	AgentMode                string                        `json:"agent_mode"`
	AgentID                  uuid.UUID                     `json:"agent_id,omitzero"`
	Enrolled                 bool                          `json:"enrolled"`
	ConfigOK                 bool                          `json:"config_ok"`
	DiscoverUnmanagedEnabled bool                          `json:"discover_unmanaged_enabled"`
	BindingCount             int                           `json:"binding_count"`
	HookCount                int                           `json:"hook_count"`
	HelperOK                 bool                          `json:"helper_ok"`
	Capabilities             []string                      `json:"capabilities"`
	CapabilitiesDetail       map[string]c.CapabilityDetail `json:"capabilities_detail"`
	LastDiscoveryStatus      string                        `json:"last_discovery_status"`
	LastDiscoverySkipped     int                           `json:"last_discovery_skipped"`
	LastDiscoveryDiagnostics []c.DiscoveryDiagnostic       `json:"last_discovery_diagnostics"`
	DiscoveredSiteCount      int                           `json:"discovered_site_count"`
}

func (a *client) preflight(ctx context.Context, dir string, cfg config, configOK bool) preflightReport {
	host, _ := os.Hostname()
	view := preflightReport{
		Hostname: host, OSArch: runtime.GOOS + "/" + runtime.GOARCH, AgentVersion: BuildVersion, AgentMode: cfg.Mode,
		ConfigOK: configOK, DiscoverUnmanagedEnabled: cfg.Discover, BindingCount: len(cfg.Bindings), HookCount: len(cfg.Hooks),
	}
	var id identity
	if loadJSON(filepath.Join(dir, "identity.json"), &id) == nil && id.AgentID != uuid.Nil {
		view.AgentID, view.Enrolled = id.AgentID, true
	}
	if !configOK {
		return view
	}
	a.inspect(ctx)
	view.Capabilities, view.CapabilitiesDetail = capabilityReport(cfg, a.inventory)
	view.HelperOK = a.inventory != nil
	if !view.HelperOK {
		view.LastDiscoveryStatus, view.LastDiscoverySkipped = "failed", 1
		view.LastDiscoveryDiagnostics = []c.DiscoveryDiagnostic{{Code: "HELPER_UNAVAILABLE", Count: 1}}
		return view
	}
	report := withHooks(a.inventory.Report, cfg)
	view.LastDiscoveryStatus, view.LastDiscoverySkipped = report.Status, report.SkippedCount
	view.LastDiscoveryDiagnostics, view.DiscoveredSiteCount = report.Diagnostics, len(report.Sites)
	return view
}
