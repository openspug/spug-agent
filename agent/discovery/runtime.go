package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	c "github.com/openspug/spug-agent/internal/protocol"
)

var defaults = map[string]string{
	"nginx": "/etc/nginx/nginx.conf", "apache": "/etc/apache2/apache2.conf", "caddy": "/etc/caddy/Caddyfile",
	"haproxy": "/etc/haproxy/haproxy.cfg", "postfix": "/etc/postfix/main.cf", "dovecot": "/etc/dovecot/dovecot.conf",
}

// Never execute a path learned solely from a process title, configuration
// directive or symlink. A trusted path must also identify a known program.
var program = regexp.MustCompile(`^/(?:usr/(?:local/)?(?:s?bin)/(?:nginx|openresty|apachectl|apache2ctl|apache2|httpd|caddy|postconf|doveconf|haproxy|systemctl)|(?:(?:www/server/(?:openresty/)?nginx|usr/local/openresty/nginx|usr/local/nginx|opt/nginx)/)?sbin/nginx|www/server/apache/bin/(?:apachectl|httpd)|bin/systemctl)$`)

func panelRoot(path, root string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(rel) {
		return ""
	}
	for _, prefix := range []string{"www/server/panel/vhost", "opt/1panel"} {
		if rel == prefix || strings.HasPrefix(rel, prefix+"/") {
			return filepath.Join(root, prefix)
		}
	}
	return ""
}

// A web worker such as www must never control a root-reloaded configuration.
func panelAdmin(name string) bool {
	return name == "btpanel" || name == "1panel"
}

// TrustedPanelPath is limited to panel configuration trees. Only directories
// may be group-writable, and only by the administrator or a panel group.
func TrustedPanelPath(path, root string, admin int) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	panel := panelRoot(path, root)
	if panel == "" {
		return false
	}
	for {
		fi, e := os.Lstat(path)
		if e != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0002 != 0 {
			return false
		}
		st := fi.Sys().(*syscall.Stat_t)
		inside := path == panel || strings.HasPrefix(path, panel+"/")
		if int(st.Uid) != admin {
			u, e := user.LookupId(strconv.Itoa(int(st.Uid)))
			if !inside || e != nil || !panelAdmin(u.Username) {
				return false
			}
		}
		if fi.Mode().Perm()&0020 != 0 {
			if !fi.IsDir() || path == root {
				return false
			}
			if st.Gid != 0 && !(root != "/" && int(st.Gid) == os.Getegid()) {
				g, e := user.LookupGroupId(strconv.Itoa(int(st.Gid)))
				if !inside || e != nil || !panelAdmin(g.Name) {
					return false
				}
			}
		}
		if path == root {
			return true
		}
		path = filepath.Dir(path)
	}
}

func (s *scanner) trusted(path string) bool {
	if TrustedPanelPath(path, "/", 0) {
		return true
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	for {
		st, e := os.Lstat(path)
		if e != nil || st.Mode()&os.ModeSymlink != 0 || st.Mode()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return false
		}
		if path == "/" {
			return true
		}
		path = filepath.Dir(path)
	}
}

// A user can run a system nginx binary with a private -c path or change
// argv[0]. Read UID from proc status and verify the running executable against
// the host inode, including when the process has a different mount namespace.
func (s *scanner) trustedProcess(dir, exe string) bool {
	if !s.trusted(exe) {
		return false
	}
	host, e := os.Stat(exe)
	if e != nil || !host.Mode().IsRegular() {
		return false
	}
	proc, e := os.Stat(filepath.Join(dir, "exe"))
	if e != nil || !os.SameFile(host, proc) {
		return false
	}
	raw, e := s.read(filepath.Join(dir, "status"), 64<<10)
	if e != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			return len(fields) == 5 && fields[1] == "0" && fields[2] == "0"
		}
	}
	return false
}

func nginxMasterTitle(raw []byte) bool {
	return !bytes.Contains(raw, []byte("worker process")) &&
		(bytes.HasPrefix(raw, []byte("nginx: master process ")) || bytes.HasPrefix(raw, []byte("openresty: master process ")))
}

// VerifiedNginxMaster rechecks the live process immediately before signaling.
// Neither a cached PID nor a process title alone proves identity.
func (i Instance) VerifiedNginxMaster() bool {
	if runtime.GOOS != "linux" || i.Type != "nginx" || i.MasterPID <= 0 || !program.MatchString(i.Binary) ||
		(filepath.Base(i.Binary) != "nginx" && filepath.Base(i.Binary) != "openresty") {
		return false
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return false
	}
	defer root.Close()
	s := scanner{root: "/", fs: root}
	dir := filepath.Join("/proc", strconv.Itoa(i.MasterPID))
	raw, err := s.read(filepath.Join(dir, "cmdline"), 65536)
	return err == nil && nginxMasterTitle(raw) && s.trustedProcess(dir, i.Binary)
}

func (s *scanner) binary(paths ...string) string {
	for _, path := range paths {
		if path == "" {
			continue
		}
		path, e := s.resolve(s.absolute(path))
		if e != nil || s.root == "/" && (!s.trusted(path) || !program.MatchString(path)) {
			continue
		}
		if st, e := os.Stat(path); e == nil && st.Mode().IsRegular() && st.Mode()&0111 != 0 {
			return path
		}
	}
	return ""
}

type output struct {
	data  []byte
	limit int
}

func (b *output) Write(data []byte) (int, error) {
	b.data = append(b.data, data[:min(len(data), b.limit-len(b.data))]...)
	return len(data), nil
}

var (
	nginxError   = regexp.MustCompile(`(?:^|[[:space:]])(?:/[^/[:space:]:]+)*/([A-Za-z0-9_][A-Za-z0-9_.-]{0,254}):([1-9][0-9]{0,8})(?:[[:space:]]|$)`)
	apacheError  = regexp.MustCompile(`line ([1-9][0-9]{0,8}) of (?:/[^/[:space:]:]+)*/([A-Za-z0-9_][A-Za-z0-9_.-]{0,254}):`)
	upstreamHost = regexp.MustCompile(`(?i)host not found in upstream "([^"]+)"`)
)

// ConfigTestFailure returns only validated, public evidence. Never forward
// stderr, full configuration paths, URLs or arbitrary quoted text.
func ConfigTestFailure(stderr []byte, err error) ProbeError {
	failure := ProbeError{Code: "CONFIG_TEST_FAILED"}
	if err == context.DeadlineExceeded {
		failure.Code = "CONFIG_TEST_TIMEOUT"
		return failure
	}
	var file string
	var line int
	if m := nginxError.FindSubmatch(stderr); m != nil {
		file = string(m[1])
		line, _ = strconv.Atoi(string(m[2]))
	} else if m := apacheError.FindSubmatch(stderr); m != nil {
		file = string(m[2])
		line, _ = strconv.Atoi(string(m[1]))
	}
	if c.ValidDiagnosticLocation(file, line, "") {
		failure.ErrorFile, failure.ErrorLine = file, line
	}
	msg := strings.ToLower(string(stderr))
	switch {
	case strings.Contains(msg, "bind()") && strings.Contains(msg, "permission denied"):
		failure.Code = "CONFIG_TEST_BIND_DENIED"
	case strings.Contains(msg, "host not found in upstream"):
		failure.Code = "CONFIG_TEST_UPSTREAM_HOST_NOT_FOUND"
		if m := upstreamHost.FindSubmatch(stderr); m != nil {
			target := string(m[1])
			if host, port, err := net.SplitHostPort(target); err == nil {
				if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
					return failure
				}
				target = host
			}
			if c.ValidDiagnosticLocation("", 0, target) {
				failure.ErrorTarget = target
			}
		}
	case strings.Contains(msg, "address family not supported"),
		strings.Contains(msg, "temporary failure in name resolution"), strings.Contains(msg, "name or service not known"):
		failure.Code = "CONFIG_TEST_DNS_BLOCKED"
	case strings.Contains(msg, "read-only file system"), strings.Contains(msg, "permission denied") &&
		(strings.Contains(msg, "mkdir()") || strings.Contains(msg, "_temp") || strings.Contains(msg, "/tmp/") ||
			strings.Contains(msg, ".log") || strings.Contains(msg, "/log") || strings.Contains(msg, ".pid")):
		failure.Code = "CONFIG_TEST_ROFS"
	}
	return failure
}

// No shell, no inherited credentials, no executables from scan images.
func (s *scanner) probe(bin string, args ...string) (string, ProbeError) {
	if s.root != "/" || runtime.GOOS != "linux" || !program.MatchString(bin) || !s.trusted(bin) {
		return "", ProbeError{Code: "CONFIG_TEST_FAILED"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	stdout, stderr := output{limit: 4 << 20}, output{limit: 4 << 10}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", ConfigTestFailure(stderr.data, ctx.Err())
	}
	if len(stdout.data) == stdout.limit {
		// A large config dump still passed the test. Only use complete lines.
		if args[0] != "-T" && args[0] != "-S" {
			return "", ProbeError{Code: "CONFIG_TEST_FAILED"}
		}
		stdout.data = stdout.data[:bytes.LastIndexByte(stdout.data, '\n')+1]
	}
	if args[0] == "-V" {
		// Nginx prints build flags to stderr even on success.
		return string(stdout.data) + " " + string(stderr.data), ProbeError{}
	}
	return string(stdout.data), ProbeError{}
}

func (s *scanner) sockets() map[string]int {
	sockets := map[string]int{}
	// Read socket metadata without opening a network socket.
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6", "/proc/1/net/tcp", "/proc/1/net/tcp6"} {
		raw, err := s.read(s.absolute(file), 4<<20)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "0A" {
				continue
			}
			_, port, _ := strings.Cut(f[1], ":")
			n, _ := strconv.ParseUint(port, 16, 16)
			if n == 80 || n == 443 || n == 8443 {
				sockets["socket:["+f[9]+"]"] = int(n)
			}
		}
	}
	return sockets
}

func option(args []string, key string) string {
	for i, arg := range args {
		if arg == key && i+1 < len(args) {
			return args[i+1]
		}
		if value, ok := strings.CutPrefix(arg, key+"="); ok {
			return value
		}
		if len(key) == 2 && strings.HasPrefix(arg, key) {
			return arg[2:]
		}
	}
	return ""
}

func (s *scanner) running() []Instance {
	proc := s.absolute("/proc")
	pids, err := os.ReadDir(proc)
	if err != nil {
		if !os.IsNotExist(err) {
			s.configError(proc, err)
		}
		return nil
	}
	sockets := s.sockets()
	var instances []Instance
	for _, pid := range pids {
		id, e := strconv.Atoi(pid.Name())
		if e != nil || id <= 0 || !pid.IsDir() {
			continue
		}
		dir := filepath.Join(proc, pid.Name())
		exe, e := os.Readlink(filepath.Join(dir, "exe"))
		if e != nil {
			continue
		}
		name := filepath.Base(exe)
		kind := name
		switch name {
		case "nginx", "openresty":
			kind = "nginx"
		case "httpd", "apache2":
			kind = "apache"
		case "master":
			if !strings.Contains(exe, "postfix") {
				continue
			}
			kind = "postfix"
		case "dovecot", "haproxy", "caddy":
		default:
			continue
		}
		raw, e := s.read(filepath.Join(dir, "cmdline"), 65536)
		if e != nil {
			s.configError(dir, e)
			continue
		}
		args := strings.Fields(string(bytes.ReplaceAll(raw, []byte{0}, []byte{' '})))
		if kind == "nginx" && !nginxMasterTitle(raw) && (bytes.Contains(raw, []byte("worker process")) ||
			bytes.HasPrefix(raw, []byte("nginx:")) || bytes.HasPrefix(raw, []byte("openresty:"))) {
			continue
		}
		if s.root == "/" && (!s.trustedProcess(dir, exe) || kind != "postfix" && kind != "dovecot" && !program.MatchString(exe)) {
			continue
		}
		i := Instance{Type: kind, Config: defaults[kind], Binary: s.binary(exe), Unit: kind}
		if name == "apache2" || name == "httpd" || name == "openresty" {
			i.Unit = name
		}
		for _, base := range []string{"/www/server/nginx", "/www/server/openresty/nginx", "/usr/local/openresty/nginx", "/usr/local/nginx", "/opt/nginx"} {
			if strings.HasPrefix(exe, base+"/") {
				i.Config = base + "/conf/nginx.conf"
			}
		}
		if name == "httpd" {
			i.Config = "/etc/httpd/conf/httpd.conf"
		}
		if strings.HasPrefix(exe, "/www/server/apache/") {
			i.Config = "/www/server/apache/conf/httpd.conf"
		}
		if i.Type == "nginx" {
			flags, _ := s.probe(i.Binary, "-V")
			settings := strings.Fields(flags)
			i.Prefix = option(settings, "--prefix")
			if path := option(settings, "--conf-path"); path != "" {
				i.Config = path
			}
			if prefix := option(args, "-p"); filepath.IsAbs(prefix) {
				i.Prefix = prefix
			}
			if i.Config == defaults[kind] && option(settings, "--conf-path") == "" {
				switch {
				case i.Prefix != "":
					i.Config = filepath.Join(i.Prefix, "conf/nginx.conf")
				case s.exists("/www/server/panel/BT-Panel") && s.exists("/www/server/nginx/conf/nginx.conf") && !s.exists(i.Config):
					i.Config = "/www/server/nginx/conf/nginx.conf"
				}
			}
		}
		key := map[string]string{"nginx": "-c", "caddy": "--config", "apache": "-f", "haproxy": "-f", "dovecot": "-c"}[kind]
		if key != "" {
			if path := option(args, key); path != "" {
				i.Config = path
			}
		}
		if !filepath.IsAbs(i.Config) {
			i.Config = filepath.Join(i.Prefix, i.Config)
		}
		i.Config = s.absolute(i.Config)
		if i.Prefix != "" {
			i.Prefix = s.absolute(i.Prefix)
		}
		if s.root == "/" && (!s.trusted(i.Config) || i.Prefix != "" && !s.trusted(i.Prefix) || (configType(i.Config) != i.Type && filepath.Ext(i.Config) != ".conf")) {
			s.configError(i.Config, os.ErrPermission)
			continue
		}
		fds, _ := os.ReadDir(filepath.Join(dir, "fd"))
		for _, fd := range fds {
			target, _ := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
			if port := sockets[target]; port != 0 && !slices.Contains(i.Listeners, port) {
				i.Listeners = append(i.Listeners, port)
			}
		}
		i.MasterPID = id
		instances = append(instances, i)
	}
	slices.SortStableFunc(instances, func(a, b Instance) int { return len(b.Listeners) - len(a.Listeners) })
	return instances
}

func (s *scanner) exists(path string) bool {
	_, err := s.resolve(s.absolute(path))
	return err == nil
}

func (s *scanner) identify(i *Instance) {
	if i.Unit == "" {
		i.Unit = i.Type
	}
	switch i.Type {
	case "nginx":
		i.ReloadStrategy = "nginx_signal"
		if i.Prefix == "" && filepath.Base(filepath.Dir(i.Config)) == "conf" {
			i.Prefix = filepath.Dir(filepath.Dir(i.Config))
		}
		if install(i.Config) == "openresty" {
			i.Unit = "openresty"
		}
		if i.Binary == "" {
			i.Binary = s.binary(filepath.Join(filepath.Dir(filepath.Dir(i.Config)), "sbin/nginx"), "/usr/sbin/nginx", "/usr/local/sbin/nginx", "/sbin/nginx")
		}
	case "apache":
		i.ReloadStrategy = "apache_graceful"
		i.Unit = "apache2"
		if strings.Contains(i.Config, "/httpd") {
			i.Unit = "httpd"
		}
		if install(i.Config) == "bt_panel" {
			i.Binary = s.binary("/www/server/apache/bin/apachectl", i.Binary, "/www/server/apache/bin/httpd")
		} else {
			i.Binary = s.binary("/usr/sbin/apachectl", "/usr/sbin/apache2ctl", "/usr/sbin/apache2", i.Binary, "/usr/sbin/httpd")
		}
	case "caddy":
		i.ReloadStrategy = "caddy_reload"
		i.Binary = s.binary(i.Binary, "/usr/bin/caddy", "/usr/local/bin/caddy")
	case "haproxy":
		i.Binary = s.binary(i.Binary, "/usr/sbin/haproxy")
	case "postfix":
		i.Binary = s.binary("/usr/sbin/postconf")
	case "dovecot":
		i.Binary = s.binary("/usr/bin/doveconf")
	}
	if i.MasterPID > 0 {
		systemctl := s.binary("/usr/bin/systemctl", "/bin/systemctl")
		i.identifyUnit(func(unit string) string {
			value, failure := s.probe(systemctl, "show", unit+".service", "-p", "MainPID", "--value")
			if failure.Code != "" {
				return ""
			}
			return strings.TrimSpace(value)
		})
	}
}

func (i *Instance) identifyUnit(pid func(string) string) {
	value := pid(i.Unit)
	// Debian's umbrella unit has no master of its own.
	if i.Type == "postfix" && value == "0" {
		value = pid("postfix@-")
	}
	if value == strconv.Itoa(i.MasterPID) {
		i.MainPID = i.MasterPID
		i.ReloadStrategy = "systemd"
	}
}

func (i Instance) checkService(probe func(string, ...string) (string, ProbeError)) ProbeError {
	args := []string{"-n"}
	if i.Type == "haproxy" {
		args = []string{"-c", "-f", i.Config}
	}
	_, failure := probe(i.Binary, args...)
	if failure.Code == "" && i.MainPID <= 0 {
		failure.Code = "RELOAD_UNAVAILABLE"
	}
	return failure
}

var apacheFile = regexp.MustCompile(`\((/[^\n()]+):[0-9]+\)`)

func (s *scanner) instance(i Instance) {
	if real, err := s.resolve(i.Config); err == nil {
		i.Config = real
	}
	i.ID = digest([]byte(i.Type + "\x00" + i.Config))
	if _, ok := s.Instances[i.ID]; ok {
		return
	}
	running := i.MasterPID > 0
	s.identify(&i)
	svc := c.DiscoveredService{Type: i.Type, InstanceID: i.ID, InstallKind: install(i.Config)}
	// Panel templates alone are not installed services. A 1Panel container
	// can expose live vhosts through a bind mount without a host binary.
	missing := s.root == "/" && !running && i.Binary == ""
	if i.Type == "apache" && !running && i.Binary == "" || missing && svc.InstallKind != "1panel" {
		return
	}
	before := len(s.Report.Sites)
	s.parse(i, i.Config)
	if missing && len(s.Report.Sites) == before {
		return
	}
	if data, err := s.read(i.Config, 4<<20); err == nil {
		svc.ConfigDigest = digest(data)
	}
	if install(i.Config) == "standard" && strings.Contains(i.Binary, "openresty") {
		svc.InstallKind = "openresty"
	}
	s.Report.Services = append(s.Report.Services, svc)
	var extra []string
	var adapted string
	if running && s.root == "/" && s.trusted(i.Config) && s.trusted(i.Binary) {
		var out string
		var failure ProbeError
		switch i.Type {
		case "nginx":
			args := []string{"-T", "-c", i.Config}
			if i.Prefix != "" && s.trusted(i.Prefix) {
				args = append(args, "-p", i.Prefix)
			}
			out, failure = s.probe(i.Binary, args...)
			for _, line := range strings.Split(out, "\n") {
				if path, ok := strings.CutPrefix(line, "# configuration file /"); ok && strings.HasSuffix(path, ":") {
					extra = append(extra, "/"+strings.TrimSuffix(path, ":"))
				}
			}
		case "apache":
			out, failure = s.probe(i.Binary, "-S", "-f", i.Config)
			for _, m := range apacheFile.FindAllStringSubmatch(out, -1) {
				extra = append(extra, m[1])
			}
		case "caddy":
			adapted, failure = s.probe(i.Binary, "adapt", "--config", i.Config)
		case "postfix", "dovecot", "haproxy":
			failure = i.checkService(s.probe)
		default:
			return
		}
		i.Ready = failure.Code == ""
		if !i.Ready {
			s.failedProbe(i.Type, failure)
		}
	}
	s.Instances[i.ID] = i
	for _, path := range extra {
		if real, err := s.resolve(path); err == nil && !s.seen[real] && s.trusted(real) {
			s.parse(i, real)
		}
	}
	if i.Ready && adapted != "" {
		s.adapted(i, adapted)
	}
}

func (s *scanner) adapted(i Instance, data string) {
	var out struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Listen []string
					Routes []struct{ Match []struct{ Host []string } }
				}
			}
		}
	}
	if json.Unmarshal([]byte(data), &out) != nil {
		s.skip("PARSE_ERROR", i.Config)
		return
	}
	for _, srv := range out.Apps.HTTP.Servers {
		for _, route := range srv.Routes {
			for _, match := range route.Match {
				for _, name := range names(match.Host) {
					if slices.ContainsFunc(s.Report.Sites, func(d c.DiscoveredSiteV2) bool { return d.InstanceID == i.ID && slices.Contains(d.Domains, name) }) {
						continue
					}
					p := parser{scanner: s, inst: i, ordinals: map[string]int{}}
					v := Vhost{Path: i.Config}
					for _, addr := range srv.Listen {
						v.Site.Listeners = append(v.Site.Listeners, port(addr))
					}
					v.Site.Conflict = new("caddy_auto_https")
					v.Site.ConfigDigest = digest([]byte(data))
					p.ordinals[v.Path] = len(s.Vhosts)
					p.record(v, []string{name}, true, false)
				}
			}
		}
	}
}
