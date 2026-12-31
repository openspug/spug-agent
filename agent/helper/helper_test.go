package helper

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openspug/spug-agent/agent/discovery"
	c "github.com/openspug/spug-agent/internal/protocol"
)

func TestHelperDoesNotImportHTTP(t *testing.T) {
	for _, dir := range []string{".", "../../cmd/spug-agent-helper"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("missing helper sources in %s: %v", dir, err)
		}
		for _, name := range files {
			file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range file.Imports {
				if path, _ := strconv.Unquote(imp.Path.Value); path == "net/http" || strings.HasPrefix(path, "net/http/") {
					t.Errorf("unexpected HTTP import %s in %s", path, name)
				}
			}
		}
	}
}

const nginxVhost = `server {
    listen 80;
    listen 443 ssl;
    server_name api.example.com;
    location ~ /\. { deny all; }
    return 301 https://$host$request_uri;
    ssl_certificate /etc/old.crt;
    ssl_certificate_key /etc/old.key;
    location / { proxy_pass http://localhost:8080; }
}
server { listen 80; server_name second.example.com; }
`

const apacheVhost = `<VirtualHost *:80 *:443>
    ServerName api.example.com
    SSLCertificateFile /etc/old.crt
    SSLCertificateKeyFile /etc/old.key
    ProxyPass "/" "http://localhost:9090/"
</VirtualHost>
`

type fixture struct {
	t *testing.T
	service
	params        Params
	path, managed string
	calls         []string
}

func (f *fixture) write(name, content string, mode os.FileMode) {
	f.t.Helper()
	path := filepath.Join(f.root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) read(name string) string {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.root, name))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(raw)
}

func (f *fixture) mode(mode string) {
	f.write("etc/spug/agent.yaml", "agent_mode: "+mode+"\n", 0640)
}

func pair(t *testing.T, expired bool) (string, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	end := now.Add(time.Hour)
	if expired {
		end = now.Add(-time.Hour)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(42), NotBefore: now.Add(-24 * time.Hour), NotAfter: end, DNSNames: []string{"api.example.com"}}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))
}

func setup(t *testing.T, source string, expired bool) *fixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, service: service{root: root, uid: os.Geteuid(), gid: os.Getegid()}, path: "www/server/panel/vhost/nginx/api.conf"}
	f.run = func(cmd string, args ...string) ([]byte, error) {
		f.calls = append(f.calls, cmd+" "+strings.Join(args, " "))
		return nil, nil
	}
	f.mode("managed")
	f.write("etc/spug/managed/.keep", "", 0600)
	f.write("etc/ssl/spug/.keep", "", 0600)
	f.write("usr/bin/systemctl", "", 0755)
	if strings.Contains(source, "<VirtualHost") {
		f.path = "etc/apache2/apache2.conf"
		f.write("usr/sbin/apachectl", "", 0755)
	} else {
		f.write("www/server/nginx/conf/nginx.conf", "http { include /www/server/panel/vhost/nginx/*.conf; }", 0644)
		f.write("www/server/nginx/sbin/nginx", "", 0755)
	}
	f.write(f.path, source, 0644)
	cert, key := pair(t, expired)
	f.write("etc/old.crt", cert, 0644)
	f.write("etc/old.key", key, 0600)
	report, err := f.dispatch("inspect_instances", Params{})
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range report.Report.Sites {
		if site.Domain == "api.example.com" {
			f.params = Params{LocalVhostID: site.LocalVhostID, ConfigDigest: site.ConfigDigest, RecoveryMode: site.RecoveryMode, BindingID: uuid.New(), SiteID: uuid.New(), TargetType: site.TargetType}
			f.managed = "etc/spug/managed/" + f.params.BindingID.String() + "/"
			return f
		}
	}
	t.Fatalf("no matching site: %+v", report.Report)
	return nil
}

func (f *fixture) publish() {
	dir := "etc/ssl/spug/" + f.params.SiteID.String() + "/"
	cert, key := pair(f.t, false)
	f.write(dir+"releases/next/fullchain.pem", cert, 0600)
	f.write(dir+"releases/next/privkey.pem", key, 0600)
	link := filepath.Join(f.root, dir, "current")
	if err := os.Remove(link); err != nil && !os.IsNotExist(err) {
		f.t.Fatal(err)
	}
	if err := os.Symlink("releases/next", link); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) call(method string) Result {
	f.t.Helper()
	out, err := f.dispatch(method, f.params)
	if err != nil {
		f.t.Fatalf("%s: %v %+v", method, err, out)
	}
	return out
}

func (f *fixture) rpc(uid int, line string) string {
	f.t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	go f.handle(server, uid)
	go io.WriteString(client, line+"\n")
	out, err := io.ReadAll(client)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(out)
}

func TestReadonlyAndSocketBoundary(t *testing.T) {
	f := setup(t, nginxVhost, true)
	f.mode("readonly")
	for _, name := range []string{"import_baseline", "ensure_http01_route", "apply_tls_snippet", "reload_instance", "restore_snapshot", "check_drift"} {
		if _, err := f.dispatch(name, Params{Repair: name == "check_drift"}); err != denied {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(f.calls) != 0 {
		t.Fatal(f.calls)
	}
	if _, err := f.dispatch("certificates:key:read", Params{}); err != failure("UNKNOWN_METHOD") {
		t.Fatal(err)
	}
	if _, err := f.dispatch("inspect_vhost", Params{LocalVhostID: "../evil"}); err != invalid {
		t.Fatal(err)
	}
	if _, err := f.dispatch("test_config", Params{Hook: "/bin/sh"}); err != invalid {
		t.Fatal(err)
	}
	for _, line := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"inspect_instances","params":{"command":"test"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"import_baseline","params":{"path":"/etc/evil"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"inspect_instances","params":{"token":"../"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"inspect_instances","params":{"config":"bad"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"inspect_instances"}{}`,
	} {
		if got := f.rpc(0, line); !strings.Contains(got, "INVALID_REQUEST") {
			t.Errorf("unsafe RPC: %q", got)
		}
	}
	const valid = `{"jsonrpc":"2.0","id":1,"method":"inspect_instances","params":{}}`
	if got := f.rpc(f.uid+1, valid); got != "" {
		t.Error(got)
	}
	if got := f.rpc(-1, valid); got != "" {
		t.Error(got)
	}
	if got := f.rpc(0, valid); !strings.Contains(got, "api.example.com") {
		t.Error(got)
	}
	if got := f.rpc(f.uid, valid); !strings.Contains(got, "api.example.com") {
		t.Error(got)
	}
	if got := f.rpc(0, strings.Repeat(" ", 8192)+valid); strings.Contains(got, "result") {
		t.Error(got)
	}
	if err := os.Chmod(filepath.Join(f.root, "etc/spug/agent.yaml"), 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := f.dispatch("reload_instance", Params{}); err != unsafe {
		t.Fatal(err)
	}
}

func TestInactiveServiceInventory(t *testing.T) {
	out := inspectInstances(discovery.Inventory{Instances: map[string]discovery.Instance{
		"postfix": {Type: "postfix"}, "nginx": {Type: "nginx", MasterPID: 17, Ready: true}, "other": {Type: "nginx"},
	}})
	if !slices.Equal(out.Inactive, []string{"postfix"}) || len(out.ProbeErrors) > 0 {
		t.Fatal(out)
	}
}

func TestInspectReadyBaotaWithBrokenStoppedNginx(t *testing.T) {
	diag := c.DiscoveryDiagnostic{Code: "CONFIG_TEST_FAILED", Count: 1, ErrorFile: "nginx.conf", ErrorLine: 8}
	out := inspectInstances(discovery.Inventory{
		Instances: map[string]discovery.Instance{
			"baota":    {Type: "nginx", Config: "/www/server/nginx/conf/nginx.conf", MasterPID: 123, Ready: true},
			"standard": {Type: "nginx", Config: "/etc/nginx/nginx.conf"},
		},
		ProbeErrors: map[string]ProbeError{"nginx": {Code: diag.Code, ErrorFile: diag.ErrorFile, ErrorLine: diag.ErrorLine}},
		Report:      c.DiscoveryV2Request{Diagnostics: []c.DiscoveryDiagnostic{diag}},
	})
	if !slices.Equal(out.Ready, []string{"nginx"}) || out.ProbeErrors["nginx"].Code != diag.Code || !slices.Contains(out.Report.Diagnostics, diag) {
		t.Fatal(out)
	}
}

func TestLegacyPolicyDefaultsToReadonly(t *testing.T) {
	f := setup(t, nginxVhost, false)
	f.write("etc/spug/agent.yaml", "discover_unmanaged_enabled: true\nbindings: {}\n", 0640)
	if len(f.call("inspect_instances").Report.Sites) != 2 {
		t.Fatal("could not inspect legacy installation")
	}
	for _, method := range []string{"import_baseline", "ensure_http01_route", "apply_tls_snippet", "reload_instance", "restore_snapshot", "check_drift"} {
		if _, err := f.dispatch(method, Params{Repair: method == "check_drift"}); err != denied {
			t.Errorf("%s: %v", method, err)
		}
	}
	f.mode("typo")
	if _, err := f.config(); err != unsafe {
		t.Fatal("invalid mode accepted", err)
	}
}

func TestPerVhostTrust(t *testing.T) {
	f := setup(t, nginxVhost, false)
	const other = "www/server/panel/vhost/nginx/unrelated.conf"
	f.write(other, "server { server_name other.example.com; }", 0644)
	if err := os.Chmod(filepath.Join(f.root, other), 0664); err != nil {
		t.Fatal(err)
	}
	f.call("import_baseline")
	if err := os.Chmod(filepath.Join(f.root, f.path), 0664); err != nil {
		t.Fatal(err)
	}
	if _, err := f.dispatch("import_baseline", f.params); err != unsafe {
		t.Fatal("imported group-writable vhost", err)
	}
	if _, err := f.dispatch("ensure_http01_route", f.params); err == nil || len(f.calls) != 0 || f.read(f.path) != nginxVhost {
		t.Fatal("wrote or reloaded untrusted vhost", err, f.calls)
	}
}

func TestImportAndRestoreExpired(t *testing.T) {
	f := setup(t, nginxVhost, true)
	inspect := f.call("inspect_vhost")
	if inspect.RecoveryMode != "expired_tls" || !inspect.Matched || !inspect.Expired || len(inspect.Fingerprint) != 64 {
		t.Fatal(inspect)
	}
	line, err := json.Marshal(request{"2.0", 8, "import_baseline", f.params})
	if err != nil {
		t.Fatal(err)
	}
	resp := f.rpc(0, string(line))
	if strings.Contains(resp, "PRIVATE KEY") || strings.Contains(resp, "/etc/") || !strings.Contains(resp, inspect.Fingerprint) {
		t.Fatal(resp)
	}
	prepared := f.call("import_baseline")
	if prepared.BaselineFingerprint != inspect.Fingerprint || prepared.BaselineSerial != inspect.Serial || prepared.SnapshotID == "" || prepared.ConfigDigest != f.params.ConfigDigest {
		t.Fatal(prepared)
	}
	dir := filepath.Join(f.root, "etc/ssl/spug", f.params.SiteID.String(), "releases/backup")
	cert, key := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{cert, key} {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0600 || int(st.Sys().(*syscall.Stat_t).Uid) != f.uid {
			t.Fatal(err, st)
		}
	}
	if !bytes.Contains([]byte(f.read(f.managed+"snapshots/"+prepared.SnapshotID+"/snapshot.json")), []byte("Original")) {
		t.Fatal("snapshot not found")
	}
	f.publish()
	applied := f.call("apply_tls_snippet")
	if applied.SnapshotID == prepared.SnapshotID || applied.SnapshotID == "" {
		t.Fatal(applied)
	}
	after := f.read(f.path)
	for _, want := range []string{"include /" + f.managed + "tls.conf;", "proxy_pass http://localhost:8080;", "server { listen 80; server_name second.example.com; }"} {
		if !strings.Contains(after, want) {
			t.Fatal(after)
		}
	}
	if strings.Contains(after, "/etc/old") {
		t.Fatal(after)
	}
	f.call("test_config")
	f.call("reload_instance")
	if !strings.Contains(f.calls[len(f.calls)-1], "/www/server/nginx/sbin/nginx -s reload -c "+f.root+"/www/server/nginx/conf/nginx.conf") {
		t.Fatal(f.calls)
	}
	f.params.SnapshotID = "../outside"
	if _, err := f.dispatch("restore_snapshot", f.params); err != invalid {
		t.Fatal(err)
	}
	f.params.SnapshotID = applied.SnapshotID
	f.params.Reload = true
	f.call("restore_snapshot")
	if got := f.read(f.path); got != nginxVhost {
		t.Fatal(got)
	}
}

func TestBaotaExpiredTakeover(t *testing.T) {
	const source = `server {
    listen 80;
    listen 443 ssl;
    server_name api.example.com;
    include /www/server/panel/vhost/nginx/well-known/api.example.com.conf;
    if ($server_port !~ 443){ rewrite ^(/.*)$ https://$host$1 permanent; }
    ssl_certificate /www/server/panel/vhost/cert/api.example.com.pem;
    ssl_certificate_key /www/server/panel/vhost/cert/api.example.com.key;
    include /www/server/panel/vhost/nginx/proxy/api.example.com/*.conf;
}
`
	const panel = "www/server/panel/vhost/"
	const wellKnown = panel + "nginx/well-known/api.example.com.conf"
	const proxy = panel + "nginx/proxy/api.example.com/upstream.conf"
	const key = panel + "cert/api.example.com.key"
	const wellKnownBody = `location ^~ /.well-known/ { allow all; }`
	const proxyBody = `location ^~ / { proxy_pass http://localhost:8080; }`
	f := setup(t, nginxVhost, true)
	f.write(f.path, source, 0600)
	f.write(wellKnown, wellKnownBody, 0600)
	f.write(proxy, proxyBody, 0600)
	f.write(panel+"cert/api.example.com.pem", f.read("etc/old.crt"), 0644)
	f.write(key, f.read("etc/old.key"), 0644)
	for name, mode := range map[string]os.FileMode{f.path: 0600, key: 0644} {
		if err := os.Chmod(filepath.Join(f.root, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	// Only a privileged Linux helper can traverse a directory without x.
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		dir := filepath.Join(f.root, panel, "nginx")
		if err := os.Chmod(dir, 0600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0700) })
	}
	const bin = "/www/server/nginx/sbin/nginx"
	f.write("proc/200/cmdline", "nginx: master process "+bin, 0600)
	if err := os.Symlink(bin, filepath.Join(f.root, "proc/200/exe")); err != nil {
		t.Fatal(err)
	}
	inv := discovery.Scan(f.root)
	site := inv.Vhosts[f.params.LocalVhostID].Site
	if site.RecoveryMode != "expired_tls" || site.ReloadStrategy != "nginx_signal" {
		t.Fatal(site)
	}
	f.params.ConfigDigest = site.ConfigDigest
	if result := f.call("import_baseline"); len(result.BaselineFingerprint) != 64 {
		t.Fatal(result)
	}
	backup := "etc/ssl/spug/" + f.params.SiteID.String() + "/releases/backup/privkey.pem"
	if st, err := os.Stat(filepath.Join(f.root, backup)); err != nil || st.Mode().Perm() != 0600 || f.read(backup) != f.read(key) {
		t.Fatal("invalid backup key", st, err)
	}
	f.call("ensure_http01_route")
	routed := f.read(f.path)
	if strings.Count(routed, "include /"+f.managed+"http01.conf;") != 1 ||
		!strings.Contains(routed, `if ($server_port !~ 443){ rewrite ^(/(?![.]well-known/acme-challenge/).*)$ https://$host$1 permanent; }`) {
		t.Fatal(routed)
	}
	route := f.read(f.managed + "http01.conf")
	for _, want := range []string{"root /var/lib/spug-http01/" + f.params.BindingID.String() + ";", "disable_symlinks on;", "default_type text/plain;", "try_files $uri =404;"} {
		if !strings.Contains(route, want) {
			t.Fatal(route)
		}
	}
	// Upgrade an existing managed include even when the panel restored its redirect.
	f.write(f.path, strings.Replace(routed, "^(/(?![.]well-known/acme-challenge/).*)$", "^(/.*)$", 1), 0600)
	f.write(f.managed+"http01.conf", strings.Replace(route, "spug-http01", "old-challenges", 1), 0600)
	f.call("ensure_http01_route")
	if f.read(f.path) != routed || f.read(f.managed+"http01.conf") != route {
		t.Fatal("existing challenge route not upgraded in place")
	}
	f.publish()
	f.call("apply_tls_snippet")
	got := f.read(f.path)
	if strings.Count(got, "include /"+f.managed+"tls.conf;") != 1 || strings.Contains(got, "ssl_certificate") ||
		!strings.Contains(got, "include /"+wellKnown+";") || !strings.Contains(got, "include /"+panel+"nginx/proxy/api.example.com/*.conf;") ||
		f.read(wellKnown) != wellKnownBody || f.read(proxy) != proxyBody {
		t.Fatal(got)
	}
	if st, err := os.Stat(filepath.Join(f.root, f.path)); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("vhost permissions changed", st, err)
	}
	calls, signals := len(f.calls), 0
	f.signalMaster = func(i discovery.Instance, sig syscall.Signal) (bool, error) {
		if i.MasterPID != 200 || sig != syscall.SIGHUP {
			t.Fatal("expected SIGHUP for Baota master", i.MasterPID, sig)
		}
		signals++
		return true, nil
	}
	f.call("reload_instance")
	if signals != 1 || len(f.calls) != calls {
		t.Fatal("expected a single signal without a reload command", signals, f.calls)
	}
}

func TestRouteDriftAndRollback(t *testing.T) {
	for _, vhost := range []string{nginxVhost, apacheVhost} {
		f := setup(t, vhost, false)
		f.call("import_baseline")
		f.call("ensure_http01_route")
		route := f.read(f.managed + "http01.conf")
		if !strings.Contains(route, "/var/lib/spug-http01/"+f.params.BindingID.String()) {
			t.Fatal(route)
		}
		if f.params.TargetType == "nginx" {
			if !strings.Contains(route, "location ^~ /.well-known/acme-challenge/") || !strings.Contains(f.read(f.path), `if ($uri !~ "^/[.]well-known/acme-challenge/")`) {
				t.Fatal(route, f.read(f.path))
			}
		} else if !strings.Contains(route, "RewriteEngine Off") || !strings.Contains(route, "Alias /.well-known/acme-challenge/") || !strings.Contains(route, `<Directory "/var/lib/spug-http01/`) {
			t.Fatal(route)
		}
		f.publish()
		f.call("apply_tls_snippet")
		managed := f.read(f.path)
		f.write(f.path, vhost, 0644)
		f.mode("readonly")
		if r := f.call("check_drift"); r.Status != "detected" || f.read(f.path) != vhost {
			t.Fatal(r)
		}
		f.params.Repair = true
		if _, err := f.dispatch("check_drift", f.params); err != denied {
			t.Fatal(err)
		}
		f.mode("managed")
		run := f.run
		f.run = func(name string, args ...string) ([]byte, error) {
			return []byte("syntax error in /private/site.conf:41\nPRIVATE KEY"), errors.New("bad")
		}
		if r, err := f.dispatch("check_drift", f.params); err == nil || r.Status != "failed" || r.ErrorFile != "site.conf" || r.ErrorLine != 41 || f.read(f.path) != vhost {
			t.Fatalf("%v %+v", err, r)
		}
		f.run = run
		if r := f.call("check_drift"); r.Status != "repaired" || f.read(f.path) != managed {
			t.Fatal(r, f.read(f.path), managed)
		}
		if r := f.call("check_drift"); r.Status != "ok" {
			t.Fatal(r)
		}
	}
}

func TestHTTPOnlyAndConfigFailure(t *testing.T) {
	const source = `server { listen 80; server_name api.example.com; return 302 https://$host$request_uri; }`
	for _, source := range []string{source, "<VirtualHost *:80>\nServerName api.example.com\nDocumentRoot /srv/www\n</VirtualHost>\n"} {
		f := setup(t, source, false)
		if out := f.call("import_baseline"); out.RecoveryMode != "http_only" || out.BaselineFingerprint != "" || out.BaselineSerial != "" {
			t.Fatal(out)
		}
		if _, err := f.dispatch("apply_tls_snippet", f.params); err == nil || f.read(f.path) != source {
			t.Fatal(err)
		}
		run := f.run
		calls := 0
		f.run = func(name string, args ...string) ([]byte, error) {
			calls++
			if calls == 2 {
				return nil, errors.New("failed")
			}
			return nil, nil
		}
		if _, err := f.dispatch("ensure_http01_route", f.params); err == nil || f.read(f.path) != source {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(f.root, f.managed, "http01.conf")); !os.IsNotExist(err) {
			t.Fatal(err)
		}
		f.run = run
		f.call("ensure_http01_route")
		if f.params.TargetType == "nginx" && !strings.Contains(f.read(f.path), "location / { return 302") {
			t.Fatal(f.read(f.path))
		}
		f.publish()
		f.call("apply_tls_snippet")
		got := f.read(f.path)
		if strings.Count(got, "tls.conf") != 1 || strings.Count(got, "api.example.com") != 2 || !strings.Contains(got, "443") {
			t.Fatal(got)
		}
		f.call("apply_tls_snippet")
		if f.read(f.path) != got {
			t.Fatal(f.read(f.path))
		}
	}
}

func TestTrustAndReloadStrategy(t *testing.T) {
	f := setup(t, nginxVhost, false)
	i := discovery.Instance{Unit: "nginx", Type: "nginx", MainPID: 41, MasterPID: 41, Config: filepath.Join(f.root, f.path)}
	f.signalMaster = signalNginxMaster
	if err := f.action(i, true, &Result{}); err != nil || !slices.Equal(f.calls, []string{f.root + "/usr/bin/systemctl reload nginx.service"}) {
		t.Fatal(err, f.calls)
	}
	i.MainPID, i.Binary = 0, filepath.Join(f.root, "www/server/nginx/sbin/nginx")
	if i.VerifiedNginxMaster() {
		t.Fatal("accepted a non-host binary for SIGHUP")
	}
	if err := f.action(i, true, &Result{}); err != nil || len(f.calls) != 2 || f.calls[1] != i.Binary+" -s reload -c "+i.Config {
		t.Fatal("expected binary fallback without a verified master", err, f.calls)
	}
	_, other := pair(t, false)
	f.write("etc/old.key", other, 0600)
	if _, err := f.dispatch("import_baseline", f.params); err == nil {
		t.Fatal("mismatched key accepted")
	}
	if r := f.call("inspect_vhost"); r.Matched || r.RecoveryMode != "unrecoverable" {
		t.Fatal(r)
	}
	f.params.ConfigDigest = "bad"
	if _, err := f.dispatch("import_baseline", f.params); err != stale {
		t.Fatal(err)
	}
	if _, err := f.dispatch("reload_instance", Params{Hook: "unapproved"}); err != invalid {
		t.Fatal(err)
	}
	f.write("etc/spug/agent.yaml", "agent_mode: managed\nhooks:\n  local:\n    check: "+f.root+"/usr/bin/check\n    reload: "+f.root+"/usr/bin/reload\n", 0640)
	f.write("usr/bin/check", "", 0755)
	f.write("usr/bin/reload", "", 0755)
	if _, err := f.dispatch("reload_instance", Params{Hook: "local"}); err != nil || f.calls[len(f.calls)-1] != f.root+"/usr/bin/reload " {
		t.Fatal(err, f.calls)
	}
}

func TestCloneKeepsHTTPContextAndSiblingChanges(t *testing.T) {
	const original = `http {
    server { listen 80; server_name api.example.com; location / { proxy_pass http://backend; } }
    server { listen 80; server_name second.example.com; }
}`
	f := setup(t, original, false)
	f.call("import_baseline")
	f.publish()
	snap := f.call("apply_tls_snippet")
	got := f.read(f.path)
	if strings.Count(got, "proxy_pass http://backend;") != 2 || strings.Index(got, "443 ssl;") > strings.Index(got, "second.example.com") || !strings.HasSuffix(got, "\n}") {
		t.Fatalf("clone outside http context: %s", got)
	}
	edit := strings.Replace(got, "second.example.com", "other.example.com", 1)
	f.write(f.path, edit, 0644)
	f.params.SnapshotID = snap.SnapshotID
	if _, err := f.dispatch("restore_snapshot", f.params); err != stale || f.read(f.path) != edit {
		t.Fatalf("clobbered adjacent site: %v", err)
	}
}

func TestBaselineCannotTraverseSymlink(t *testing.T) {
	f := setup(t, nginxVhost, false)
	dest := filepath.Join(f.root, "etc/ssl/spug", f.params.SiteID.String())
	outside := t.TempDir()
	if err := os.Symlink(outside, dest); err != nil {
		t.Fatal(err)
	}
	if _, err := f.dispatch("import_baseline", f.params); err == nil {
		t.Fatal("accepted symlink as site directory")
	}
	if files, err := os.ReadDir(outside); err != nil || len(files) != 0 {
		t.Fatal(err, files)
	}
}

func TestReloadFailureRestoresDrift(t *testing.T) {
	f := setup(t, nginxVhost, false)
	f.call("import_baseline")
	f.publish()
	f.call("apply_tls_snippet")
	f.write(f.path, nginxVhost, 0644)
	reloads := 0
	f.run = func(stringArgs string, args ...string) ([]byte, error) {
		if slices.Contains(args, "reload") {
			reloads++
			if reloads == 1 {
				return nil, errors.New("failed reload")
			}
		}
		return nil, nil
	}
	f.params.Repair = true
	out, err := f.dispatch("check_drift", f.params)
	if err != failure("DRIFT_REPAIR_FAILED") || out.Status != "failed" || reloads != 2 || f.read(f.path) != nginxVhost {
		t.Errorf("unexpected recovery: %+v %v %d", out, err, reloads)
	}
}

func TestManualBindingUsesOnlyLocalInstanceOrHook(t *testing.T) {
	f := setup(t, nginxVhost, false)
	p := Params{BindingID: f.params.BindingID, TargetType: "nginx"}
	if _, err := f.dispatch("reload_instance", p); err != invalid {
		t.Fatal(err)
	}
	config := "agent_mode: managed\nbindings:\n  " + p.BindingID.String() + ":\n    domain: api.example.com\n    target_type: nginx\n    deployment_generation: 1\n"
	f.write("etc/spug/agent.yaml", config, 0640)
	for _, name := range []string{"test_config", "reload_instance"} {
		if _, err := f.dispatch(name, p); err != nil {
			t.Fatal(err)
		}
	}
	p.InstanceID = "other"
	if _, err := f.dispatch("reload_instance", p); err != invalid {
		t.Fatal(err)
	}
	p.InstanceID = ""
	f.write("etc/nginx/nginx.conf", "http { server {listen 80;server_name other.example.com;} }", 0644)
	if _, err := f.dispatch("reload_instance", p); err != nil || !strings.Contains(f.calls[len(f.calls)-1], "www/server/nginx") {
		t.Fatal(err, f.calls)
	}
	f.write("etc/nginx/nginx.conf", "http { server {listen 80;server_name api.example.com;} }", 0644)
	if _, err := f.dispatch("reload_instance", p); err != invalid {
		t.Fatal(err)
	}
	config = strings.Replace(config, "target_type: nginx", "target_type: files_hook\n    hook: approved", 1)
	config += "hooks:\n  approved:\n    check: " + f.root + "/usr/bin/check\n    reload: " + f.root + "/usr/bin/reload\n"
	f.write("etc/spug/agent.yaml", config, 0640)
	f.write("usr/bin/check", "", 0755)
	f.write("usr/bin/reload", "", 0755)
	p.TargetType = "files_hook"
	if _, err := f.dispatch("reload_instance", p); err != nil || f.calls[len(f.calls)-1] != f.root+"/usr/bin/reload " {
		t.Fatal(err, f.calls)
	}
	f.write("etc/spug/agent.yaml", strings.Replace(config, "managed", "readonly", 1), 0640)
	for _, name := range []string{"test_config", "reload_instance"} {
		if _, err := f.dispatch(name, p); err != denied {
			t.Fatal(err)
		}
	}
}

func TestImportTrustedLiveCertificateLinks(t *testing.T) {
	const live = "/etc/letsencrypt/live/api.example.com/"
	f := setup(t, nginxVhost, false)
	source := strings.NewReplacer("/etc/old.crt", live+"fullchain.pem", "/etc/old.key", live+"privkey.pem").Replace(nginxVhost)
	f.write(f.path, source, 0644)
	f.write(live+".keep", "", 0600)
	for name, old := range map[string]string{"fullchain.pem": "old.crt", "privkey.pem": "old.key"} {
		path := "etc/letsencrypt/archive/api.example.com/" + name
		f.write(path, f.read("etc/"+old), 0600)
		if err := os.Symlink("../../archive/api.example.com/"+name, filepath.Join(f.root, live, name)); err != nil {
			t.Fatal(err)
		}
	}
	site := discovery.Scan(f.root).Vhosts[f.params.LocalVhostID].Site
	f.params.ConfigDigest = site.ConfigDigest
	if result := f.call("import_baseline"); len(result.BaselineFingerprint) != 64 {
		t.Fatal(result)
	}
}

func TestRetakeoverAfterVhostEdit(t *testing.T) {
	f := setup(t, nginxVhost, true)
	f.params.AuthorizationRevision = 1
	first := f.call("import_baseline")
	if first.RecoveryMode != "expired_tls" || len(first.BaselineFingerprint) != 64 || first.SnapshotID == "" {
		t.Fatal(first)
	}

	// Edit the vhost and rotate to a valid baseline certificate.
	newCert, newKey := pair(t, false)
	f.write("etc/old.crt", newCert, 0644)
	f.write("etc/old.key", newKey, 0600)
	edited := strings.Replace(nginxVhost, "proxy_pass http://localhost:8080;", "proxy_pass http://localhost:8081;", 1)
	f.write(f.path, edited, 0644)
	v := discovery.Scan(f.root).Vhosts[f.params.LocalVhostID]
	if v.Site.ConfigDigest == first.ConfigDigest || v.Site.RecoveryMode != "valid_tls" {
		t.Fatalf("expected updated digest and valid_tls, got %+v", v.Site)
	}
	f.params.ConfigDigest = v.Site.ConfigDigest
	f.params.RecoveryMode = v.Site.RecoveryMode

	// Same or omitted authorization revision must not overwrite prior state.
	for _, rev := range []int64{1, 0} {
		p := f.params
		p.AuthorizationRevision = rev
		if _, err := f.dispatch("import_baseline", p); err != stale {
			t.Fatalf("rev %d: got %v, want %v", rev, err, stale)
		}
	}

	// Readonly mode must remain blocked even on a newer authorization revision.
	f.params.AuthorizationRevision = 2
	f.mode("readonly")
	if _, err := f.dispatch("import_baseline", f.params); err != denied {
		t.Fatalf("readonly retakeover: got %v, want %v", err, denied)
	}
	f.mode("managed")

	// A binding cannot be reassigned to a different site ID.
	otherSite := f.params
	otherSite.SiteID = uuid.New()
	if _, err := f.dispatch("import_baseline", otherSite); err != stale {
		t.Fatalf("cross-site retakeover: got %v, want %v", err, stale)
	}

	// Legitimate re-takeover with a new authorization revision updates backup & state.
	second := f.call("import_baseline")
	if second.SnapshotID == "" || second.SnapshotID == first.SnapshotID || second.ConfigDigest != v.Site.ConfigDigest ||
		second.RecoveryMode != "valid_tls" || second.BaselineFingerprint == first.BaselineFingerprint {
		t.Fatalf("unexpected retakeover result: %+v vs %+v", second, first)
	}
	if _, err := os.Stat(filepath.Join(f.root, f.managed, "pending.json")); !os.IsNotExist(err) {
		t.Fatalf("expected pending.json removed, got %v", err)
	}
	backupDir := filepath.Join(f.root, "etc/ssl/spug", f.params.SiteID.String(), "releases/backup")
	gotPair, err := tls.LoadX509KeyPair(filepath.Join(backupDir, "fullchain.pem"), filepath.Join(backupDir, "privkey.pem"))
	if err != nil || gotPair.Leaf == nil || time.Now().After(gotPair.Leaf.NotAfter) {
		t.Fatalf("updated backup invalid: %v", err)
	}

	// Symlink tampering on backup files during re-takeover must not touch symlink targets.
	outside := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(outside, []byte("keep-intact"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(backupDir, "fullchain.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(backupDir, "fullchain.pem")); err != nil {
		t.Fatal(err)
	}
	edited2 := strings.Replace(edited, "8081", "8082", 1)
	f.write(f.path, edited2, 0644)
	v2 := discovery.Scan(f.root).Vhosts[f.params.LocalVhostID]
	f.params.ConfigDigest = v2.Site.ConfigDigest
	f.params.AuthorizationRevision = 3
	third := f.call("import_baseline")
	if third.ConfigDigest != v2.Site.ConfigDigest {
		t.Fatalf("retakeover after symlink replace failed: %+v", third)
	}
	if victim, err := os.ReadFile(outside); err != nil || string(victim) != "keep-intact" {
		t.Fatalf("symlink target modified: %v %q", err, string(victim))
	}

	// Transitioning from TLS to http_only on re-takeover removes stale backup current symlink.
	httpOnly := "server {\n    listen 80;\n    server_name api.example.com;\n    location / { proxy_pass http://localhost:8082; }\n}\n"
	f.write(f.path, httpOnly, 0644)
	v3 := discovery.Scan(f.root).Vhosts[f.params.LocalVhostID]
	f.params.ConfigDigest = v3.Site.ConfigDigest
	f.params.RecoveryMode = "http_only"
	f.params.AuthorizationRevision = 4
	fourth := f.call("import_baseline")
	if fourth.RecoveryMode != "http_only" || fourth.BaselineFingerprint != "" {
		t.Fatalf("http_only retakeover: %+v", fourth)
	}
	if _, err := os.Lstat(filepath.Join(f.root, "etc/ssl/spug", f.params.SiteID.String(), "current")); !os.IsNotExist(err) {
		t.Fatalf("expected backup current symlink removed, got %v", err)
	}
	f.call("ensure_http01_route")

	// Retry without explicit AuthorizationRevision (legacy/0) on the same vhost also succeeds.
	f2 := setup(t, nginxVhost, false)
	first2 := f2.call("import_baseline")
	f2.write(f2.path, strings.Replace(nginxVhost, "8080", "8089", 1), 0644)
	v4 := discovery.Scan(f2.root).Vhosts[f2.params.LocalVhostID]
	f2.params.ConfigDigest = v4.Site.ConfigDigest
	second2 := f2.call("import_baseline")
	if second2.ConfigDigest != v4.Site.ConfigDigest || second2.SnapshotID == first2.SnapshotID {
		t.Fatalf("same-vhost retakeover without revision failed: %+v", second2)
	}
}

func TestPartialCrashRecoveryAndUnrelatedSiteProtection(t *testing.T) {
	t.Run("unrelated_site_directory_never_overwritten", func(t *testing.T) {
		f := setup(t, nginxVhost, false)
		sentinel := "etc/ssl/spug/" + f.params.SiteID.String() + "/sentinel.txt"
		f.write(sentinel, "unrelated-owner", 0600)
		for attempt := range 2 {
			if _, err := f.dispatch("import_baseline", f.params); err != failure("SITE_DIRECTORY_EXISTS") {
				t.Fatalf("attempt %d: got %v, want SITE_DIRECTORY_EXISTS", attempt, err)
			}
		}
		if got := f.read(sentinel); got != "unrelated-owner" {
			t.Fatalf("unrelated directory overwritten: %q", got)
		}
	})

	t.Run("crash_between_publish_and_save_recovers", func(t *testing.T) {
		f := setup(t, nginxVhost, true)
		f.params.AuthorizationRevision = 1
		v := discovery.Scan(f.root).Vhosts[f.params.LocalVhostID]
		dir := filepath.Join(f.root, f.managed)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		b := binding{
			service: &f.service,
			dir:     dir,
			id:      f.params.BindingID.String(),
			state: state{
				LocalVhostID:          f.params.LocalVhostID,
				InstanceID:            v.Site.InstanceID,
				Domain:                v.Site.Domain,
				Path:                  v.Path,
				SiteID:                f.params.SiteID,
				AuthorizationRevision: f.params.AuthorizationRevision,
			},
		}
		m, err := b.readPair(v.CertFiles, v.KeyFiles, v.Site.Domain)
		if err != nil {
			t.Fatal(err)
		}
		// Simulate crash immediately after publish() before save() writes state.json.
		if err := b.publish(m, false); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, "state.json")); !os.IsNotExist(err) {
			t.Fatalf("unexpected state.json before crash recovery: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "pending.json")); err != nil {
			t.Fatalf("expected pending.json after publish: %v", err)
		}

		// Non-prepare RPCs remain blocked until recovery finishes.
		if _, err := f.dispatch("ensure_http01_route", f.params); err != failure("BINDING_REQUIRED") {
			t.Fatalf("expected BINDING_REQUIRED before recovery, got %v", err)
		}
		// Cross-site tampering during recovery must be rejected.
		wrongSite := f.params
		wrongSite.SiteID = uuid.New()
		if _, err := f.dispatch("import_baseline", wrongSite); err != stale {
			t.Fatalf("expected stale for mismatched site during crash recovery, got %v", err)
		}

		// Retrying import_baseline recovers cleanly and persists state.json.
		recovered := f.call("import_baseline")
		if recovered.SnapshotID == "" || recovered.ConfigDigest != f.params.ConfigDigest || len(recovered.BaselineFingerprint) != 64 {
			t.Fatalf("unexpected recovery result: %+v", recovered)
		}
		if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
			t.Fatalf("state.json missing after recovery: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "pending.json")); !os.IsNotExist(err) {
			t.Fatalf("pending.json left behind after recovery: %v", err)
		}
		f.call("ensure_http01_route")
	})
}

func TestBinSystemctlFallback(t *testing.T) {
	f := setup(t, nginxVhost, false)
	if err := os.Remove(filepath.Join(f.root, "usr/bin/systemctl")); err != nil {
		t.Fatal(err)
	}
	f.write("bin/systemctl", "", 0755)
	i := discovery.Instance{Unit: "nginx", Type: "nginx", MainPID: 41, Config: filepath.Join(f.root, f.path)}
	if err := f.action(i, true, &Result{}); err != nil || !slices.Equal(f.calls, []string{f.root + "/bin/systemctl reload nginx.service"}) {
		t.Fatalf("bin/systemctl fallback failed: %v %v", err, f.calls)
	}

	// Symlink at /usr/bin/systemctl still falls back cleanly to trusted /bin/systemctl.
	if err := os.Symlink("/bin/systemctl", filepath.Join(f.root, "usr/bin/systemctl")); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if err := f.action(i, true, &Result{}); err != nil || !slices.Equal(f.calls, []string{f.root + "/bin/systemctl reload nginx.service"}) {
		t.Fatalf("symlink fallback failed: %v %v", err, f.calls)
	}

	// Untrusted /bin/systemctl is rejected with UNTRUSTED_PROGRAM.
	if err := os.Chmod(filepath.Join(f.root, "bin/systemctl"), 0777); err != nil {
		t.Fatal(err)
	}
	if err := f.action(i, true, &Result{}); err != failure("UNTRUSTED_PROGRAM") {
		t.Fatalf("expected UNTRUSTED_PROGRAM, got %v", err)
	}
}

func TestManualSiteDirectory(t *testing.T) {
	f := setup(t, nginxVhost, false)
	p := Params{SiteID: uuid.New(), BindingID: uuid.New(), AuthorizationRevision: 1, Domain: "*.example.com"}
	path := filepath.Join(f.root, "etc/ssl/spug/_wildcard.example.com")
	f.mode("readonly")
	if _, err := f.dispatch("init_site_dir", p); err != denied {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	f.mode("managed")
	for range 2 {
		out, err := f.dispatch("init_site_dir", p)
		if err != nil || out.Status != "" {
			t.Fatal(out, err)
		}
	}
	if fi, err := os.Lstat(path); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
		t.Fatal(err)
	}
	for _, bad := range []string{"../bad", "/etc/spug", "", "EXAMPLE.org", "*.example.com/test"} {
		p.Domain = bad
		if _, err := f.dispatch("init_site_dir", p); err != invalid {
			t.Fatal(bad, err)
		}
	}
	p.Domain = "link.example.com"
	if err := os.Symlink(path, filepath.Join(filepath.Dir(path), p.Domain)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.dispatch("init_site_dir", p); err == nil {
		t.Fatal("accepted symlink")
	}
}

func TestReactivationAndPanelTrust(t *testing.T) {
	f := setup(t, nginxVhost, true)
	dir := filepath.Dir(filepath.Join(f.root, f.path))
	if err := os.Chmod(dir, 0775); err != nil {
		t.Fatal(err)
	}
	first := f.call("import_baseline")
	f.params.BindingID = uuid.New()
	f.params.AuthorizationRevision = 2
	second := f.call("import_baseline")
	if second.BaselineFingerprint != first.BaselineFingerprint || second.SnapshotID == first.SnapshotID {
		t.Fatal(second)
	}
	if f.trusted(dir + "/../nginx") {
		t.Fatal("traversal")
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if f.trusted(dir) {
		t.Fatal("world writable panel")
	}
}

func TestBaotaReturnPreservesQueryOnlyOnHTTP(t *testing.T) {
	f := setup(t, `server { listen 80; server_name api.example.com; if ($scheme = http) { return 302 https://$host$request_uri; } }`, false)
	f.call("import_baseline")
	f.call("ensure_http01_route")
	f.publish()
	f.call("apply_tls_snippet")
	got := f.read(f.path)
	if !strings.Contains(got, "https://$host$request_uri? redirect;") || strings.Count(got, "$request_uri") != 1 {
		t.Fatal(got)
	}
}

func TestSplitRoutes(t *testing.T) {
	const tlsBlock = "server { listen 443 ssl; server_name api.example.com; ssl_certificate /etc/old.crt; ssl_certificate_key /etc/old.key; }"
	for _, redirect := range []string{
		"if ($server_port != 443) { rewrite ^(.*)$ https://$host$1 permanent; }",
		"if ($scheme = http) { rewrite ^(/.*)$ https://$host$1 permanent; }",
		"if ($scheme = http) { return 301 https://$host$request_uri; }",
		"if ($isRedcert = 1) { rewrite ^(.*)$ https://$host$1 permanent; }",
		"rewrite ^(.*)$ https://$host$1 permanent;",
	} {
		t.Run(redirect, func(t *testing.T) {
			httpBlock := "server { listen 80; server_name api.example.com; " + redirect + " }"
			f := setup(t, tlsBlock, true)
			hp := f.path
			if strings.HasPrefix(redirect, "rewrite") {
				hp = "www/server/panel/vhost/nginx/http.conf"
				f.write(hp, httpBlock, 0644)
			} else {
				f.write(f.path, httpBlock+"\n"+tlsBlock, 0644)
			}
			report := discovery.Scan(f.root).Report
			if len(report.Sites) != 1 || !*report.Sites[0].HTTP01Eligible || report.Sites[0].RecoveryMode != "expired_tls" {
				t.Fatal(report)
			}
			f.params.ConfigDigest = report.Sites[0].ConfigDigest
			f.params.LocalVhostID = report.Sites[0].LocalVhostID
			f.call("import_baseline")
			f.call("ensure_http01_route")
			before := f.read(f.path)
			if strings.Contains(redirect, "return 301") && !strings.Contains(f.read(hp), "https://$host$request_uri? permanent;") {
				t.Fatal("rewrite would append the original query twice", f.read(hp))
			}
			if !strings.Contains(f.read(hp), "(?![.]well-known/acme-challenge/)") || !strings.Contains(f.read(hp), "http01.conf") {
				t.Fatal(f.read(hp))
			}
			f.publish()
			applied := f.call("apply_tls_snippet")
			if strings.Count(f.read(f.path), "listen 443") != 1 || !strings.Contains(f.read(f.path), "tls.conf") {
				t.Fatal(f.read(f.path))
			}
			f.params.SnapshotID = applied.SnapshotID
			f.call("restore_snapshot")
			if f.read(f.path) != before {
				t.Fatal("failed to restore split vhost")
			}
		})
	}
}
