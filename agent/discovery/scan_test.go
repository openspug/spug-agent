package discovery

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	c "github.com/openspug/spug-agent/internal/protocol"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func put(t *testing.T, root, path, text string) string {
	t.Helper()
	file := filepath.Join(root, path)
	check(t, os.MkdirAll(filepath.Dir(file), 0755))
	check(t, os.WriteFile(file, []byte(text), 0644))
	return file
}

func symlink(t *testing.T, root, path, dest string) {
	t.Helper()
	file := filepath.Join(root, path)
	check(t, os.MkdirAll(filepath.Dir(file), 0755))
	check(t, os.Symlink(dest, file))
}

func certificate(t *testing.T, host string, id int64, valid bool) string {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, e)
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(id), NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(-5 * time.Hour), DNSNames: []string{host}}
	if valid {
		leaf.NotAfter = now.Add(time.Hour)
	}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	check(t, e)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
}

func find(t *testing.T, inv Inventory, host string) c.DiscoveredSiteV2 {
	t.Helper()
	for _, site := range inv.Report.Sites {
		if site.Domain == host {
			return site
		}
	}
	t.Fatalf("missing %s in %+v", host, inv.Report)
	return c.DiscoveredSiteV2{}
}

func TestPanelExpiredRecovery(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	check(t, err)
	const host = "panel-api.example.com"
	const certBase = "/www/server/panel/vhost/cert/" + host
	const vhosts = "/www/server/panel/vhost/nginx"
	const bin = "/www/server/nginx/sbin/nginx"
	const conf = "/www/server/nginx/conf/nginx.conf"
	put(t, root, "/www/server/panel/BT-Panel", "")
	put(t, root, conf, "http { include /www/server/panel/vhost/nginx/*.conf; }")
	path := put(t, root, vhosts+"/"+host+".conf", `server {
	listen 80; listen 443 ssl;
	server_name `+host+`;
	include `+vhosts+`/well-known/`+host+`.conf;
	if ($server_port !~ 443){ rewrite ^(/.*)$ https://$host$1 permanent; }
	location ~ /\. { deny all; }
	ssl_certificate `+certBase+`.pem;
	ssl_certificate_key `+certBase+`.key;
	include `+vhosts+`/proxy/`+host+`/*.conf;
}`)
	check(t, os.Chmod(path, 0600))
	wellKnown := put(t, root, vhosts+"/well-known/"+host+".conf", "location ^~ /.well-known/ { allow all; }")
	proxy := put(t, root, vhosts+"/proxy/"+host+"/app.conf", "location ^~ / { proxy_pass http://upstream.example.com; }")
	leaf := certificate(t, host, 1, false)
	cert := put(t, root, certBase+".pem", leaf)
	put(t, root, certBase+"/fullchain.pem", leaf)
	key := put(t, root, certBase+".key", "-----BEGIN PRIVATE KEY-----\nSECRET\n")
	check(t, os.Chmod(key, 0644))
	put(t, root, certBase+"/history/older.crt", certificate(t, host, 2, false))
	symlink(t, root, "/proc/200/exe", bin)
	put(t, root, "/proc/200/cmdline", "nginx: master process "+bin+" -c "+conf)
	put(t, root, "/proc/1/net/tcp", "1: 00000000:01BB 00000000:0000 0A 0 0 0 0 0 1452\n")
	symlink(t, root, "/proc/200/fd/5", "socket:[1452]")
	exe := put(t, root, bin, "not a real binary")
	check(t, os.Chmod(exe, 0755))
	inv := Scan(root)
	site := find(t, inv, host)
	v := inv.Vhosts[site.LocalVhostID]
	if v.Path != path || !slices.Equal(v.CertFiles, []string{cert}) || !slices.Equal(v.KeyFiles, []string{key}) {
		t.Fatalf("unexpected panel file mapping: %+v", v)
	}
	for _, include := range []string{wellKnown, proxy} {
		if !slices.ContainsFunc(v.Directives, func(d Directive) bool { return d.Path == include && d.Name == "location" }) {
			t.Fatalf("missing included location from %s", include)
		}
	}
	i := inv.Instances[site.InstanceID]
	if i.MasterPID != 200 || i.MainPID != 0 || i.Config != filepath.Join(root, conf) || i.Binary != exe || !slices.Equal(i.Listeners, []int{443}) {
		t.Fatalf("runtime %+v", i)
	}
	if len(inv.Report.Services) != 1 || len(inv.Report.Certificates) != 2 || len(inv.Report.Sites) != 1 || inv.Report.SkippedCount != 0 {
		t.Fatalf("%+v", inv.Report)
	}
	if site.RecoveryMode != "expired_tls" || site.CertificateStatus != "expired" || site.PanelType != "bt_panel" || site.ReloadStrategy != "nginx_signal" || site.Conflict != nil || !slices.Equal(site.Domains, []string{host}) || !*site.HTTP01Eligible {
		t.Fatal(site)
	}
	for _, item := range inv.Report.Certificates {
		if !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(item.Fingerprint) || item.NotAfter == nil || item.NotAfter.After(time.Now()) {
			t.Fatal(item)
		}
	}
	raw, e := json.Marshal(inv)
	check(t, e)
	for _, s := range []string{"SECRET", "PRIVATE KEY", "/www/server", "www." + host, "server_name", root} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("leak or invented name %q", s)
		}
	}
}

func TestMissingPanelApache(t *testing.T) {
	root, err := os.OpenRoot("/")
	check(t, err)
	defer root.Close()
	s := scanner{root: "/", fs: root, skips: map[ProbeError]int{}, failures: map[string]bool{}, seen: map[string]bool{}}
	s.Instances = map[string]Instance{}
	if s.binary("/www/server/apache/bin/apachectl", "/www/server/apache/bin/httpd") != "" {
		t.Skip("Baota Apache is installed")
	}
	stub := put(t, t.TempDir(), "www/server/panel/vhost/apache/default.conf", "# template")
	s.instance(Instance{Type: "apache", Config: stub})
	if len(s.Report.Services) != 0 || len(s.Instances) != 0 {
		t.Fatal("registered uninstalled Apache", s.Report.Services)
	}
}

func TestNginxTree(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	check(t, err)
	put(t, root, "/etc/nginx/nginx.conf", "http { include snippets/first.conf; }")
	put(t, root, "/etc/nginx/snippets/first.conf", "include sites-enabled/*;")
	symlink(t, root, "/etc/nginx/sites-enabled/active", "../sites-available/active")
	body := `# } server_name fake.example.com;
server {
	listen 80;
	listen [::]:443 ssl;
	listen 8443 ssl;
	server_name "one.example.com"
		'two.example.com';
	location / { if ($request_method) { set $x "; # { }"; } proxy_pass http://${upstream}; }
	include snippets/dual.conf;
}
server { server_name _; listen 443 ssl; ssl_certificate certs/alt.crt; }
server { listen 80; server_name http.example.com; }
`
	path := put(t, root, "/etc/nginx/sites-available/active", body)
	put(t, root, "/etc/nginx/sites-available/inactive", "server { server_name not-enabled.example.com; }")
	put(t, root, "/etc/nginx/snippets/dual.conf", "ssl_certificate certs/a.crt; ssl_certificate_key a.key; ssl_certificate certs/b.crt; ssl_certificate_key b.key;")
	for _, name := range []string{"a", "b", "alt"} {
		host := "one.example.com"
		if name == "alt" {
			host = "alt.example.com"
		}
		put(t, root, "/etc/nginx/certs/"+name+".crt", certificate(t, host, int64(name[0]), name != "a"))
	}
	inv := Scan(root)
	if len(inv.Report.Sites) != 3 || len(inv.Report.Certificates) != 3 || inv.Report.SkippedCount != 0 {
		t.Fatalf("%+v", inv.Report)
	}
	site := find(t, inv, "one.example.com")
	local := inv.Vhosts[site.LocalVhostID]
	if !slices.Equal(site.Domains, []string{"one.example.com", "two.example.com"}) || !slices.Equal(site.Listeners, []int{80, 443, 8443}) || site.RecoveryMode != "valid_tls" || len(local.KeyFiles) != 2 || len(local.CertFiles) != 2 || local.Path != path || body[local.Open-1] != '{' || body[local.Close] != '}' {
		t.Fatalf("%+v", local)
	}
	if s := find(t, inv, "alt.example.com"); s.RecoveryMode != "valid_tls" || *s.HTTP01Eligible {
		t.Fatal(s)
	}
	if s := find(t, inv, "http.example.com"); s.RecoveryMode != "http_only" || !*s.HTTP01Eligible {
		t.Fatal(s)
	}
	put(t, root, "/etc/nginx/snippets/dual.conf", "ssl_certificate certs/a.crt; ssl_certificate_key a.key;")
	changed := find(t, Scan(root), "one.example.com")
	if changed.ConfigDigest == site.ConfigDigest || changed.LocalVhostID != site.LocalVhostID {
		t.Fatal("digest or identity after include edit", changed)
	}
}

func TestApacheOpenRestyPanelAndCaddy(t *testing.T) {
	root := t.TempDir()
	check(t, os.Chmod(put(t, root, "/usr/sbin/apache2", ""), 0755))
	put(t, root, "/etc/apache2/apache2.conf", "IncludeOptional sites-enabled/*.conf\nIncludeOptional missing/*.conf")
	put(t, root, "/etc/apache2/sites-enabled/main.conf", `<VirtualHost *:443>
ServerName apache.example.com
ServerAlias a.example.com b.example.com
SSLCertificateFile "/etc/cert.pem"
SSLCertificateKeyFile /etc/key.pem
</VirtualHost>`)
	put(t, root, "/etc/cert.pem", certificate(t, "apache.example.com", 1, true))
	put(t, root, "/usr/local/openresty/nginx/conf/nginx.conf", "http { server { server_name resty.example.com; listen 80; } }")
	put(t, root, "/opt/1panel/www/conf.d/one.conf", "server { listen 80; server_name panel.example.com; }")
	put(t, root, "/etc/caddy/Caddyfile", `caddy.example.com, second.example.com {
 reverse_proxy localhost:8080
}
http://plain.example.com {
 respond "hello"
}`)
	inv := Scan(root)
	if inv.Report.SkippedCount != 0 || len(inv.Report.Sites) != 5 {
		t.Fatalf("%+v", inv.Report)
	}
	if s := find(t, inv, "apache.example.com"); s.RecoveryMode != "valid_tls" || s.TargetType != "apache" || len(s.Domains) != 3 || s.ReloadStrategy != "apache_graceful" {
		t.Fatal(s)
	}
	if s := find(t, inv, "resty.example.com"); s.PanelType != "openresty" || s.TargetType != "nginx" {
		t.Fatal(s)
	}
	if s := find(t, inv, "panel.example.com"); s.PanelType != "1panel" || s.TargetType != "nginx" {
		t.Fatal(s)
	}
	if s := find(t, inv, "caddy.example.com"); s.Conflict == nil || *s.Conflict != "caddy_auto_https" || len(s.Domains) != 2 {
		t.Fatal(s)
	}
	if s := find(t, inv, "plain.example.com"); s.Conflict != nil || s.RecoveryMode != "http_only" {
		t.Fatal(s)
	}
}

func TestSkipsAndConflicts(t *testing.T) {
	root := t.TempDir()
	put(t, root, "/etc/nginx/nginx.conf", `http {
		include nginx.conf;
		server { listen 443 ssl; server_name bot.example.com; ssl_certificate /etc/letsencrypt/live/bot.example.com/fullchain.pem; }
		server { listen 80; server_name unrelated.example.com; }
		server { listen 443 ssl; server_name acme.example.com; ssl_certificate /not/found.crt; }
		server { listen 443 ssl; server_name dynamic.example.com; ssl_certificate $host; }
	}`)
	put(t, root, "/etc/letsencrypt/live/bot.example.com/fullchain.pem", certificate(t, "bot.example.com", 1, true))
	put(t, root, "/root/.acme.sh/acme.example.com/acme.example.com.conf", "")
	denied := put(t, root, "/etc/nginx/denied.conf", "server { server_name secret.example.com; }")
	check(t, os.Chmod(denied, 0))
	put(t, root, "/etc/nginx/malformed.conf", "server { server_name bad.example.com;")
	outside := put(t, t.TempDir(), "outside.conf", "server { server_name outside.example.com; }")
	symlink(t, root, "/etc/nginx/sites-enabled/escape", outside)
	inv := Scan(root)
	if s := find(t, inv, "bot.example.com"); s.Conflict == nil || *s.Conflict != "certbot" {
		t.Fatal(s)
	}
	if s := find(t, inv, "acme.example.com"); s.Conflict == nil || *s.Conflict != "acme.sh" || s.RecoveryMode != "unrecoverable" {
		t.Fatal(s)
	}
	if s := find(t, inv, "unrelated.example.com"); s.Conflict != nil {
		t.Fatal(s)
	}
	count := 0
	for _, d := range inv.Report.Diagnostics {
		count += d.Count
	}
	if count != inv.Report.SkippedCount || inv.Report.Status != "partial" || len(inv.Report.Sites) != 4 {
		t.Fatalf("%+v", inv.Report)
	}
	for _, code := range []string{"CONFIG_PERMISSION_DENIED", "CERT_UNREADABLE", "PARSE_ERROR", "INCLUDE_LOOP", "DYNAMIC_CONFIG_UNSUPPORTED"} {
		if !slices.ContainsFunc(inv.Report.Diagnostics, func(d c.DiscoveryDiagnostic) bool { return d.Code == code && d.Count > 0 }) {
			t.Fatal(code, inv.Report.Diagnostics)
		}
	}
}

func TestGeneratedSiblingKeepsOtherVhostIDs(t *testing.T) {
	root := t.TempDir()
	prefix := "http { server { listen 80; server_name first.example.com; }"
	suffix := "server { listen 80; server_name next.example.com; } }"
	put(t, root, "nginx.conf", prefix+suffix)
	before := find(t, Scan(root), "next.example.com")
	put(t, root, "nginx.conf", prefix+"\n# spug:fca075b4-c72d-4991-b467-5226a4672710\nserver { listen 443 ssl; server_name first.example.com; }\n"+suffix)
	inv := Scan(root)
	after := find(t, inv, "next.example.com")
	if before.LocalVhostID != after.LocalVhostID || before.ConfigDigest != after.ConfigDigest || len(inv.Vhosts) != 3 {
		t.Fatalf("inserted managed sibling changed another site's identity: %+v", inv.Report)
	}
}

func TestRuntimePrefixAndHAProxyDirectory(t *testing.T) {
	root := t.TempDir()
	symlink(t, root, "/proc/20/exe", "/usr/sbin/nginx")
	put(t, root, "/proc/20/cmdline", "nginx\x00-p\x00/custom\x00-c\x00conf/actual.conf\x00")
	put(t, root, "/custom/conf/actual.conf", "http { include vhosts/*.inc; }")
	put(t, root, "/custom/vhosts/site.inc", "server { server_name _; ssl_certificate tls/fullchain.pem; }")
	put(t, root, "/custom/tls/fullchain.pem", certificate(t, "prefix.example.com", 2, true))
	put(t, root, "/etc/haproxy/haproxy.cfg", "frontend main\n bind *:8443 ssl crt /etc/haproxy/certs/\n")
	put(t, root, "/etc/haproxy/certs/a.pem", certificate(t, "a.example.com", 3, true))
	put(t, root, "/etc/haproxy/certs/b.pem", certificate(t, "b.example.com", 4, true))
	inv := Scan(root)
	if inv.Report.SkippedCount != 0 || len(inv.Report.Sites) != 3 || len(inv.Report.Certificates) != 3 {
		t.Fatal(inv.Report)
	}
	if s := find(t, inv, "prefix.example.com"); s.RecoveryMode != "valid_tls" || s.TargetType != "nginx" {
		t.Fatal(s)
	}
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if s := find(t, inv, host); s.TargetType != "haproxy" || !slices.Equal(s.Listeners, []int{8443}) {
			t.Fatal(s)
		}
	}
}

func TestUntrustedRuntimePaths(t *testing.T) {
	for _, path := range []string{"/www/server/nginx/sbin/nginx", "/usr/local/nginx/sbin/nginx", "/usr/local/openresty/nginx/sbin/nginx", "/www/server/openresty/nginx/sbin/nginx", "/opt/nginx/sbin/nginx", "/sbin/nginx"} {
		if !program.MatchString(path) {
			t.Error("probe rejected", path)
		}
	}
	for _, path := range []string{"/tmp/forged/nginx", "/usr/bin/sh", "/usr/sbin/nginx -c /tmp/evil", "/usr/sbin/../bin/nginx", "/proc/123/exe"} {
		if program.MatchString(path) {
			t.Fatal("probe accepted", path)
		}
	}
	s := scanner{root: "/", skips: map[ProbeError]int{}, failures: map[string]bool{}}
	path := put(t, t.TempDir(), "nginx.conf", "server { server_name untrusted.example.com; }")
	check(t, os.Chmod(path, 0666))
	if s.trusted(path) {
		t.Fatal("user-writable config accepted for execution")
	}
	p := parser{scanner: &s}
	if nodes, ok := p.file(path); ok || len(nodes) != 0 || s.skips[ProbeError{Code: "UNTRUSTED_CONFIG"}] != 1 {
		t.Fatal("user-writable include accepted", nodes, s.skips)
	}
}

func TestOpenRestyScriptsAndRegex(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	check(t, err)
	const prefix = "/www/server/openresty/nginx"
	bin := put(t, root, prefix+"/sbin/nginx", "")
	check(t, os.Chmod(bin, 0755))
	symlink(t, root, "proc/11/exe", prefix+"/sbin/nginx")
	put(t, root, "proc/11/cmdline", "nginx: master process "+prefix+"/sbin/nginx")
	const raw = `http {
    init_by_lua_block {
        local table = { [1] = { message = "}" } }
        -- don't parse this } or this server { server_name bogus.example.com; }
        local script = [=[ not a block } ]=]
    }
    server {
        server_name real.example.com;
        rewrite ^/([0-9]{4})/([a-z]{2,})/(x{1,3})/ /abc;
        access_by_lua_block { if #ngx.var.uri > 0 then ngx.say("{") end }
        js_content { const obj = {value:'}'} /* } */ }
        perl_set $var { return {'foo' => 'bar'} }
        listen 80;
    }
    server { server_name second.example.com; }
}`
	put(t, root, prefix+"/conf/nginx.conf", raw)
	inv := Scan(root)
	v := inv.Vhosts[find(t, inv, "real.example.com").LocalVhostID]
	find(t, inv, "second.example.com")
	if len(inv.Instances) != 1 || inv.Instances[v.Site.InstanceID].Binary != bin || len(inv.Vhosts) != 2 || inv.Report.SkippedCount != 0 {
		t.Fatalf("%+v %+v", inv.Report, inv.Instances)
	}
	if len(v.Directives) != 6 || v.Directives[1].Args[0] != "^/([0-9]{4})/([a-z]{2,})/(x{1,3})/" || v.Directives[5].Name != "listen" || raw[v.Close] != '}' {
		t.Fatalf("wrong directive boundaries: %+v", v)
	}
	for _, src := range []string{"server { content_by_lua_block { print(1) }", "server { content_by_lua_block { print('}') }", "server { rewrite /a{2,4} /b }"} {
		if _, err := parseBlocks([]byte(src), "bad.conf", false); err == nil {
			t.Errorf("accepted invalid block %q", src)
		}
	}
}

func TestIncludeFailureIsolation(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	check(t, err)
	put(t, root, "etc/nginx/nginx.conf", "http { include conf.d/*.conf; }")
	bin := put(t, root, "sbin/nginx", "")
	check(t, os.Chmod(bin, 0755))
	put(t, root, "etc/nginx/conf.d/bad.conf", "server {")
	put(t, root, "etc/nginx/conf.d/good.conf", "server { server_name safe.example.com; }")
	inv := Scan(root)
	site := find(t, inv, "safe.example.com")
	if len(inv.Report.Diagnostics) != 1 || inv.Report.Diagnostics[0].Code != "PARSE_ERROR" || inv.Instances[site.InstanceID].Binary != bin {
		t.Fatal(inv.Report, inv.Instances)
	}
	put(t, root, "etc/nginx/conf.d/good.conf", "server { server_name blocked.example.com; include missing.inc; } server { server_name safe.example.com; }")
	inv = Scan(root)
	safe := find(t, inv, "safe.example.com")
	if len(inv.Vhosts) != 1 || !slices.Contains(inv.Report.Diagnostics, c.DiscoveryDiagnostic{Code: "UNREADABLE_VHOST", Count: 1}) {
		t.Fatal(inv.Report)
	}
	put(t, root, "etc/nginx/missing.inc", "listen 80;")
	fixed := Scan(root)
	if len(fixed.Vhosts) != 2 || find(t, fixed, "safe.example.com").LocalVhostID != safe.LocalVhostID {
		t.Fatal(fixed.Report)
	}
}

func TestProbeFailuresBoundedAndSanitized(t *testing.T) {
	for msg, want := range map[string]string{
		"nginx: [emerg] bind() to 0.0.0.0:888 failed (13: Permission denied)":  "CONFIG_TEST_BIND_DENIED",
		"BIND() to [::]:443 failed (13: PERMISSION DENIED)":                    "CONFIG_TEST_BIND_DENIED",
		"bind() to [::]:443 failed (98: Address already in use)":               "CONFIG_TEST_FAILED",
		"mkdir() /private/client_body_temp failed (30: Read-only file system)": "CONFIG_TEST_ROFS",
		"open /secret/server.log (13: Permission denied)":                      "CONFIG_TEST_ROFS",
		"host not found in upstream private.example.com":                       "CONFIG_TEST_UPSTREAM_HOST_NOT_FOUND",
		"socket() failed: Address family not supported by protocol":            "CONFIG_TEST_DNS_BLOCKED",
		"invalid configuration PRIVATE KEY":                                    "CONFIG_TEST_FAILED",
	} {
		if got := ConfigTestFailure([]byte(msg), nil).Code; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	buf := output{limit: 4 << 10}
	for _, msg := range []string{strings.Repeat("a", 5000), "host not found in upstream"} {
		if n, err := buf.Write([]byte(msg)); err != nil || n != len(msg) {
			t.Fatal(n, err)
		}
	}
	if len(buf.data) != 4096 || ConfigTestFailure(buf.data, nil).Code != "CONFIG_TEST_FAILED" {
		t.Fatal("stderr beyond limit retained or used")
	}
}

func TestProbeFailureEvidence(t *testing.T) {
	const msg = `nginx: [emerg] host not found in upstream "upstream-api.example.com" in /www/server/panel/vhost/nginx/proxy/panel-portal.example.com/83d34c6a_panel-portal.example.com.conf:6`
	want := ProbeError{Code: "CONFIG_TEST_UPSTREAM_HOST_NOT_FOUND", ErrorFile: "83d34c6a_panel-portal.example.com.conf", ErrorLine: 6, ErrorTarget: "upstream-api.example.com"}
	if got := ConfigTestFailure([]byte(msg), nil); got != want {
		t.Fatal(got)
	}
	if got := ConfigTestFailure([]byte(`host not found in upstream "api.example.com:8080"`), nil); got != (ProbeError{Code: want.Code, ErrorTarget: "api.example.com"}) {
		t.Fatal(got)
	}
	if got := ConfigTestFailure([]byte(msg), context.DeadlineExceeded); got != (ProbeError{Code: "CONFIG_TEST_TIMEOUT"}) {
		t.Fatal(got)
	}
	if got := ConfigTestFailure([]byte("Syntax error on line 100000000 of /etc/httpd/httpd.conf: private data"), nil); got != (ProbeError{Code: "CONFIG_TEST_FAILED", ErrorFile: "httpd.conf", ErrorLine: 100000000}) {
		t.Fatal(got)
	}
	for _, invalid := range []string{
		`host not found in upstream "weird..example" in /secret/file..conf:6`,
		`host not found in upstream "api.example.com:http"`,
		`host not found in upstream "user:password@example.com:8080"`,
		`host not found in upstream "user:password@example.com" in /secret/site.conf:100000001`,
		`host not found in upstream "https://secret.example.com/api" in /tmp/.hidden:10`,
	} {
		if got := ConfigTestFailure([]byte(invalid), nil); got != (ProbeError{Code: want.Code}) {
			t.Fatalf("unsafe diagnostic: %+v", got)
		}
	}
	s := scanner{Inventory: Inventory{ProbeErrors: map[string]ProbeError{}}, skips: map[ProbeError]int{}}
	s.failedProbe("nginx", want)
	s.failedProbe("nginx", want)
	other := want
	other.ErrorLine++
	s.failedProbe("nginx", other)
	other.ErrorTarget = "another.example.com"
	s.failedProbe("nginx", other)
	if s.ProbeErrors["nginx"] != want || s.Report.SkippedCount != 0 || s.Report.Status != "partial" || len(s.skips) != 3 || s.skips[want] != 2 {
		t.Fatal(s.ProbeErrors, s.skips)
	}
}

func TestServiceConfigProbes(t *testing.T) {
	for _, kind := range []string{"postfix", "dovecot", "haproxy"} {
		i := Instance{Type: kind, MasterPID: 17, Unit: kind, Config: "/etc/test.cfg"}
		lookup := func(unit string) string {
			if unit == "postfix" {
				return "0"
			}
			if unit == "postfix@-" || unit == kind {
				return "17"
			}
			t.Fatal(unit)
			return ""
		}
		i.identifyUnit(lookup)
		if i.MainPID != 17 || i.Unit != kind || i.ReloadStrategy != "systemd" {
			t.Fatal(i)
		}
		expected := []string{"-n"}
		if kind == "haproxy" {
			expected = []string{"-c", "-f", i.Config}
		}
		failure := i.checkService(func(bin string, args ...string) (string, ProbeError) {
			if !slices.Equal(args, expected) {
				t.Fatal(args)
			}
			return "", ProbeError{}
		})
		if failure.Code != "" {
			t.Fatal(failure)
		}
		failure = i.checkService(func(string, ...string) (string, ProbeError) { return "", ProbeError{Code: "CONFIG_TEST_FAILED"} })
		s := scanner{Inventory: Inventory{ProbeErrors: map[string]ProbeError{}}, skips: map[ProbeError]int{}}
		s.failedProbe(kind, failure)
		if s.ProbeErrors[kind].Code != "CONFIG_TEST_FAILED" || s.Report.SkippedCount != 0 || s.Report.Status == "partial" {
			t.Fatal(s.Report)
		}
	}
	i := Instance{Type: "postfix", Unit: "postfix", MasterPID: 18}
	i.identifyUnit(func(unit string) string {
		if unit == "postfix" {
			return "0"
		}
		return "17"
	})
	if i.MainPID != 0 {
		t.Fatal("unrelated pid accepted")
	}
}

func TestNginxMasterProcessTitle(t *testing.T) {
	for title, master := range map[string]bool{
		"nginx: master process /www/server/nginx/sbin/nginx": true,
		"openresty: master process /usr/sbin/openresty":      true,
		"nginx: worker process":                              false,
		"nginx: cache manager process":                       false,
		"nginx -t -c nginx.conf":                             false,
		"other: nginx: master process nginx":                 false,
		"nginx: master process nginx: worker process":        false,
	} {
		if nginxMasterTitle([]byte(title)) != master {
			t.Errorf("unexpected process classification %q", title)
		}
	}
}

func TestHTTPOnlyPanelDriftKeepsIdentity(t *testing.T) {
	root := t.TempDir()
	original := "server { listen 80; server_name panel.example.com; }"
	const file = "/opt/1panel/www/conf.d/site.conf"
	put(t, root, file, original)
	before := find(t, Scan(root), "panel.example.com")
	put(t, root, "/etc/spug/managed/target/http01.conf", "location ^~ /.well-known/acme-challenge/ { root /var/lib/spug-http01/target; }")
	put(t, root, file, strings.Replace(original, "{", "{ include /etc/spug/managed/target/http01.conf;", 1))
	after := find(t, Scan(root), "panel.example.com")
	put(t, root, file, "# updated by panel\n"+original)
	drift := find(t, Scan(root), "panel.example.com")
	if before.LocalVhostID != after.LocalVhostID || before.LocalVhostID != drift.LocalVhostID || before.ConfigDigest == after.ConfigDigest || after.RecoveryMode != "http_only" || drift.RecoveryMode != "http_only" {
		t.Fatal(before, after, drift)
	}
}

func TestPanelAdminExcludesWebWorkers(t *testing.T) {
	if panelAdmin("www") || panelAdmin("www-data") || !panelAdmin("btpanel") || !panelAdmin("1panel") {
		t.Fatal("panel path UID and writable GID must identify dedicated panel administrators")
	}
}

func TestSystemAndInactiveApache(t *testing.T) {
	root := t.TempDir()
	var body strings.Builder
	for _, name := range []string{"_", "localhost", "127.0.0.1", "::1", "172.18.0.1", "phpmyadmin", "default"} {
		body.WriteString("server {listen 80;server_name " + name + ";}\n")
	}
	body.WriteString("server {listen 443 ssl;server_name web.example.com;ssl_certificate /etc/default.crt;}")
	put(t, root, "etc/default.crt", certificate(t, "other.example.com", 9, true))
	put(t, root, "etc/nginx/nginx.conf", body.String())
	for _, path := range []string{"www/server/panel/vhost/apache/web.conf", "etc/apache2/apache2.conf", "etc/httpd/conf/httpd.conf"} {
		put(t, root, path, "<VirtualHost *:443>\nServerName mirror.example.com\n</VirtualHost>")
	}
	report := Scan(root).Report
	if report.Status != "completed" || report.SkippedCount != 0 || len(report.Sites) != 1 || report.Sites[0].CertificateStatus != "hostname_mismatch" || report.Sites[0].RecoveryMode != "unrecoverable" {
		t.Fatal(report)
	}
}
