package discovery

import (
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
	const host = "huamu-micro-api.yanglaoguanjia.cn"
	const certDir = "/www/server/panel/vhost/cert/" + host
	const bin = "/www/server/nginx/sbin/nginx"
	const conf = "/www/server/nginx/conf/nginx.conf"
	put(t, root, "/www/server/panel/BT-Panel", "")
	put(t, root, conf, "http { include /www/server/panel/vhost/nginx/*.conf; }")
	put(t, root, "/www/server/panel/vhost/nginx/"+host+".conf", `server {
	listen 80; listen 443 ssl;
	server_name `+host+`;
	location ~ /\. { deny all; }
	ssl_certificate `+certDir+`/fullchain.pem;
	ssl_certificate_key `+certDir+`/privkey.pem;
}`)
	leaf := certificate(t, host, 1, false)
	put(t, root, certDir+"/fullchain.pem", leaf)
	put(t, root, certDir+"/copy.pem", leaf)
	put(t, root, certDir+"/privkey.pem", "-----BEGIN PRIVATE KEY-----\nSECRET\n")
	put(t, root, certDir+"/history/older.crt", certificate(t, host, 2, false))
	symlink(t, root, "/proc/200/exe", bin)
	put(t, root, "/proc/200/cmdline", "nginx: master process "+bin+" -c "+conf)
	put(t, root, "/proc/1/net/tcp", "1: 00000000:01BB 00000000:0000 0A 0 0 0 0 0 1452\n")
	symlink(t, root, "/proc/200/fd/5", "socket:[1452]")
	exe := put(t, root, bin, "not a real binary")
	check(t, os.Chmod(exe, 0755))
	inv := Scan(root)
	site := find(t, inv, host)
	i := inv.Instances[site.InstanceID]
	if i.MainPID != 0 || i.Config != filepath.Join(root, conf) || i.Binary != exe || !slices.Equal(i.Listeners, []int{443}) {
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
	for _, path := range []string{"/tmp/forged/nginx", "/usr/bin/sh", "/usr/sbin/nginx -c /tmp/evil", "/usr/sbin/../bin/nginx", "/proc/123/exe"} {
		if program.MatchString(path) {
			t.Fatal("probe accepted", path)
		}
	}
	s := scanner{root: "/"}
	path := put(t, t.TempDir(), "nginx.conf", "server { server_name untrusted.example.com; }")
	check(t, os.Chmod(path, 0666))
	if s.trusted(path) {
		t.Fatal("user-writable config accepted for execution")
	}
}

func TestHTTPOnlyPanelDriftKeepsIdentity(t *testing.T) {
	root := t.TempDir()
	original := "server { listen 80; server_name panel.example.com; }"
	const file = "/opt/1panel/www/conf.d/site.conf"
	put(t, root, file, original)
	before := find(t, Scan(root), "panel.example.com")
	put(t, root, "/etc/spug/managed/target/http01.conf", "location ^~ /.well-known/acme-challenge/ { root /var/lib/spug-agent/http01/target; }")
	put(t, root, file, strings.Replace(original, "{", "{ include /etc/spug/managed/target/http01.conf;", 1))
	after := find(t, Scan(root), "panel.example.com")
	put(t, root, file, "# updated by panel\n"+original)
	drift := find(t, Scan(root), "panel.example.com")
	if before.LocalVhostID != after.LocalVhostID || before.LocalVhostID != drift.LocalVhostID || before.ConfigDigest == after.ConfigDigest || after.RecoveryMode != "http_only" || drift.RecoveryMode != "http_only" {
		t.Fatal(before, after, drift)
	}
}
