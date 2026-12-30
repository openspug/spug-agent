package helper

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/openspug/spug-agent/agent/discovery"
)

const challenge = "/.well-known/acme-challenge/"

func (b *binding) httpSnippet(apache bool) []byte {
	root := "/var/lib/spug-http01/" + b.id
	if apache {
		return []byte(fmt.Sprintf(`<IfModule mod_proxy.c>
    ProxyPass /.well-known/acme-challenge/ !
</IfModule>
<IfModule mod_rewrite.c>
    RewriteRule ^/?[.]well-known/acme-challenge/ - [END]
    <Location "/.well-known/acme-challenge/">
        RewriteEngine Off
    </Location>
</IfModule>
Alias /.well-known/acme-challenge/ "%[1]s"
<Directory "%[1]s">
    Options -Indexes -FollowSymLinks
    Require all granted
</Directory>
`, root+challenge))
	}
	return []byte(fmt.Sprintf(`location ^~ /.well-known/acme-challenge/ {
    root %s;
    disable_symlinks on;
    default_type text/plain;
    try_files $uri =404;
}
`, root))
}

func (b *binding) tlsSnippet(apache bool) []byte {
	dir := "/etc/ssl/spug/" + b.SiteID.String() + "/current/"
	if apache {
		return []byte("SSLCertificateFile " + dir + "fullchain.pem\nSSLCertificateKeyFile " + dir + "privkey.pem\n")
	}
	return []byte("ssl_certificate " + dir + "fullchain.pem;\nssl_certificate_key " + dir + "privkey.pem;\n")
}

func (b *binding) include(kind string, apache bool) string {
	path := "/etc/spug/managed/" + b.id + "/" + kind + ".conf"
	if apache {
		return "Include " + path
	}
	return "include " + path + ";"
}

func hasInclude(v discovery.Vhost, line string) bool {
	want := strings.TrimSuffix(strings.Fields(line)[1], ";")
	for _, d := range v.Directives {
		if d.Path == v.Path && d.Name == "include" && len(d.Args) == 1 && d.Args[0] == want {
			return true
		}
	}
	return false
}

type edit struct {
	start, end int
	text       string
}

func applyEdits(raw []byte, start, end int, edits []edit) ([]byte, error) {
	slices.SortStableFunc(edits, func(a, b edit) int {
		if a.start == b.start {
			return a.end - b.end
		}
		return a.start - b.start
	})
	var buf bytes.Buffer
	for _, e := range edits {
		if e.start < start || e.end < e.start || e.end > end {
			return nil, unsafe
		}
		buf.Write(raw[start:e.start])
		buf.WriteString(e.text)
		start = e.end
	}
	buf.Write(raw[start:end])
	return buf.Bytes(), nil
}

func redirect(d discovery.Directive) bool {
	return d.Name == "return" && len(d.Args) == 2 && (d.Args[0] == "301" || d.Args[0] == "302") && strings.HasPrefix(d.Args[1], "https://")
}

// This Baota server-level rewrite runs before nginx selects the challenge location.
const baotaCondition = `if\s*\(\s*\$(?:server_port\s*(?:!~|!=)\s*443|scheme\s*=\s*http|isRedcert(?:\s*=\s*1)?)\s*\)\s*\{\s*`
const excludeChallenge = "^(/(?![.]well-known/acme-challenge/).*)$"

var baotaRedirect = regexp.MustCompile(`^(?:` + baotaCondition + `)?rewrite\s+(\^\(/?\.\*\)\$)\s+https://\$(?:host|server_name)(?:\$1|\$request_uri\??)\s+(?:permanent|redirect)\s*;\s*\}?$`)
var baotaReturn = regexp.MustCompile(`^` + baotaCondition + `(return\s+(301|302)\s+(https://\$(?:host|server_name)\$request_uri)\s*;)\s*\}$`)

func routeEdits(v discovery.Vhost, raw []byte, include string) ([]edit, error) {
	if !slices.Contains(v.Site.Listeners, 80) {
		return nil, failure("HTTP01_NO_LISTENER")
	}
	var edits []edit
	hasLocation := slices.ContainsFunc(v.Directives, func(d discovery.Directive) bool { return d.Name == "location" })
	for _, d := range v.Directives {
		if (d.Name == "if" || d.Name == "rewrite") && d.Path == v.Path && d.Start >= v.Open && d.End <= v.Close {
			line := string(raw[d.Start:d.End])
			if match := baotaRedirect.FindStringSubmatch(line); match != nil {
				edits = append(edits, edit{d.Start, d.End, strings.Replace(line, match[1], excludeChallenge, 1)})
				continue
			}
			if match := baotaReturn.FindStringSubmatch(line); match != nil {
				flag := "permanent"
				if match[2] == "302" {
					flag = "redirect"
				}
				// $request_uri already includes the query. Suppress nginx's automatic append.
				rewrite := "rewrite " + excludeChallenge + " " + match[3] + "? " + flag + ";"
				edits = append(edits, edit{d.Start, d.End, strings.Replace(line, match[1], rewrite, 1)})
				continue
			}
		}
		if !redirect(d) {
			continue
		}
		if d.Path != v.Path || d.Start < v.Open || d.End > v.Close {
			return nil, unsafe
		}
		original := string(raw[d.Start:d.End])
		wrapped := "location / { " + original + " }"
		// A plain location / changes routing if other locations already
		// exist. In that case preserve the server-phase return for every
		// non-challenge request, including requests matched by regexes.
		if hasLocation {
			wrapped = `if ($uri !~ "^/[.]well-known/acme-challenge/") { ` + original + " }"
		}
		edits = append(edits, edit{d.Start, d.End, wrapped})
	}
	if !hasInclude(v, include) {
		edits = append(edits, edit{v.Open, v.Open, "\n    " + include + "\n"})
	}
	return edits, nil
}

func certEdits(v discovery.Vhost, include string) ([]edit, error) {
	var edits []edit
	for _, d := range v.Directives {
		switch d.Name {
		case "ssl_certificate", "ssl_certificate_key", "sslcertificatefile", "sslcertificatekeyfile", "sslcertificatechainfile":
			// Never edit a shared include or inherited global default.
			if d.Path != v.Path || d.Start < v.Open || d.End > v.Close {
				return nil, failure("SHARED_CERT_DIRECTIVE")
			}
			edits = append(edits, edit{d.Start, d.End, include})
			include = ""
		}
	}
	if include != "" {
		edits = append(edits, edit{v.Open, v.Open, "\n    " + include + "\n"})
	}
	return edits, nil
}

var apacheListen = regexp.MustCompile(`:80(\s|>)`)
var nginxListen = regexp.MustCompile(`^([0-9a-fA-F.\[\]:*]+:)?80$`)

// Clone the authorized HTTP block only after the new release is present. A
// distinct marker associates the generated sibling with this binding.
func (b *binding) clone(v discovery.Vhost, raw []byte, apache bool) (string, error) {
	tls := b.include("tls", apache)
	http := b.include("http01", apache)
	var edits []edit
	listeners := 0
	if apache {
		header := raw[v.Start:v.Open]
		if !apacheListen.Match(header) {
			return "", unsafe
		}
		edits = append(edits, edit{v.Start, v.Open, string(apacheListen.ReplaceAll(header, []byte(":443$1")))})
		tls = "SSLEngine on\n    " + tls
	}
	for _, d := range v.Directives {
		if d.Path != v.Path {
			continue
		}
		if d.Start < v.Open || d.End > v.Close {
			return "", unsafe
		}
		line := string(raw[d.Start:d.End])
		switch {
		case d.Name == "listen" && !apache && len(d.Args) > 0:
			addr := d.Args[0]
			if !nginxListen.MatchString(addr) {
				return "", failure("UNSUPPORTED_HTTP_LISTENER")
			}
			listeners++
			edits = append(edits, edit{d.Start, d.End, "listen " + strings.TrimSuffix(addr, "80") + "443 ssl;"})
		case d.Name == "sslengine" || redirect(d) || line == http ||
			baotaRedirect.MatchString(strings.Replace(line, excludeChallenge, "^(/.*)$", 1)) || baotaReturn.MatchString(line) ||
			strings.HasPrefix(line, `if ($uri !~ "^/[.]well-known/acme-challenge/") { return `) ||
			strings.HasPrefix(line, "location / { return 301 https://") || strings.HasPrefix(line, "location / { return 302 https://"):
			edits = append(edits, edit{d.Start, d.End, ""})
		}
	}
	if !apache && listeners == 0 {
		tls = "listen 443 ssl;\n    " + tls
	}
	edits = append(edits, edit{v.Open, v.Open, "\n    " + tls + "\n"})
	block, err := applyEdits(raw, v.Start, v.End, edits)
	return "\n# spug:" + b.id + "\n" + string(block) + "\n", err
}

func (b *binding) render(before snapshot, v discovery.Vhost, all map[string]discovery.Vhost, http, tls bool) (snapshot, error) {
	apache := v.Site.TargetType == "apache"
	next := before
	var edits []edit
	raw := before.Original
	if http {
		next.HTTP = b.httpSnippet(apache)
		route, source := v, raw
		if b.HTTPID != "" {
			if v.HTTPPeer == nil || v.HTTPPeer.Site.LocalVhostID != b.HTTPID {
				return snapshot{}, stale
			}
			route = *v.HTTPPeer
			if b.HTTPPath != "" {
				if route.Path != b.HTTPPath || sha256.Sum256(before.Peer) != route.FileDigest {
					return snapshot{}, stale
				}
				source = before.Peer
			} else if route.Path != b.Path {
				return snapshot{}, stale
			}
		}
		changes, err := routeEdits(route, source, b.include("http01", apache))
		if err != nil {
			return snapshot{}, err
		}
		if b.HTTPPath != "" {
			next.Peer, err = applyEdits(source, 0, len(source), changes)
			if err != nil {
				return snapshot{}, err
			}
		} else {
			edits = append(edits, changes...)
		}
	}
	if tls {
		next.TLS = b.tlsSnippet(apache)
		line := b.include("tls", apache)
		target := v
		if b.RecoveryMode == "http_only" {
			target = discovery.Vhost{}
			for _, candidate := range all {
				if candidate.Site.InstanceID != b.InstanceID || !slices.Contains(candidate.Site.Domains, b.Domain) || !slices.Contains(candidate.Site.Listeners, 443) {
					continue
				}
				if candidate.Path != b.Path || !bytes.HasSuffix(raw[:candidate.Start], []byte("# spug:"+b.id+"\n")) {
					return snapshot{}, failure("HTTPS_ALREADY_CONFIGURED")
				}
				target = candidate
			}
		}
		if target.Path == "" {
			clone, err := b.clone(v, raw, apache)
			if err != nil {
				return snapshot{}, err
			}
			// Keep the generated sibling in the same enclosing http/IfModule
			// context even when the vhost lives inside the main config file.
			edits = append(edits, edit{v.End, v.End, clone})
		} else if !hasInclude(target, line) {
			changes, err := certEdits(target, line)
			if err != nil {
				return snapshot{}, err
			}
			edits = append(edits, changes...)
		}
	}
	var err error
	next.Original, err = applyEdits(raw, 0, len(raw), edits)
	return next, err
}

func (b *binding) update(method string, repair bool, v discovery.Vhost, i discovery.Instance, all map[string]discovery.Vhost) (Result, error) {
	var out Result
	before, err := b.capture()
	if err != nil || sha256.Sum256(before.Original) != v.FileDigest {
		return out, stale
	}
	drift := method == "check_drift"
	http := b.HTTP || method == "ensure_http01_route"
	tls := b.TLS || method == "apply_tls_snippet"
	after, err := b.render(before, v, all, http, tls)
	changed := !bytes.Equal(before.Peer, after.Peer) || !bytes.Equal(before.Original, after.Original) || !bytes.Equal(before.HTTP, after.HTTP) || !bytes.Equal(before.TLS, after.TLS)
	if drift {
		if err == nil && !changed {
			out.Status = "ok"
			return out, nil
		}
		out.Status = "detected"
		if !repair {
			return out, nil
		}
		out.Status = "failed"
	}
	if err != nil {
		return out, err
	}
	if tls && !b.currentReady(v.Site.Domains) {
		return out, failure("RELEASE_NOT_READY")
	}
	if err = b.managed(); err != nil {
		return out, err
	}
	reload := method != "apply_tls_snippet"
	if reload && !changed {
		return out, nil
	}
	if method == "ensure_http01_route" {
		if err = b.action(i, false, &out); err != nil {
			return out, err
		}
	}
	current, err := readRegular(b.Path, 4<<20)
	if err != nil || sha256.Sum256(current) != v.FileDigest {
		return out, stale
	}
	if b.HTTPPath != "" {
		current, e := readRegular(b.HTTPPath, 4<<20)
		if e != nil || !bytes.Equal(current, before.Peer) {
			return out, stale
		}
		before.PeerDigest = sha256.Sum256(after.Peer)
	}
	before.AppliedDigest = sha256.Sum256(after.Original)
	if out.SnapshotID, err = b.snapshot(before); err != nil {
		return out, err
	}
	if err = b.write(after); err == nil {
		err = b.action(i, false, &out)
	}
	didReload := err == nil && reload
	if didReload {
		err = b.action(i, true, &out)
	}
	if err == nil {
		b.HTTP, b.TLS = http, tls
		err = b.save()
	}
	if err != nil {
		if b.write(before) != nil {
			return out, failure("RESTORE_FAILED")
		}
		if didReload && (b.action(i, false, &Result{}) != nil || b.action(i, true, &Result{}) != nil) {
			return out, failure("RESTORE_FAILED")
		}
		if drift {
			return out, failure("DRIFT_REPAIR_FAILED")
		}
		return out, err
	}
	if drift {
		out.Status = "repaired"
	}
	return out, nil
}
