package discovery

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	c "github.com/openspug/spug-agent/internal/protocol"
)

func (s *scanner) tool(name string) {
	if name != "" && !slices.Contains(s.Conflicts, name) {
		s.Conflicts = append(s.Conflicts, name)
	}
}

func conflict(path string) string {
	switch {
	case strings.Contains(path, "/letsencrypt/"):
		return "certbot"
	case strings.Contains(path, "/.acme.sh/") || strings.Contains(path, "/acme.sh/"):
		return "acme.sh"
	}
	return ""
}

func isCertificate(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	if strings.HasPrefix(name, "privkey") || strings.HasSuffix(name, "key.pem") || strings.HasPrefix(name, "chain") || strings.HasPrefix(name, "ca-") || strings.Contains(name, "dhparam") {
		return false
	}
	switch filepath.Ext(name) {
	case ".pem", ".crt", ".cer":
		return true
	}
	return false
}

func names(values []string) []string {
	var out []string
	for _, v := range values {
		if d, e := c.NormalizeDomain(v); e == nil && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

// A combined PEM may start with a key. Only the first public leaf is retained.
func (s *scanner) certificate(path, source string) *x509.Certificate {
	if cert, ok := s.certs[path]; ok {
		return cert
	}
	s.certs[path] = nil
	raw, err := s.read(path, 1<<20)
	if err == nil {
		for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, e := x509.ParseCertificate(block.Bytes)
			if e != nil {
				break
			}
			if cert.IsCA {
				return nil
			}
			fp := digest(cert.Raw)
			s.certs[path] = cert
			if !s.prints[fp] {
				s.prints[fp] = true
				issuer := cert.Issuer.String()
				if len(issuer) > 256 || strings.ContainsAny(issuer, "\x00\r\n") || strings.Contains(issuer, "PRIVATE KEY") {
					issuer = ""
				}
				item := c.DiscoveredCertificate{Fingerprint: fp, Serial: c.FormatSerial(cert.SerialNumber), Issuer: issuer, SANs: names(cert.DNSNames), NotAfter: &cert.NotAfter, SourceKind: source}
				s.Report.Certificates = append(s.Report.Certificates, item)
			}
			return cert
		}
	}
	s.skip("CERT_UNREADABLE", path)
	return nil
}

func port(value string) int {
	if i := strings.LastIndexByte(value, ':'); i >= 0 {
		value = value[i+1:]
	}
	n, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return 0
	}
	return int(n)
}

func (p *parser) vhost(n node, defaults []node) {
	inheritsTLS := slices.ContainsFunc(n.children, func(d node) bool {
		return d.Name == "listen" && (slices.Contains(d.Args, "ssl") || slices.Contains(d.Args, "quic")) ||
			(d.Name == "ssl" || d.Name == "sslengine") && len(d.Args) > 0 && strings.EqualFold(d.Args[0], "on")
	})
	if inheritsTLS && !slices.ContainsFunc(n.children, func(d node) bool { return certDirective(d.Name) }) {
		n.children = append(n.children, defaults...)
	}
	v := p.local(n)
	var domains []string
	tls, dynamic := false, false
	if n.Name == "virtualhost" {
		for _, addr := range n.Args {
			v.Site.Listeners = append(v.Site.Listeners, port(addr))
		}
	}
	for _, d := range n.children {
		if strings.HasPrefix(d.Name, "ssl_certificate_by_lua") {
			dynamic = true
			tls = true
		}
		if len(d.Args) == 0 {
			continue
		}
		value := d.Args[0]
		switch d.Name {
		case "listen":
			v.Site.Listeners = append(v.Site.Listeners, port(value))
			tls = tls || slices.Contains(d.Args, "ssl") || slices.Contains(d.Args, "quic")
		case "server_name", "serveralias":
			domains = append(domains, d.Args...)
			for _, a := range d.Args {
				if strings.Contains(a, "$") || strings.HasPrefix(a, "~") {
					dynamic = true
				}
			}
		case "servername":
			domains = append(domains, strings.SplitN(value, ":", 2)[0])
		case "ssl", "sslengine":
			tls = tls || strings.EqualFold(value, "on")
		case "ssl_certificate", "sslcertificatefile":
			tls = true
			if file := p.reference(value, d.Path); file != "" {
				v.CertFiles = append(v.CertFiles, file)
			} else {
				dynamic = true
			}
		case "ssl_certificate_key", "sslcertificatekeyfile":
			if file := p.reference(value, d.Path); file != "" {
				v.KeyFiles = append(v.KeyFiles, file)
			} else {
				dynamic = true
			}
		}
	}
	if dynamic {
		p.skip("DYNAMIC_CONFIG_UNSUPPORTED", n.Path)
	}
	if len(v.Site.Listeners) == 0 && p.inst.Type == "nginx" {
		v.Site.Listeners = []int{80}
	}
	p.record(v, domains, tls, dynamic)
}

// Keep later approved vhosts stable when the helper adds an HTTPS sibling
// inside an http block. Only the exact locally generated marker is special.
func (p *parser) localID(v Vhost) string {
	const marker = "# spug:"
	key := v.Path
	const size = len(marker) + 36 + 1
	if v.Start >= size {
		line := string(p.files[v.Path][v.Start-size : v.Start])
		if strings.HasPrefix(line, marker) && strings.HasSuffix(line, "\n") {
			id := line[len(marker) : len(line)-1]
			if parsed, err := uuid.Parse(id); err == nil && parsed.String() == id {
				key += "\x00" + id
			}
		}
	}
	idx := p.ordinals[key]
	p.ordinals[key]++
	return digest([]byte(p.inst.ID + "\x00" + key + "\x00" + strconv.Itoa(idx)))
}

func (p *parser) record(v Vhost, domains []string, tls, dynamic bool) {
	s := &v.Site
	s.TargetType = p.inst.Type
	s.InstanceID = p.inst.ID
	s.ReloadStrategy = p.inst.ReloadStrategy
	s.PanelType = install(v.Path)
	if s.PanelType == "standard" {
		s.PanelType = install(p.inst.Config)
	}
	s.LocalVhostID = p.localID(v)
	s.Domains = names(domains)
	slices.Sort(s.Listeners)
	s.Listeners = slices.Compact(slices.DeleteFunc(s.Listeners, func(v int) bool { return v == 0 }))
	tls = tls || len(v.CertFiles) > 0 || slices.Contains(s.Listeners, 443) || slices.Contains(s.Listeners, 8443)
	var sans []string
	var best *x509.Certificate
	now := time.Now()
	for i, path := range v.CertFiles {
		manager := conflict(path)
		if real, err := p.resolve(path); err == nil {
			v.CertFiles[i] = real
			if manager == "" {
				manager = conflict(real)
			}
		}
		if manager != "" {
			s.Conflict = &manager
		}
		cert := p.certificate(path, "configured")
		if cert == nil {
			continue
		}
		sans = append(sans, cert.DNSNames...)
		if len(s.Domains) > 0 && cert.VerifyHostname(s.Domains[0]) != nil {
			continue
		}
		if best == nil || (now.Before(best.NotBefore) || !now.Before(best.NotAfter)) && !now.Before(cert.NotBefore) && now.Before(cert.NotAfter) {
			best = cert
			// The helper imports one baseline. Keep the selected certificate
			// and its key together when one of two algorithms has expired.
			if i > 0 && len(v.CertFiles) == len(v.KeyFiles) {
				v.CertFiles[0], v.CertFiles[i] = v.CertFiles[i], v.CertFiles[0]
				v.KeyFiles[0], v.KeyFiles[i] = v.KeyFiles[i], v.KeyFiles[0]
			}
		}
	}
	for i, path := range v.KeyFiles {
		if real, err := p.resolve(path); err == nil {
			v.KeyFiles[i] = real
		}
	}
	if len(s.Domains) == 0 {
		s.Domains = names(sans)
	}
	if len(s.Domains) == 0 {
		return
	}
	s.Domain = s.Domains[0]
	if best != nil && best.VerifyHostname(s.Domain) != nil {
		best = nil
	}
	for _, name := range s.Domains {
		if manager := p.conflicts[name]; s.Conflict == nil && manager != "" {
			s.Conflict = &manager
		}
	}
	if s.Conflict != nil {
		p.tool(*s.Conflict)
	}
	s.TLSMode, s.CertificateStatus, s.RecoveryMode = "http", "none", "http_only"
	if tls {
		s.TLSMode, s.CertificateStatus, s.RecoveryMode = "https", "unavailable", "unrecoverable"
		if best == nil && len(sans) > 0 {
			s.CertificateStatus = "hostname_mismatch"
		}
		if best != nil {
			s.NotAfter = &best.NotAfter
			switch {
			case now.Before(best.NotBefore):
				s.CertificateStatus = "not_yet_valid"
			case now.Before(best.NotAfter):
				s.CertificateStatus, s.RecoveryMode = "valid", "valid_tls"
			default:
				s.CertificateStatus, s.RecoveryMode = "expired", "expired_tls"
			}
		}
	}
	if dynamic {
		s.RecoveryMode = "unrecoverable"
	}
	switch {
	case p.inst.Type != "nginx" && p.inst.Type != "apache":
		s.HTTP01State = "unsupported"
	case c.HasWildcard(s.Domains):
		s.HTTP01State = "wildcard_requires_dns"
	case !slices.Contains(s.Listeners, 80):
		s.HTTP01State = "no_port_80_listener"
	case dynamic:
		s.HTTP01State = "dynamic_config"
	default:
		s.HTTP01State = "candidate"
	}
	s.HTTP01Eligible = new(s.HTTP01State == "candidate")
	p.Vhosts[s.LocalVhostID] = v
	p.Report.Sites = append(p.Report.Sites, *s)
}

func (p *parser) caddy(nodes []node) {
	auto := true
	for _, n := range nodes {
		if n.Name == "" {
			for _, d := range n.children {
				if d.Name == "auto_https" && slices.Contains(d.Args, "off") {
					auto = false
				}
			}
			continue
		}
		if strings.HasPrefix(n.Name, "(") || n.Name == "import" {
			continue
		}
		if n.open == 0 && len(nodes) > 1 {
			continue
		}
		v := p.local(n)
		var domains []string
		automatic := false
		for _, addr := range append([]string{n.Name}, n.Args...) {
			for _, host := range strings.Split(addr, ",") {
				scheme, name, ok := strings.Cut(host, "://")
				if !ok {
					scheme, name = "", host
				}
				num := port(name)
				if num == 0 {
					num = 443
					if scheme == "http" {
						num = 80
					}
				}
				if num != 80 && scheme != "http" && auto {
					automatic = true
				}
				domains = append(domains, strings.SplitN(name, ":", 2)[0])
				v.Site.Listeners = append(v.Site.Listeners, num)
			}
		}
		for _, d := range n.children {
			if d.Name == "tls" && len(d.Args) == 2 {
				automatic = false
				v.CertFiles = append(v.CertFiles, p.reference(d.Args[0], d.Path))
				v.KeyFiles = append(v.KeyFiles, p.reference(d.Args[1], d.Path))
			}
		}
		if automatic {
			v.Site.Conflict = new("caddy_auto_https")
		}
		p.record(v, domains, automatic, false)
	}
}

func (p *parser) other(path string, data []byte) {
	v := Vhost{Path: path, End: len(data)}
	v.Site.ConfigDigest = digest(data)
	var domains []string
	flush := func() {
		if len(domains) > 0 || len(v.CertFiles) > 0 {
			p.record(v, domains, true, false)
			domains = nil
			v.CertFiles = nil
			v.Site.Listeners = nil
		}
	}
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(strings.ReplaceAll(line, "=", " "))
		if len(f) < 2 {
			continue
		}
		value := strings.Trim(f[1], "<\"'")
		switch strings.ToLower(f[0]) {
		case "myhostname", "local_name":
			if len(domains) > 0 {
				flush()
			}
			domains = append(domains, value)
		case "smtpd_tls_cert_file", "smtpd_tls_chain_files", "ssl_cert", "ssl_server_cert_file":
			if file := p.reference(value, path); file != "" {
				v.CertFiles = append(v.CertFiles, file)
			}
		case "bind":
			for i, arg := range f {
				if arg != "crt" || i+1 >= len(f) {
					continue
				}
				file := p.reference(strings.Trim(f[i+1], "\"'"), path)
				files := []string{file}
				if real, err := p.resolve(file); err == nil {
					if info, err := os.Stat(real); err == nil && info.IsDir() {
						entries, err := os.ReadDir(real)
						if err != nil {
							p.skip("CERT_UNREADABLE", file)
						}
						files = nil
						for _, entry := range entries {
							if !entry.IsDir() && isCertificate(entry.Name()) {
								files = append(files, filepath.Join(real, entry.Name()))
							}
						}
					}
				}
				for _, f := range files {
					v.CertFiles = []string{f}
					v.Site.Listeners = []int{port(value)}
					flush()
				}
			}
		}
	}
	flush()
}

// Pair only unambiguous siblings on the same instance. The public identity
// stays with TLS and the approval digest covers both configuration blocks.
func (s *scanner) pairListeners() {
	type key struct{ instance, domain string }
	groups := map[key][]Vhost{}
	for _, v := range s.Vhosts {
		if v.Site.TargetType != "nginx" && v.Site.TargetType != "apache" {
			continue
		}
		k := key{v.Site.InstanceID, v.Site.Domain}
		groups[k] = append(groups[k], v)
	}
	hidden := map[string]bool{}
	for _, group := range groups {
		if len(group) != 2 {
			continue
		}
		h, t := group[0], group[1]
		if h.Site.TLSMode == "https" {
			h, t = t, h
		}
		if h.Site.TLSMode != "http" || h.Site.RecoveryMode != "http_only" || !slices.Contains(h.Site.Listeners, 80) ||
			!slices.Contains(t.Site.Listeners, 443) || slices.Contains(t.Site.Listeners, 80) || !slices.Equal(h.Site.Domains, t.Site.Domains) {
			continue
		}
		t.HTTPPeer = &h
		t.Site.ConfigDigest = digest([]byte(t.Site.ConfigDigest + h.Site.ConfigDigest))
		t.Site.Listeners = append([]int{80}, t.Site.Listeners...)
		t.Site.HTTP01State, t.Site.HTTP01Eligible = h.Site.HTTP01State, h.Site.HTTP01Eligible
		s.Vhosts[t.Site.LocalVhostID] = t
		hidden[h.Site.LocalVhostID] = true
	}
	s.Report.Sites = slices.DeleteFunc(s.Report.Sites, func(site c.DiscoveredSiteV2) bool { return hidden[site.LocalVhostID] })
	for i, site := range s.Report.Sites {
		if v := s.Vhosts[site.LocalVhostID]; v.HTTPPeer != nil {
			s.Report.Sites[i] = v.Site
		}
	}
}
