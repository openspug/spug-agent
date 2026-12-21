package agent

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	c "github.com/openspug/spug-agent/internal/protocol"
)

type discovery struct {
	Sites     []c.DiscoveredSite `json:"sites"`
	Conflicts []string           `json:"conflicts"`
	Skipped   int                `json:"skipped"`
}

func scanSites(root string, cfg config) discovery {
	d := discover(root)
	for _, b := range cfg.Bindings {
		if b.Target != "files_hook" {
			continue
		}
		s := c.DiscoveredSite{Domain: b.Domain, TargetType: b.Target}
		if cert, e := leaf(filepath.Join(b.Dir, "current", "fullchain.pem")); e == nil {
			s.NotAfter = &cert.NotAfter
		}
		if len(d.Conflicts) > 0 {
			s.Conflict = new(strings.Join(d.Conflicts, ","))
		}
		d.Sites = append(d.Sites, s)
	}
	return d
}

func discover(root string) discovery {
	d := discovery{Sites: []c.DiscoveredSite{}, Conflicts: []string{}}
	seen := map[string]int{}
	add := func(target, domain string, cert *x509.Certificate) {
		domain, err := c.NormalizeDomain(domain)
		if err != nil {
			return
		}
		key := target + "/" + domain
		idx, ok := seen[key]
		if !ok {
			idx = len(d.Sites)
			seen[key] = idx
			d.Sites = append(d.Sites, c.DiscoveredSite{Domain: domain, TargetType: target})
		}
		if cert != nil {
			d.Sites[idx].NotAfter = &cert.NotAfter
		}
	}
	walk := func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			d.Skipped++
			return nil
		}
		name := strings.ToLower(entry.Name())
		conflict := ""
		switch {
		case name == "letsencrypt" || strings.Contains(name, "certbot") && (strings.HasSuffix(name, ".timer") || name == "certbot"):
			conflict = "certbot"
		case name == ".acme.sh" || name == "acme.sh":
			conflict = "acme.sh"
		}
		if conflict != "" {
			if !slices.Contains(d.Conflicts, conflict) {
				d.Conflicts = append(d.Conflicts, conflict)
			}
			if entry.IsDir() {
				return fs.SkipDir
			}
		}
		if !entry.Type().IsRegular() || !(strings.HasSuffix(name, ".conf") || name == "main.cf" || name == "haproxy.cfg" || name == "nginx.cfg" || strings.Contains(path, "sites-available/") || strings.Contains(path, "sites-enabled/")) {
			return nil
		}
		data, e := readFile(path, false)
		if e != nil {
			d.Skipped++
			return nil
		}
		target := ""
		for _, kind := range []string{"nginx", "apache", "httpd", "haproxy", "dovecot", "postfix"} {
			if strings.Contains(strings.ToLower(path), kind) {
				target = kind
				if target == "httpd" {
					target = "apache"
				}
				break
			}
		}
		var domains []string
		var cert *x509.Certificate
		flush := func() {
			if len(domains) == 0 && cert != nil {
				domains = cert.DNSNames
			}
			for _, s := range domains {
				add(target, s, cert)
			}
			domains = nil
			cert = nil
		}
		scanner := bufio.NewScanner(bytes.NewReader(data))
		delimiters := strings.NewReplacer("{", ";", "}", ";end;")
		for scanner.Scan() {
			line, _, _ := strings.Cut(scanner.Text(), "#")
			for _, part := range strings.Split(delimiters.Replace(line), ";") {
				fields := strings.Fields(strings.ReplaceAll(part, "=", " "))
				if len(fields) == 0 {
					continue
				}
				k := strings.ToLower(fields[0])
				if k == "end" || k == "</virtualhost>" || k == "frontend" || k == "server" && len(fields) == 1 {
					flush()
					continue
				}
				if len(fields) < 2 {
					continue
				}
				file := ""
				switch k {
				case "server_name":
					target = "nginx"
					domains = append(domains, fields[1:]...)
				case "servername", "serveralias":
					target = "apache"
					domains = append(domains, fields[1:]...)
				case "myhostname":
					target = "postfix"
					domains = append(domains, fields[1])
				case "local_name":
					target = "dovecot"
					domains = append(domains, fields[1])
				case "ssl_certificate":
					target = "nginx"
					file = fields[1]
				case "sslcertificatefile":
					target = "apache"
					file = fields[1]
				case "smtpd_tls_cert_file", "smtpd_tls_chain_files":
					target = "postfix"
					file = fields[1]
				case "ssl_cert", "ssl_server_cert_file":
					target = "dovecot"
					file = fields[1]
				case "bind":
					if i := slices.Index(fields, "crt"); i >= 0 && i+1 < len(fields) {
						target = "haproxy"
						file = fields[i+1]
					}
				default:
					continue
				}
				if file != "" {
					if target == "haproxy" && cert != nil {
						flush()
					}
					file = strings.Trim(file, "<\"'")
					if !filepath.IsAbs(file) {
						file = filepath.Join(filepath.Dir(path), file)
					}
					if root != "" {
						real, e := filepath.EvalSymlinks(file)
						rel, _ := filepath.Rel(root, real)
						if e != nil || !filepath.IsLocal(rel) {
							d.Skipped++
							continue
						}
					}
					// Only export public metadata, including for locally combined HAProxy PEMs.
					cert = nil
					data, e := os.OpenFile(file, os.O_RDONLY|syscall.O_NONBLOCK, 0)
					if e != nil {
						d.Skipped++
						continue
					}
					if info, e := data.Stat(); e == nil && info.Mode().IsRegular() && info.Size() <= 1<<20 {
						raw := make([]byte, info.Size())
						n, _ := data.Read(raw)
						for block, rest := pem.Decode(raw[:n]); block != nil; block, rest = pem.Decode(rest) {
							if block.Type == "CERTIFICATE" {
								cert, _ = x509.ParseCertificate(block.Bytes)
								break
							}
						}
					}
					data.Close()
					if cert == nil {
						d.Skipped++
					}
				}
			}
		}
		flush()
		if scanner.Err() != nil {
			d.Skipped++
		}
		return nil
	}
	if root != "" {
		var err error
		root, err = filepath.Abs(root)
		if err == nil {
			root, err = filepath.EvalSymlinks(root)
		}
		if err != nil {
			d.Skipped++
			return d
		}
		_ = filepath.WalkDir(root, walk)
	} else {
		paths := []string{"/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/haproxy", "/etc/postfix", "/etc/dovecot", "/etc/letsencrypt", "/etc/systemd/system", "/usr/lib/systemd/system", "/etc/cron.d", "/root/.acme.sh", "/etc/acme.sh"}
		if home, err := os.UserHomeDir(); err == nil {
			paths = append(paths, filepath.Join(home, ".acme.sh"))
		}
		for _, p := range paths {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				_ = filepath.WalkDir(p, walk)
			}
		}
	}
	if len(d.Conflicts) > 0 {
		slices.Sort(d.Conflicts)
		tools := strings.Join(d.Conflicts, ",")
		for i := range d.Sites {
			d.Sites[i].Conflict = &tools
		}
	}
	return d
}
