// Package protocol defines the minimal wire types, domain/serial helpers, and
// Ed25519 request signing shared between spug-agent and the Spug SSL Agent API.
package protocol

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// Machine-readable error codes emitted or evaluated by spug-agent.
const (
	ErrStaleDeploymentContext = "STALE_DEPLOYMENT_CONTEXT"
	ErrLeaseExpired           = "LEASE_EXPIRED"
	ErrUnsupportedTarget      = "UNSUPPORTED_TARGET"
)

var targetMinPatch = map[string]int{
	"nginx":      0,
	"caddy":      2,
	"apache":     1,
	"haproxy":    2,
	"postfix":    2,
	"dovecot":    2,
	"files_hook": 2,
}

// NormalizeDomain canonicalizes IDNs and a single leftmost wildcard, rejecting IPs and bare suffixes.
func NormalizeDomain(input string) (string, error) {
	invalid := errors.New("invalid domain")
	name := strings.TrimSuffix(strings.TrimSpace(input), ".")
	wild := strings.HasPrefix(name, "*.")
	ascii, err := idna.Lookup.ToASCII(strings.TrimPrefix(name, "*."))
	if err != nil || strings.ContainsAny(ascii, "*/:") || len(ascii) > 253 || wild && len(ascii) > 251 {
		return "", invalid
	}
	if _, err = netip.ParseAddr(ascii); err == nil {
		return "", invalid
	}
	for _, part := range strings.Split(ascii, ".") {
		if len(part) == 0 || len(part) > 63 {
			return "", invalid
		}
	}
	last := ascii[strings.LastIndexByte(ascii, '.')+1:]
	if strings.Trim(last, "0123456789") == "" {
		return "", invalid
	}
	if _, err = publicsuffix.EffectiveTLDPlusOne(ascii); err != nil {
		return "", invalid
	}
	if wild {
		return "*." + ascii, nil
	}
	return ascii, nil
}

// ExtractApexDomain returns the PSL registrable name, including private suffix rules.
func ExtractApexDomain(domain string) (string, error) {
	d, err := NormalizeDomain(domain)
	if err != nil {
		return "", err
	}
	return publicsuffix.EffectiveTLDPlusOne(strings.TrimPrefix(d, "*."))
}

// LocalSiteID maps a validated domain to one safe directory component.
func LocalSiteID(domain string) (string, error) {
	d, err := NormalizeDomain(domain)
	if err != nil {
		return "", err
	}
	id := strings.Replace(d, "*.", "_wildcard.", 1)
	if len(id) > 255 {
		return "", errors.New("site ID too long")
	}
	return id, nil
}

// SiteCertDir returns the absolute directory approved for a site.
func SiteCertDir(domain string) (string, error) {
	id, err := LocalSiteID(domain)
	if err != nil {
		return "", err
	}
	return "/etc/ssl/spug/" + id + "/", nil
}

// MinVersion returns the minimum spug-agent semantic version required for target.
func MinVersion(target string) (string, bool) {
	patch, ok := targetMinPatch[target]
	if !ok {
		return "", false
	}
	return fmt.Sprintf("1.4.%d", patch), true
}

// SupportsTarget intersects the stable release gate with reported capabilities.
func SupportsTarget(version, target string, capabilities []string) bool {
	patch, ok := targetMinPatch[target]
	parts := strings.Split(strings.TrimPrefix(version, "v"), ".")
	if !ok || len(parts) != 3 || !slices.Contains(capabilities, target) {
		return false
	}
	var got [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || strconv.Itoa(n) != p {
			return false
		}
		got[i] = n
	}
	return slices.Compare(got[:], []int{1, 4, patch}) >= 0
}

// HasWildcard reports whether any domain name starts with a wildcard label.
func HasWildcard(names []string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "*.") })
}

// VerificationEndpoint requires a concrete SNI for wildcard sites.
// Only SMTP submission ports 25/587 use STARTTLS. Other endpoints use direct TLS.
func VerificationEndpoint(domain, target, name string, port int) (string, int) {
	if name == "" {
		name = domain
	}
	name, err := NormalizeDomain(name)
	if err != nil || strings.Contains(name, "*") || name != domain && (!strings.HasPrefix(domain, "*.") ||
		!strings.HasSuffix(name, domain[1:]) || strings.Count(name, ".") != strings.Count(domain, ".")) {
		return "", 0
	}
	ports := map[string][]int{
		"nginx": {443}, "caddy": {443}, "apache": {443}, "haproxy": {443, 8443},
		"postfix": {25, 587}, "dovecot": {993, 995}, "files_hook": {443, 8443, 25, 587, 465, 993, 995},
	}[target]
	if port == 0 && len(ports) > 0 {
		port = ports[0]
	}
	if !slices.Contains(ports, port) {
		return "", 0
	}
	return name, port
}
