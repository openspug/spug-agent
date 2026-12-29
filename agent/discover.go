package agent

import (
	"encoding/json"
	"path/filepath"
	"slices"

	"github.com/openspug/spug-agent/agent/discovery"
	c "github.com/openspug/spug-agent/internal/protocol"
)

type localDiscovery struct {
	Report    c.DiscoveryV2Request
	Sites     []c.DiscoveredSite
	Conflicts []string
	Skipped   int
}

// The CLI exposes the V2 inventory plus the V1 diagnostic fields. The V1 API
// still receives just the original site fields, including one row per alias.
func (d localDiscovery) MarshalJSON() ([]byte, error) {
	// A single-site V1 CLI export historically included the sole local
	// renewal warning. Keep that projection separate from the V2 inventory.
	report := d.Report
	if len(report.Sites) == 1 && len(d.Conflicts) == 1 && report.Sites[0].Conflict == nil {
		report.Sites = slices.Clone(report.Sites)
		report.Sites[0].Conflict = &d.Conflicts[0]
	}
	return json.Marshal(struct {
		c.DiscoveryV2Request
		V2        c.DiscoveryV2Request `json:"discovery_v2"`
		Conflicts []string             `json:"conflicts"`
		Skipped   int                  `json:"skipped"`
	}{report, d.Report, d.Conflicts, d.Skipped})
}

func withHooks(report c.DiscoveryV2Request, cfg config) c.DiscoveryV2Request {
	for _, b := range cfg.Bindings {
		if b.Target != "files_hook" {
			continue
		}
		s := c.DiscoveredSite{Domain: b.Domain, TargetType: b.Target}
		if cert, e := leaf(filepath.Join(b.Dir, "current", "fullchain.pem")); e == nil {
			s.NotAfter = &cert.NotAfter
		}
		report.Sites = append(report.Sites, c.DiscoveredSiteV2{DiscoveredSite: s})
	}
	return report
}

func discover(root string) localDiscovery { return scanSites(root, config{}) }

func scanSites(root string, cfg config) localDiscovery {
	inv := discovery.Scan(root)
	d := localDiscovery{Report: withHooks(inv.Report, cfg), Sites: []c.DiscoveredSite{}, Conflicts: inv.Conflicts, Skipped: inv.Report.SkippedCount}
	for _, site := range d.Report.Sites {
		names := site.Domains
		if len(names) == 0 {
			names = []string{site.Domain}
		}
		for _, name := range names {
			d.Sites = append(d.Sites, c.DiscoveredSite{Domain: name, TargetType: site.TargetType, Conflict: site.Conflict, NotAfter: site.NotAfter})
		}
	}
	return d
}
