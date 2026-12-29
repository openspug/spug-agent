package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	c "github.com/openspug/spug-agent/internal/protocol"
)

func TestDiscoverOutputCompatibility(t *testing.T) {
	root := t.TempDir()
	must(t, os.WriteFile(filepath.Join(root, "nginx.conf"), []byte("server { listen 80; server_name example.com app.example.com; }"), 0644))
	result := discover(root)
	if len(result.Sites) != 2 || result.Sites[0].LocalVhostID != "" || result.Sites[1].Domain != "app.example.com" {
		t.Fatal(result.Sites)
	}
	raw, err := json.Marshal(result)
	must(t, err)
	var out struct {
		c.DiscoveryV2Request
		Skipped   *int     `json:"skipped"`
		Conflicts []string `json:"conflicts"`
	}
	must(t, json.Unmarshal(raw, &out))
	if out.Skipped == nil || *out.Skipped != out.SkippedCount || out.Conflicts == nil || len(out.Services) != 1 || len(out.Sites) != 1 || len(out.Sites[0].Domains) != 2 || out.Sites[0].RecoveryMode != "http_only" || strings.Contains(string(raw), root) {
		t.Fatal(string(raw))
	}
}
