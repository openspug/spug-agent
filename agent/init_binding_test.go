package agent

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

func TestImportBinding(t *testing.T) {
	src := issue(t, "ECDSA_P256")
	pair := filepath.Join(src.Dir, "releases/old")
	cert, key := filepath.Join(pair, "fullchain.pem"), filepath.Join(pair, "privkey.pem")
	root := t.TempDir()
	opts := initBindingOptions{ConfigPath: filepath.Join(root, "agent.yaml"), Domain: host, BindingID: uuid.NewString(), SiteDir: filepath.Join(root, "site"), Target: "haproxy", Yes: true, AuthRevision: 1, DeploymentGen: 1}
	fs := flag.NewFlagSet("init-binding", flag.ContinueOnError)
	opts.registerImportFlags(fs)
	must(t, fs.Parse([]string{"--import-from-cert", cert, "--import-from-key", key}))
	for _, tc := range []string{"missing", "greenfield", "mismatch", "wrong-host", "unsafe", "symlink", "combined", "backup"} {
		t.Run(tc, func(t *testing.T) {
			o := opts
			o.SiteDir = filepath.Join(t.TempDir(), "site")
			switch tc {
			case "missing":
				o.ImportKey = ""
			case "greenfield":
				o.Greenfield = true
			case "mismatch":
				o.ImportKey = filepath.Join(issue(t, "ECDSA_P256").Dir, "releases/old/privkey.pem")
			case "wrong-host":
				o.Domain = "wrong.example.org"
			case "unsafe":
				o.ImportKey = filepath.Join(t.TempDir(), "key")
				data, err := os.ReadFile(key)
				must(t, err)
				must(t, os.WriteFile(o.ImportKey, data, 0644))
				must(t, os.Chmod(o.ImportKey, 0644))
			case "symlink":
				o.ImportKey = filepath.Join(t.TempDir(), "key")
				must(t, os.Symlink(key, o.ImportKey))
			case "combined":
				o.ImportCert = filepath.Join(t.TempDir(), "chain")
				data, err := os.ReadFile(cert)
				must(t, err)
				k, err := os.ReadFile(key)
				must(t, err)
				must(t, os.WriteFile(o.ImportCert, append(data, k...), 0600))
			case "backup":
				must(t, os.MkdirAll(filepath.Join(o.SiteDir, "releases/backup"), 0700))
			}
			if _, err := initBinding(o); err == nil {
				t.Fatal("invalid import accepted")
			}
			for _, path := range []string{o.ConfigPath, filepath.Join(o.SiteDir, "current")} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal(path, err)
				}
			}
		})
	}
	_, err := initBinding(opts)
	must(t, err)
	cfg, err := readConfig(opts.ConfigPath)
	must(t, err)
	b := cfg.Bindings[uuid.MustParse(opts.BindingID)]
	dest, _, err := b.baseline("current")
	must(t, err)
	if dest != "releases/backup" {
		t.Fatal(dest)
	}
	if _, err := initBinding(opts); err == nil {
		t.Fatal("overwrote current")
	}
	for _, name := range []string{"privkey.pem", "combined.pem", "fullchain.pem"} {
		path := filepath.Join(b.Dir, dest, name)
		info, err := os.Lstat(path)
		must(t, err)
		if !info.Mode().IsRegular() || name != "fullchain.pem" && info.Mode().Perm() != 0600 {
			t.Fatal(name, info.Mode())
		}
		if name != "combined.pem" {
			before, err := os.ReadFile(filepath.Join(pair, name))
			must(t, err)
			after, err := os.ReadFile(path)
			must(t, err)
			if !bytes.Equal(before, after) {
				t.Fatal("import changed", name)
			}
		}
	}

	// Verify agent.Run wires --import-from-cert and --import-from-key end-to-end.
	cliRoot := t.TempDir()
	cliCfg := filepath.Join(cliRoot, "agent.yaml")
	cliSite := filepath.Join(cliRoot, "site")
	cliID := uuid.NewString()
	oldStdout := os.Stdout
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	must(t, err)
	os.Stdout = devNull
	runErr := Run(t.Context(), []string{
		"init-binding",
		"--config", cliCfg,
		"--binding-id", cliID,
		"--domain", host,
		"--site-dir", cliSite,
		"--target", "haproxy",
		"--import-from-cert", cert,
		"--import-from-key", key,
		"--yes",
	})
	os.Stdout = oldStdout
	must(t, devNull.Close())
	must(t, runErr)
	cliLoaded, err := readConfig(cliCfg)
	must(t, err)
	if dest, _, err := cliLoaded.Bindings[uuid.MustParse(cliID)].baseline("current"); err != nil || dest != "releases/backup" {
		t.Fatalf("cli import baseline: dest=%q err=%v", dest, err)
	}
}
