package helper

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/openspug/spug-agent/agent/discovery"
	c "github.com/openspug/spug-agent/internal/protocol"
)

type material struct {
	chain, key          []byte
	leaf                *x509.Certificate
	fingerprint, serial string
	expired             bool
}

func (s *service) readPair(certs, keys []string, domain string) (material, error) {
	var result material
	if len(certs) == 0 || len(keys) == 0 {
		return result, unsafe
	}
	chain, err := readRegular(certs[0], 1<<20)
	if err != nil {
		return result, err
	}
	key, err := readRegular(keys[0], 1<<20)
	if err != nil {
		return result, err
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil || pair.Leaf == nil || pair.Leaf.IsCA || pair.Leaf.VerifyHostname(domain) != nil || time.Now().Before(pair.Leaf.NotBefore) {
		return result, failure("BASELINE_INVALID")
	}
	// Re-encode only the verified pair. Never copy extra text, concatenated
	// private keys or unrelated bytes from root files into agent storage.
	for _, der := range pair.Certificate {
		if _, err := x509.ParseCertificate(der); err != nil {
			return result, failure("BASELINE_INVALID")
		}
		result.chain = append(result.chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return result, err
	}
	defer clear(der)
	result.key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	result.leaf = pair.Leaf
	result.expired = !time.Now().Before(pair.Leaf.NotAfter)
	result.serial = c.FormatSerial(pair.Leaf.SerialNumber)
	sum := sha256.Sum256(pair.Leaf.Raw)
	result.fingerprint = hex.EncodeToString(sum[:])
	return result, nil
}

func replace(path string, raw []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".spug-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(raw); err != nil {
		return err
	}
	if err = f.Chmod(mode.Perm()); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

type state struct {
	LocalVhostID, InstanceID, Domain, Path string
	HTTPPath, HTTPID                       string
	SiteID                                 uuid.UUID
	AuthorizationRevision                  int64
	Result
	HTTP, TLS bool
}

type binding struct {
	*service
	dir, id string
	state
}

func (b *binding) load() error {
	raw, err := readRegular(filepath.Join(b.dir, "state.json"), 1<<20)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, &b.state)
}

func (b *binding) save() error {
	raw, err := json.Marshal(b.state)
	if err != nil {
		return err
	}
	return replace(filepath.Join(b.dir, "state.json"), raw, 0600)
}

func (b *binding) loadPending() (state, error) {
	var pending state
	raw, err := readRegular(filepath.Join(b.dir, "pending.json"), 1<<20)
	if err != nil {
		return pending, err
	}
	return pending, json.Unmarshal(raw, &pending)
}

func (b *binding) savePending() error {
	raw, err := json.Marshal(b.state)
	if err != nil {
		return err
	}
	return replace(filepath.Join(b.dir, "pending.json"), raw, 0600)
}

func writeChownSync(f *os.File, data []byte, uid, gid int) (err error) {
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Chown(uid, gid); err != nil {
		return err
	}
	return f.Sync()
}

func (b *binding) prepare(v discovery.Vhost, p Params) (Result, error) {
	var out Result
	if v.Open == 0 || v.Close <= v.Open {
		return out, unsafe
	}
	for _, d := range v.Directives {
		if d.Path != v.Path && !b.trusted(d.Path) {
			return out, unsafe
		}
	}
	if err := b.managed(); err != nil {
		return out, err
	}
	dirExists, reuse := false, false
	if fi, err := os.Lstat(b.dir); err == nil {
		if !fi.IsDir() || !b.trusted(b.dir) {
			return out, unsafe
		}
		dirExists = true
		if err := b.load(); err == nil {
			if b.SiteID != p.SiteID || b.AuthorizationRevision > 0 && p.AuthorizationRevision < b.AuthorizationRevision {
				return out, stale
			}
			same := b.LocalVhostID == p.LocalVhostID && b.ConfigDigest == p.ConfigDigest &&
				b.RecoveryMode == p.RecoveryMode && b.Path == v.Path && b.InstanceID == v.Site.InstanceID
			if same {
				if p.AuthorizationRevision > b.AuthorizationRevision {
					b.AuthorizationRevision = p.AuthorizationRevision
					if err := b.save(); err != nil {
						return out, err
					}
				}
				return b.Result, nil
			}
			canRetakeover := p.AuthorizationRevision > b.AuthorizationRevision ||
				(b.AuthorizationRevision == 0 && p.AuthorizationRevision == 0 &&
					b.LocalVhostID == p.LocalVhostID && b.Path == v.Path && b.InstanceID == v.Site.InstanceID)
			if !canRetakeover {
				return out, stale
			}
			reuse = true
		} else if os.IsNotExist(err) {
			pending, perr := b.loadPending()
			if perr == nil {
				if pending.SiteID != p.SiteID || pending.AuthorizationRevision > 0 && p.AuthorizationRevision < pending.AuthorizationRevision {
					return out, stale
				}
				reuse = true
			} else if !os.IsNotExist(perr) {
				return out, unsafe
			}
		} else {
			return out, unsafe
		}
	} else if !os.IsNotExist(err) {
		return out, unsafe
	}
	var m material
	switch p.RecoveryMode {
	case "http_only":
	case "valid_tls", "expired_tls":
		if len(v.CertFiles) == 0 || len(v.KeyFiles) == 0 {
			return out, unsafe
		}
		for _, file := range []string{v.CertFiles[0], v.KeyFiles[0]} {
			real, err := filepath.EvalSymlinks(file)
			if err != nil || !b.trusted(real) {
				return out, unsafe
			}
		}
		var err error
		m, err = b.readPair(v.CertFiles, v.KeyFiles, v.Site.Domain)
		defer clear(m.key)
		if err != nil || m.expired != (p.RecoveryMode == "expired_tls") {
			return out, failure("BASELINE_INVALID")
		}
	default:
		return out, unsafe
	}
	apache := v.Site.TargetType == "apache"
	b.state = state{
		LocalVhostID:          p.LocalVhostID,
		InstanceID:            v.Site.InstanceID,
		Domain:                v.Site.Domain,
		Path:                  v.Path,
		SiteID:                p.SiteID,
		AuthorizationRevision: p.AuthorizationRevision,
		HTTP:                  hasInclude(v, b.include("http01", apache)),
		TLS:                   hasInclude(v, b.include("tls", apache)),
	}
	if peer := v.HTTPPeer; peer != nil {
		if !b.trusted(peer.Path) {
			return out, unsafe
		}
		b.HTTPID = peer.Site.LocalVhostID
		b.HTTP = hasInclude(*peer, b.include("http01", apache))
		if peer.Path != v.Path {
			b.HTTPPath = peer.Path
		}
	}
	b.Result = Result{ConfigDigest: p.ConfigDigest, RecoveryMode: p.RecoveryMode, BaselineFingerprint: m.fingerprint, BaselineSerial: m.serial}
	snap, err := b.capture()
	if err != nil || sha256.Sum256(snap.Original) != v.FileDigest || b.HTTPPath != "" && sha256.Sum256(snap.Peer) != v.HTTPPeer.FileDigest {
		return out, stale
	}
	if !dirExists {
		if err := os.Mkdir(b.dir, 0700); err != nil {
			return out, unsafe
		}
	}
	if b.SnapshotID, err = b.snapshot(snap); err != nil {
		return out, err
	}
	if err = b.publish(m, reuse || b.previousOwner()); err != nil {
		return out, err
	}
	if err = b.save(); err != nil {
		return out, err
	}
	_ = os.Remove(filepath.Join(b.dir, "pending.json"))
	return b.Result, nil
}

// The parent may be writable by spug-agent. Confine all operations to an
// open directory and only transfer ownership of freshly-created descriptors.
func (b *binding) publish(m material, reuse bool) error {
	base := filepath.Join(b.root, "etc/ssl/spug")
	if !b.trusted(filepath.Dir(base)) {
		return unsafe
	}
	fi, err := os.Lstat(base)
	if err != nil || !fi.IsDir() {
		return unsafe
	}
	fs, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer fs.Close()
	site := b.SiteID.String()
	dirs := []string{site, site + "/releases"}
	backup := site + "/releases/backup"
	if len(m.key) > 0 {
		dirs = append(dirs, backup)
	}
	var chowns []*os.File
	var syncs []*os.File
	for idx, dir := range dirs {
		created := true
		if err := fs.Mkdir(dir, 0700); err != nil {
			if !reuse || !errors.Is(err, os.ErrExist) {
				return failure("SITE_DIRECTORY_EXISTS")
			}
			created = false
		}
		if idx == 0 && created {
			if err := b.savePending(); err != nil {
				return err
			}
		}
		f, err := fs.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return unsafe
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return unsafe
		}
		uid := int(info.Sys().(*syscall.Stat_t).Uid)
		if created {
			chowns = append(chowns, f)
		} else if uid == os.Geteuid() && uid != b.uid {
			// A prior crash left a root-owned directory before ownership transfer.
			if info.Mode()&0022 != 0 {
				return unsafe
			}
			chowns = append(chowns, f)
		} else if uid != b.uid {
			return unsafe
		}
		syncs = append(syncs, f)
	}
	siteRoot, err := fs.OpenRoot(site)
	if err != nil {
		return unsafe
	}
	defer siteRoot.Close()
	if len(m.key) > 0 {
		backupRoot, err := fs.OpenRoot(backup)
		if err != nil {
			return unsafe
		}
		defer backupRoot.Close()
		for name, data := range map[string][]byte{"fullchain.pem": m.chain, "privkey.pem": m.key} {
			if !reuse {
				f, err := backupRoot.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
				if err != nil {
					return err
				}
				if err = writeChownSync(f, data, b.uid, b.gid); err != nil {
					return err
				}
				continue
			}
			tmp := ".spug-" + uuid.NewString()
			f, err := backupRoot.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
			if err != nil {
				return err
			}
			if err = writeChownSync(f, data, b.uid, b.gid); err != nil {
				_ = backupRoot.Remove(tmp)
				return err
			}
			if err = backupRoot.Rename(tmp, name); err != nil {
				_ = backupRoot.Remove(tmp)
				return err
			}
		}
		if err := siteRoot.Symlink("releases/backup", "current"); err != nil {
			if !reuse || !errors.Is(err, os.ErrExist) {
				return err
			}
			tmp := ".current-" + uuid.NewString()
			if err := siteRoot.Symlink("releases/backup", tmp); err != nil {
				return err
			}
			if err := siteRoot.Rename(tmp, "current"); err != nil {
				_ = siteRoot.Remove(tmp)
				return err
			}
		}
	} else if reuse {
		if target, err := siteRoot.Readlink("current"); err == nil && target == "releases/backup" {
			if err := siteRoot.Remove("current"); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	for i := len(chowns) - 1; i >= 0; i-- {
		if err := chowns[i].Chown(b.uid, b.gid); err != nil {
			return err
		}
	}
	for i := len(syncs) - 1; i >= 0; i-- {
		if err := syncs[i].Sync(); err != nil {
			return err
		}
	}
	return nil
}

func (b *binding) currentReady(domains []string) bool {
	dir := filepath.Join(b.root, "etc/ssl/spug", b.SiteID.String())
	for _, p := range []string{dir, filepath.Join(dir, "releases")} {
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() {
			return false
		}
	}
	release, err := os.Readlink(filepath.Join(dir, "current"))
	if err != nil || filepath.Dir(release) != "releases" || filepath.Clean(release) != release || strings.HasPrefix(filepath.Base(release), ".") || filepath.Base(release) == "backup" {
		return false
	}
	path := filepath.Join(dir, release)
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() {
		return false
	}
	pair, err := b.readPair([]string{filepath.Join(path, "fullchain.pem")}, []string{filepath.Join(path, "privkey.pem")}, b.Domain)
	defer clear(pair.key)
	return err == nil && !pair.expired && slices.ContainsFunc(domains, func(name string) bool {
		return pair.leaf.VerifyHostname(name) == nil || slices.Contains(pair.leaf.DNSNames, name)
	})
}

// A snapshot contains configuration only, never backup keys. Its UUID is
// generated locally and a fresh directory prevents accidental replacement.
type snapshot struct {
	Original, HTTP, TLS, Peer []byte
	PeerDigest                [32]byte
	AppliedDigest             [32]byte
}

func (b *binding) capture() (snapshot, error) {
	var snap snapshot
	var err error
	if b.HTTPPath != "" {
		if !b.trusted(b.HTTPPath) {
			return snap, unsafe
		}
		if snap.Peer, err = readRegular(b.HTTPPath, 4<<20); err != nil {
			return snap, err
		}
	}
	if snap.Original, err = readRegular(b.Path, 4<<20); err != nil {
		return snap, err
	}
	for name, dest := range map[string]*[]byte{"http01.conf": &snap.HTTP, "tls.conf": &snap.TLS} {
		*dest, err = readRegular(filepath.Join(b.dir, name), 1<<20)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return snap, err
		}
	}
	return snap, nil
}

func (b *binding) snapshot(snap snapshot) (string, error) {
	root := filepath.Join(b.dir, "snapshots")
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	id := uuid.NewString()
	dir := filepath.Join(root, id)
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", err
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return "", err
	}
	return id, replace(filepath.Join(dir, "snapshot.json"), raw, 0600)
}

func (b *binding) restore(i discovery.Instance, id string, reload bool, out *Result) error {
	u, err := uuid.Parse(id)
	if err != nil || u.String() != id {
		return invalid
	}
	raw, err := readRegular(filepath.Join(b.dir, "snapshots", id, "snapshot.json"), 10<<20)
	var snap snapshot
	if err != nil || json.Unmarshal(raw, &snap) != nil || len(snap.Original) == 0 {
		return failure("SNAPSHOT_MISSING")
	}
	// A deployment snapshot may share its file with other approved hosts.
	// Never undo unrelated panel edits made after the transaction.
	if snap.PeerDigest != ([32]byte{}) {
		current, e := readRegular(b.HTTPPath, 4<<20)
		if e != nil || sha256.Sum256(current) != snap.PeerDigest && sha256.Sum256(current) != sha256.Sum256(snap.Peer) {
			return stale
		}
	}
	if snap.AppliedDigest != ([32]byte{}) {
		current, err := readRegular(b.Path, 4<<20)
		if err != nil || sha256.Sum256(current) != snap.AppliedDigest && sha256.Sum256(current) != sha256.Sum256(snap.Original) {
			return stale
		}
	}
	if err = b.write(snap); err != nil {
		return err
	}
	b.HTTP, b.TLS = snap.HTTP != nil, snap.TLS != nil
	if err = b.save(); err != nil {
		return err
	}
	if reload {
		if err = b.action(i, false, out); err != nil {
			return err
		}
		return b.action(i, true, out)
	}
	return nil
}

func (b *binding) write(snap snapshot) error {
	if err := b.managed(); err != nil {
		return err
	}
	info, err := os.Lstat(b.Path)
	if err != nil || !info.Mode().IsRegular() || !b.trusted(b.Path) {
		return unsafe
	}
	for name, data := range map[string][]byte{"http01.conf": snap.HTTP, "tls.conf": snap.TLS} {
		path := filepath.Join(b.dir, name)
		if data != nil {
			if err = replace(path, data, 0600); err != nil {
				return err
			}
		}
	}
	if b.HTTPPath != "" {
		fi, e := os.Lstat(b.HTTPPath)
		if e != nil || !fi.Mode().IsRegular() || !b.trusted(b.HTTPPath) || snap.Peer == nil {
			return unsafe
		}
		if err = replace(b.HTTPPath, snap.Peer, fi.Mode()); err != nil {
			return err
		}
	}
	if err = replace(b.Path, snap.Original, info.Mode()); err != nil {
		return err
	}
	for name, data := range map[string][]byte{"http01.conf": snap.HTTP, "tls.conf": snap.TLS} {
		if data == nil {
			if err = os.Remove(filepath.Join(b.dir, name)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

// Derive the single child from a normalized DNS name. Never accept a path
// or change the owner of an existing directory.
func (s *service) initSiteDir(domain string) error {
	name, err := c.LocalSiteID(domain)
	base := filepath.Join(s.root, "etc/ssl/spug")
	if err != nil || filepath.Base(name) != name || !s.trusted(filepath.Dir(base)) {
		return unsafe
	}
	st, err := os.Lstat(base)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return unsafe
	}
	if uid := int(st.Sys().(*syscall.Stat_t).Uid); uid != os.Geteuid() && uid != s.uid {
		return unsafe
	}
	if err = s.managed(); err != nil {
		return err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return unsafe
	}
	defer root.Close()
	err = root.Mkdir(name, 0700)
	created := err == nil
	if !created && !errors.Is(err, os.ErrExist) {
		return unsafe
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return unsafe
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode().Perm()&0022 != 0 {
		return unsafe
	}
	owner := int(info.Sys().(*syscall.Stat_t).Uid)
	if created && owner == os.Geteuid() {
		if err = f.Chown(s.uid, s.gid); err != nil {
			return err
		}
		return f.Sync()
	}
	if owner != s.uid {
		return unsafe
	}
	return nil
}

// An agent-writable directory is not evidence of ownership. Require a
// previous root-managed binding for the same site and domain.
func (b *binding) previousOwner() bool {
	base := filepath.Dir(b.dir)
	entries, err := os.ReadDir(base)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() || e.Name() == b.id {
			continue
		}
		id, err := uuid.Parse(e.Name())
		if err != nil || id.String() != e.Name() {
			continue
		}
		prior := binding{service: b.service, dir: filepath.Join(base, e.Name())}
		if prior.trusted(filepath.Join(prior.dir, "state.json")) && prior.load() == nil &&
			prior.SiteID == b.SiteID && prior.Domain == b.Domain && prior.AuthorizationRevision <= b.AuthorizationRevision {
			return true
		}
	}
	return false
}
