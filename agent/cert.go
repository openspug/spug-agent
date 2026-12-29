package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/uuid"
	c "github.com/openspug/spug-agent/internal/protocol"
)

func pendingDirectory(path string) error {
	if err := directory(path); err != nil {
		return err
	}
	return os.Chmod(path, 0700)
}

func names(domain string, sans []string) ([]string, error) {
	var out []string
	for _, s := range append([]string{domain}, sans...) {
		d, err := c.NormalizeDomain(s)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// GenerateLocalCSR returns only public PEM. The key stays under the approved site directory.
func GenerateLocalCSR(domain string, sans []string, keyAlgo string) ([]byte, error) {
	dir, err := c.SiteCertDir(domain)
	if err != nil {
		return nil, err
	}
	return generateCSR(filepath.Clean(dir), domain, sans, keyAlgo)
}

func generateCSR(dir, domain string, sans []string, algo string) ([]byte, error) {
	dns, err := names(domain, sans)
	if err != nil {
		return nil, err
	}
	lock, err := lockDir(dir)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	pending := filepath.Join(dir, "pending")
	if err := pendingDirectory(pending); err != nil {
		return nil, err
	}
	return newCSR(filepath.Join(pending, uuid.NewString()), dns, algo)
}

func newCSR(pending string, dns []string, algo string) ([]byte, error) {
	var err error
	var key crypto.Signer
	switch algo {
	case "ECDSA_P256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "RSA_2048":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		return nil, errors.New("unsupported key algorithm")
	}
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: dns}, key)
	if err != nil {
		return nil, err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err = pendingDirectory(pending); err != nil {
		return nil, err
	}
	if err = save(filepath.Join(pending, "privkey.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})); err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

func (a client) submitCSR(ctx context.Context, b binding, task c.AgentCSRTask) error {
	req, err := prepareCSR(b, task)
	if err != nil {
		return err
	}
	var ack c.ActionResponse
	return a.post(ctx, "csr", req, &ack)
}

// The operation/order ID is stable across leases. Never replace an existing
// request's key, including after an ambiguous response from the control plane.
func prepareCSR(b binding, task c.AgentCSRTask) (c.AgentCSRRequest, error) {
	var req c.AgentCSRRequest
	dns, err := names(b.Domain, b.Sans)
	expected := slices.Clone(task.SANs)
	slices.Sort(expected)
	if err != nil || task.OrderID == uuid.Nil || task.BindingID == uuid.Nil || task.Domain != b.Domain || !slices.Equal(dns, expected) {
		return req, mismatch
	}
	lock, err := lockDir(b.Dir)
	if err != nil {
		return req, err
	}
	defer lock.Close()
	base := filepath.Join(b.Dir, "pending")
	if err = pendingDirectory(base); err != nil {
		return req, err
	}
	pending := filepath.Join(base, task.OrderID.String())
	file := filepath.Join(pending, "csr.json")
	if info, e := os.Lstat(pending); e == nil {
		if !info.IsDir() || info.Mode().Perm() != 0700 {
			return req, invalidConfig
		}
		if err = loadJSON(file, &req); err != nil || req.OrderID != task.OrderID || req.BindingID != task.BindingID {
			return req, mismatch
		}
	} else if os.IsNotExist(e) {
		// Publish the key and CSR together so a crash cannot strand half an order.
		tmp, err := os.MkdirTemp(base, ".csr-")
		if err != nil {
			return req, err
		}
		defer os.RemoveAll(tmp)
		csr, err := newCSR(tmp, dns, task.KeyAlgorithm)
		if err != nil {
			return req, err
		}
		block, _ := pem.Decode(csr)
		parsed, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			return req, err
		}
		req = c.AgentCSRRequest{OrderID: task.OrderID, BindingID: task.BindingID, CSRPEM: string(csr), PublicKeySHA256: fmt.Sprintf("%x", sha256.Sum256(parsed.RawSubjectPublicKeyInfo))}
		if err = saveJSON(filepath.Join(tmp, "csr.json"), req); err != nil {
			return req, err
		}
		if err = os.Rename(tmp, pending); err != nil {
			return req, err
		}
		return req, syncDir(base)
	} else {
		return req, e
	}
	block, rest := pem.Decode([]byte(req.CSRPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || len(rest) != 0 || string(pem.EncodeToMemory(block)) != req.CSRPEM {
		return req, mismatch
	}
	parsed, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || parsed.CheckSignature() != nil || !slices.Equal(parsed.DNSNames, dns) ||
		req.PublicKeySHA256 != fmt.Sprintf("%x", sha256.Sum256(parsed.RawSubjectPublicKeyInfo)) {
		return req, mismatch
	}
	raw, err := readFile(filepath.Join(pending, "privkey.pem"), true)
	if err != nil {
		return req, err
	}
	keyBlock, _ := pem.Decode(raw)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		return req, mismatch
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return req, mismatch
	}
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if task.KeyAlgorithm != "ECDSA_P256" || k.Curve != elliptic.P256() || !k.PublicKey.Equal(parsed.PublicKey) {
			return req, mismatch
		}
	case *rsa.PrivateKey:
		if task.KeyAlgorithm != "RSA_2048" || k.N.BitLen() != 2048 || !k.PublicKey.Equal(parsed.PublicKey) {
			return req, mismatch
		}
	default:
		return req, mismatch
	}
	return req, nil
}

func serial(cert *x509.Certificate) string { return c.FormatSerial(cert.SerialNumber) }

func (a client) download(ctx context.Context, id uuid.UUID, l c.DeploymentLease) ([]byte, error) {
	if id == uuid.Nil {
		return nil, mismatch
	}
	var bundle c.AgentBundleResponse
	if err := a.request(ctx, "GET", "certificates/"+id.String()+"/bundle", nil, &bundle); err != nil {
		return nil, err
	}
	if bundle.CertificateID != id || c.NormalizeSerial(bundle.SerialNumber) != c.NormalizeSerial(l.TargetSerial) || !strings.EqualFold(strings.ReplaceAll(bundle.SHA256Fingerprint, ":", ""), strings.ReplaceAll(l.TargetFingerprint, ":", "")) {
		return nil, mismatch
	}
	return []byte(strings.TrimSpace(bundle.CertPEM) + "\n" + bundle.ChainPEM), nil
}

// V1 has no order reference on the lease. In that case only, search local
// requests by key. V2 tries the operation and order, then the old flat layout.
func (t *target) ensureBundle(l c.DeploymentLease, roots *x509.CertPool) error {
	base := filepath.Join(t.Dir, "pending")
	if err := pendingDirectory(base); err != nil {
		return err
	}
	var dirs []string
	if len(t.pendingIDs) == 0 {
		entries, err := os.ReadDir(base)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if _, err := uuid.Parse(e.Name()); err == nil && e.IsDir() {
				dirs = append(dirs, filepath.Join(base, e.Name()))
			}
		}
	} else {
		for _, id := range t.pendingIDs {
			if id != nil && *id != uuid.Nil {
				dirs = append(dirs, filepath.Join(base, id.String()))
			}
		}
	}
	dirs = append(dirs, base)
	var chain []byte
	for _, dir := range dirs {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			continue
		}
		key, err := readFile(filepath.Join(dir, "privkey.pem"), true)
		if err != nil {
			continue
		}
		path := filepath.Join(dir, "fullchain.pem")
		if cached, e := readFile(path, false); e == nil {
			if _, e = verifyBundle(t.binding, l, cached, key, roots, dir); e == nil {
				t.pending = dir
				return nil
			}
		}
		if chain == nil {
			chain, err = t.download()
			if err != nil {
				return err
			}
			if t.beforeWrite != nil && !t.beforeWrite() {
				return invalidConfig
			}
		}
		if _, err = verifyBundle(t.binding, l, chain, key, roots, dir); err == nil {
			t.pending = dir
			return save(path, chain)
		}
	}
	return mismatch
}

func leaf(path string) (*x509.Certificate, error) {
	data, err := readFile(path, false)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("expected certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

var mismatch = errors.New("certificate does not match binding or order")

func verifyBundle(b binding, l c.DeploymentLease, chain, key []byte, roots *x509.CertPool, pending string) ([32]byte, error) {
	var zero [32]byte
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return zero, err
	}
	cert := pair.Leaf
	if cert == nil || cert.IsCA || cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return zero, mismatch
	}
	// Local CLI requests and legacy keys may predate the CSR journal.
	var req c.AgentCSRRequest
	if err := loadJSON(filepath.Join(pending, "csr.json"), &req); !os.IsNotExist(err) {
		if err != nil || req.BindingID != l.BindingID || req.PublicKeySHA256 != fmt.Sprintf("%x", sha256.Sum256(cert.RawSubjectPublicKeyInfo)) {
			return zero, mismatch
		}
	}
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() {
			return zero, mismatch
		}
	case *rsa.PublicKey:
		if pub.N.BitLen() != 2048 {
			return zero, mismatch
		}
	default:
		return zero, mismatch
	}
	dns, err := names(b.Domain, b.Sans)
	actual := slices.Clone(cert.DNSNames)
	slices.Sort(actual)
	if err != nil || b.hostname() == "" || !slices.Equal(dns, actual) || len(cert.IPAddresses)+len(cert.URIs)+len(cert.EmailAddresses) != 0 {
		return zero, mismatch
	}
	pin := sha256.Sum256(cert.Raw)
	if !strings.EqualFold(strings.ReplaceAll(l.TargetFingerprint, ":", ""), hex.EncodeToString(pin[:])) || c.NormalizeSerial(l.TargetSerial) != serial(cert) {
		return zero, mismatch
	}
	pool := x509.NewCertPool()
	rest := bytes.TrimSpace(chain)
	for i := 0; len(rest) > 0; i++ {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return zero, mismatch
		}
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return zero, mismatch
		}
		ca, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return zero, e
		}
		if i > 0 {
			if !ca.IsCA {
				return zero, mismatch
			}
			pool.AddCert(ca)
		}
		rest = bytes.TrimSpace(tail)
	}
	_, err = cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, DNSName: b.hostname()})
	return pin, err
}

func stage(b binding, l c.DeploymentLease, roots *x509.CertPool, pending string) (string, [32]byte, error) {
	var zero [32]byte
	if pending == "" {
		pending = filepath.Join(b.Dir, "pending")
	}
	key, err := readFile(filepath.Join(pending, "privkey.pem"), true)
	if err != nil {
		return "", zero, err
	}
	chain, err := readFile(filepath.Join(pending, "fullchain.pem"), false)
	if err != nil {
		return "", zero, err
	}
	pin, err := verifyBundle(b, l, chain, key, roots, pending)
	if err != nil {
		return "", zero, err
	}
	dir := filepath.Join(b.Dir, "releases")
	if err = directory(dir); err != nil {
		return "", zero, err
	}
	tmp, err := os.MkdirTemp(dir, ".stage-")
	if err != nil {
		return "", zero, err
	}
	defer os.RemoveAll(tmp)
	if err = os.Chmod(tmp, 0750); err != nil {
		return "", zero, err
	}
	gid := -1
	if b.TargetGroup != "" {
		gid, err = groupID(b.TargetGroup)
		if err != nil {
			return "", zero, err
		}
		for _, path := range []string{b.Dir, dir, tmp} {
			if err = os.Lchown(path, -1, gid); err != nil {
				return "", zero, err
			}
			if err = os.Chmod(path, 0750); err != nil {
				return "", zero, err
			}
		}
	}
	leaf, _ := pem.Decode(chain)
	if leaf == nil {
		return "", zero, invalidConfig
	}
	files := map[string][]byte{"privkey.pem": key, "fullchain.pem": chain, "cert.pem": pem.EncodeToMemory(leaf)}
	if b.Target == "haproxy" {
		files["combined.pem"] = bytes.Join([][]byte{chain, key}, []byte("\n"))
	}
	for name, data := range files {
		if err = saveForGroup(filepath.Join(tmp, name), data, gid); err != nil {
			return "", zero, err
		}
	}
	release := filepath.Join("releases", l.RunID.String())
	if err = os.Rename(tmp, filepath.Join(b.Dir, release)); err != nil {
		return "", zero, err
	}
	return release, pin, syncDir(dir)
}
