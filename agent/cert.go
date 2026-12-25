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
	return newCSR(dir, dns, algo)
}

func newCSR(dir string, dns []string, algo string) ([]byte, error) {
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
	pending := filepath.Join(dir, "pending")
	if err = pendingDirectory(pending); err != nil {
		return nil, err
	}
	// A new private key invalidates the previous pending chain and order.
	for _, name := range []string{"fullchain.pem", "csr.json"} {
		if err = os.Remove(filepath.Join(pending, name)); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	if err = save(filepath.Join(pending, "privkey.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})); err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

func (a client) submitCSR(ctx context.Context, b binding, task c.AgentCSRTask) error {
	dns, err := names(b.Domain, b.Sans)
	expected := slices.Clone(task.SANs)
	slices.Sort(expected)
	if err != nil || task.OrderID == uuid.Nil || task.BindingID == uuid.Nil || task.Domain != b.Domain || !slices.Equal(dns, expected) {
		return mismatch
	}
	lock, err := lockDir(b.Dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	pending := filepath.Join(b.Dir, "pending")
	if err = pendingDirectory(pending); err != nil {
		return err
	}
	file := filepath.Join(pending, "csr.json")
	var req c.AgentCSRRequest
	err = loadJSON(file, &req)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if req.OrderID != task.OrderID || req.BindingID != task.BindingID {
		csr, err := newCSR(b.Dir, dns, task.KeyAlgorithm)
		if err != nil {
			return err
		}
		block, _ := pem.Decode(csr)
		parsed, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			return err
		}
		req = c.AgentCSRRequest{OrderID: task.OrderID, BindingID: task.BindingID, CSRPEM: string(csr), PublicKeySHA256: fmt.Sprintf("%x", sha256.Sum256(parsed.RawSubjectPublicKeyInfo))}
		if err = saveJSON(file, req); err != nil {
			return err
		}
	}
	var ack c.ActionResponse
	return a.post(ctx, "csr", req, &ack)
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

func (t target) ensureBundle(l c.DeploymentLease, roots *x509.CertPool) error {
	pending := filepath.Join(t.Dir, "pending")
	if err := pendingDirectory(pending); err != nil {
		return err
	}
	path := filepath.Join(pending, "fullchain.pem")
	keyPath := filepath.Join(pending, "privkey.pem")
	if _, err := os.Lstat(path); err == nil {
		if existing, rErr := readFile(path, false); rErr == nil {
			if key, kErr := readFile(keyPath, true); kErr == nil {
				if _, vErr := verifyBundle(t.binding, l, existing, key, roots); vErr == nil {
					return nil
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	chain, err := t.download()
	if err != nil {
		return err
	}
	key, err := readFile(keyPath, true)
	if err != nil {
		return err
	}
	if _, err = verifyBundle(t.binding, l, chain, key, roots); err != nil {
		return err
	}
	return save(path, chain)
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

func verifyBundle(b binding, l c.DeploymentLease, chain, key []byte, roots *x509.CertPool) ([32]byte, error) {
	var zero [32]byte
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return zero, err
	}
	cert := pair.Leaf
	if cert == nil || cert.IsCA || cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return zero, mismatch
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
	if err != nil || !slices.Equal(dns, actual) || len(cert.IPAddresses)+len(cert.URIs)+len(cert.EmailAddresses) != 0 {
		return zero, mismatch
	}
	pin := sha256.Sum256(cert.Raw)
	if !strings.EqualFold(strings.ReplaceAll(l.TargetFingerprint, ":", ""), hex.EncodeToString(pin[:])) || c.NormalizeSerial(l.TargetSerial) != serial(cert) {
		return zero, mismatch
	}
	pool, err := intermediates(chain)
	if err != nil {
		return zero, err
	}
	_, err = cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, DNSName: b.hostname()})
	return pin, err
}

// Only certificate PEM blocks may be copied to public release files.
func intermediates(chain []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest := bytes.TrimSpace(chain)
	for i := 0; len(rest) > 0; i++ {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, mismatch
		}
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			bytes.Count(rest[:len(rest)-len(tail)], []byte("-----BEGIN ")) != 1 {
			return nil, mismatch
		}
		ca, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return nil, e
		}
		if i > 0 {
			if !ca.IsCA {
				return nil, mismatch
			}
			pool.AddCert(ca)
		}
		rest = bytes.TrimSpace(tail)
	}
	return pool, nil
}

func stage(b binding, l c.DeploymentLease, roots *x509.CertPool) (string, [32]byte, error) {
	var zero [32]byte
	pending := filepath.Join(b.Dir, "pending")
	key, err := readFile(filepath.Join(pending, "privkey.pem"), true)
	if err != nil {
		return "", zero, err
	}
	chain, err := readFile(filepath.Join(pending, "fullchain.pem"), false)
	if err != nil {
		return "", zero, err
	}
	pin, err := verifyBundle(b, l, chain, key, roots)
	if err != nil {
		return "", zero, err
	}
	release := filepath.Join("releases", l.RunID.String())
	if err = b.writeRelease(release, chain, key, -1, -1); err != nil {
		return "", zero, err
	}
	return release, pin, nil
}

func (b binding) writeRelease(release string, chain, key []byte, uid, gid int) error {
	dir := filepath.Join(b.Dir, "releases")
	if err := directory(dir); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(dir, ".stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	keyMode := os.FileMode(0600)
	if b.TargetGroup != "" {
		gid, err = groupID(b.TargetGroup)
		if err != nil {
			return err
		}
		keyMode = 0640
		for _, path := range []string{b.Dir, dir} {
			if err = os.Lchown(path, -1, gid); err != nil {
				return err
			}
			if err = os.Chmod(path, 0750); err != nil {
				return err
			}
		}
	}
	leaf, _ := pem.Decode(chain)
	files := map[string][]byte{"privkey.pem": key, "fullchain.pem": chain, "cert.pem": pem.EncodeToMemory(leaf)}
	if b.Target == "haproxy" {
		files["combined.pem"] = bytes.Join([][]byte{chain, key}, []byte("\n"))
	}
	for name, data := range files {
		mode := keyMode
		if name == "fullchain.pem" || name == "cert.pem" {
			mode = 0644
		}
		if err = saveOwned(filepath.Join(tmp, name), data, uid, gid, mode); err != nil {
			return err
		}
	}
	if uid >= 0 || gid >= 0 {
		if err = os.Lchown(tmp, uid, gid); err != nil {
			return err
		}
	}
	if err = os.Chmod(tmp, 0750); err != nil {
		return err
	}
	if err = os.Rename(tmp, filepath.Join(b.Dir, release)); err != nil {
		return err
	}
	return syncDir(dir)
}
