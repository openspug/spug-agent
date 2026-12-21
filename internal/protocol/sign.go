package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// HTTP headers carrying the Ed25519 request signature and anti-replay metadata.
const (
	HeaderSignature = "X-Signature"
	HeaderAgentID   = "X-Agent-ID"
	HeaderTimestamp = "X-Timestamp"
	HeaderNonce     = "X-Nonce"
)

// GenerateAgentKey creates the local signing identity. Only the public half is enrolled.
func GenerateAgentKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(nil)
}

// AgentRequest contains the exact signed fields before transport encoding.
type AgentRequest struct {
	Method, RequestURI, AgentID, Timestamp, Nonce string
	Body                                          []byte
}

func (r AgentRequest) canonical() ([]byte, error) {
	u, err := url.ParseRequestURI(r.RequestURI)
	if err != nil || u.IsAbs() || !strings.HasPrefix(r.RequestURI, "/") {
		return nil, errors.New("invalid path")
	}
	for _, v := range []string{r.Method, r.AgentID, r.Timestamp, r.Nonce} {
		if v == "" || len(v) > 128 || strings.ContainsAny(v, "\r\n") {
			return nil, errors.New("invalid signature field")
		}
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errors.New("invalid query")
	}
	for _, values := range q {
		slices.Sort(values)
	}
	path := u.EscapedPath()
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return fmt.Appendf(nil, "%s\n%s\n%x\n%s\n%s\n%s", r.Method, path, sha256.Sum256(r.Body), r.AgentID, r.Timestamp, r.Nonce), nil
}

// SignAgentRequest signs the canonical method, target, body digest, identity, timestamp and nonce.
func SignAgentRequest(key ed25519.PrivateKey, r AgentRequest) ([]byte, error) {
	b, err := r.canonical()
	if err != nil {
		return nil, err
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid signing key")
	}
	return ed25519.Sign(key, b), nil
}

// AgentSignatureHeaders returns the HTTP headers required to authenticate a signed AgentRequest.
func AgentSignatureHeaders(r AgentRequest, sig []byte) map[string]string {
	return map[string]string{
		HeaderSignature: base64.StdEncoding.EncodeToString(sig),
		HeaderAgentID:   r.AgentID,
		HeaderTimestamp: r.Timestamp,
		HeaderNonce:     r.Nonce,
	}
}

// NonceGuard fails closed at capacity, retaining accepted nonces across both clock-skew limits.
type NonceGuard struct {
	mu    sync.Mutex
	limit int
	seen  map[string]time.Time
}

// NewNonceGuard bounds memory without evicting valid anti-replay state.
func NewNonceGuard(limit int) *NonceGuard {
	return &NonceGuard{limit: limit, seen: make(map[string]time.Time)}
}

func (g *NonceGuard) accept(key string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if expiry, ok := g.seen[key]; ok && !now.After(expiry) {
		return false
	}
	if len(g.seen) >= g.limit {
		for k, t := range g.seen {
			if now.After(t) {
				delete(g.seen, k)
			}
		}
	}
	if len(g.seen) >= g.limit {
		return false
	}
	g.seen[key] = now.Add(10 * time.Minute)
	return true
}

// VerifyAgentRequest consumes a nonce only after validating the signature and timestamp.
func VerifyAgentRequest(key ed25519.PublicKey, r AgentRequest, sig []byte, now time.Time, g *NonceGuard) bool {
	if g == nil || len(key) != ed25519.PublicKeySize {
		return false
	}
	t, err := time.Parse(time.RFC3339, r.Timestamp)
	if err != nil {
		sec, err := strconv.ParseInt(r.Timestamp, 10, 64)
		if err != nil {
			return false
		}
		t = time.Unix(sec, 0)
	}
	if t.Before(now.Add(-5*time.Minute)) || t.After(now.Add(5*time.Minute)) {
		return false
	}
	b, err := r.canonical()
	return err == nil && ed25519.Verify(key, b, sig) && g.accept(r.AgentID+"\n"+r.Nonce, now)
}
