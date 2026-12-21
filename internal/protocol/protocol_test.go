package protocol

import (
	"encoding/base64"
	"fmt"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDomainHelpers(t *testing.T) {
	for in, want := range map[string]string{
		" WWW.Example.COM. ": "www.example.com",
		"*.Example.Co.UK":    "*.example.co.uk",
		"Bücher.de":          "xn--bcher-kva.de",
	} {
		v, err := NormalizeDomain(in)
		if err != nil || v != want {
			t.Fatalf("%s => %s %v", in, v, err)
		}
	}
	for _, v := range []string{
		"localhost", "com", "co.uk", "127.0.0.1", "::1", "a..test",
		"**.example.org", "a/b.test", "../bad", "https://example.com", "-x.org", "bad_name.com",
	} {
		if _, err := NormalizeDomain(v); err == nil {
			t.Errorf("accepted invalid domain %q", v)
		}
	}
	if v, err := ExtractApexDomain("*.app.Example.co.uk"); err != nil || v != "example.co.uk" {
		t.Fatal(v, err)
	}
	if v, err := LocalSiteID("*.Example.com"); err != nil || v != "_wildcard.example.com" {
		t.Fatal(v, err)
	}
	if v, err := SiteCertDir("*.example.com"); err != nil || v != "/etc/ssl/spug/_wildcard.example.com/" {
		t.Fatal(v, err)
	}
	if _, err := SiteCertDir("../../etc/shadow"); err == nil {
		t.Fatal("path traversal accepted")
	}
}

func TestTargetVersionGate(t *testing.T) {
	wantMin := map[string]string{
		"nginx":      "1.4.0",
		"apache":     "1.4.1",
		"haproxy":    "1.4.2",
		"postfix":    "1.4.2",
		"dovecot":    "1.4.2",
		"files_hook": "1.4.2",
	}
	for target, minVer := range wantMin {
		got, ok := MinVersion(target)
		if !ok || got != minVer {
			t.Fatalf("MinVersion(%q) = %q, %v; want %q, true", target, got, ok, minVer)
		}
		if !SupportsTarget("1.4.2", target, []string{target}) || SupportsTarget("2.0.0", target, nil) {
			t.Fatal(target)
		}
		if SupportsTarget("1.4.0", target, []string{target}) != (target == "nginx") {
			t.Fatal("legacy version gate mismatch for", target)
		}
	}
	if _, ok := MinVersion("unknown"); ok {
		t.Fatal("expected unknown target to return ok=false")
	}
	if SupportsTarget("1.4.2-rc1", "nginx", []string{"nginx"}) {
		t.Fatal("prerelease version should not satisfy stable target gate")
	}
}

func TestSerialNormalization(t *testing.T) {
	for input, want := range map[string]string{
		"3a4": "3a4", "03A4": "3a4", " 00:03: A4\t": "3a4",
		"00:00": "0", "0": "0", "00:0F:00": "f00", "": "", " : ": "",
	} {
		if got := NormalizeSerial(input); got != want {
			t.Errorf("NormalizeSerial(%q) = %q, want %q", input, got, want)
		}
	}
	if got := FormatSerial(big.NewInt(0x3a4)); got != NormalizeSerial("03:A4") {
		t.Errorf("FormatSerial = %q", got)
	}
	if FormatSerial(nil) != "" || FormatSerial(big.NewInt(0)) != "0" {
		t.Error("missing serial and zero must remain distinct")
	}
}

func TestSignatureWindowReplayAndHeaders(t *testing.T) {
	pub, key, err := GenerateAgentKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1780000000, 0)
	g := NewNonceGuard(1)
	r := AgentRequest{
		Method:     "POST",
		RequestURI: "/agent/v1/poll?z=2&a=1",
		Timestamp:  now.Add(5 * time.Minute).Format(time.RFC3339),
		AgentID:    "abc",
		Nonce:      "unique",
		Body:       []byte("body"),
	}
	sig, err := SignAgentRequest(key, r)
	if err != nil {
		t.Fatal(err)
	}
	hdrs := AgentSignatureHeaders(r, sig)
	if hdrs[HeaderAgentID] != "abc" || hdrs[HeaderNonce] != "unique" || hdrs[HeaderTimestamp] != r.Timestamp {
		t.Fatalf("unexpected headers: %+v", hdrs)
	}
	decodedSig, err := base64.StdEncoding.DecodeString(hdrs[HeaderSignature])
	if err != nil || len(decodedSig) != len(sig) {
		t.Fatalf("invalid signature header: %v", err)
	}

	r.RequestURI = "/agent/v1/poll?a=1&z=2"
	if VerifyAgentRequest(pub, r, sig, now.Add(-time.Second), g) {
		t.Fatal("accepted timestamp outside clock skew window")
	}
	var wg sync.WaitGroup
	var passed atomic.Int64
	for range 16 {
		wg.Go(func() {
			if VerifyAgentRequest(pub, r, sig, now, g) {
				passed.Add(1)
			}
		})
	}
	wg.Wait()
	if passed.Load() != 1 || VerifyAgentRequest(pub, r, sig, now.Add(10*time.Minute), g) {
		t.Fatal("replay guard failed")
	}
	r.Nonce = "fresh"
	r.Timestamp = fmt.Sprint(now.Add(11 * time.Minute).Unix())
	sig, err = SignAgentRequest(key, r)
	if err != nil || !VerifyAgentRequest(pub, r, sig, now.Add(11*time.Minute), g) {
		t.Fatal("nonce expiry failed")
	}
}
