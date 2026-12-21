package protocol

import (
	"math/big"
	"strings"
)

// NormalizeSerial returns lowercase hex without separators or leading zeroes.
func NormalizeSerial(s string) string {
	s = strings.ReplaceAll(strings.Join(strings.Fields(s), ""), ":", "")
	if s == "" {
		return ""
	}
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return strings.ToLower(s)
}

// FormatSerial preserves a missing certificate serial as an empty string.
func FormatSerial(n *big.Int) string {
	if n == nil {
		return ""
	}
	return NormalizeSerial(n.Text(16))
}
