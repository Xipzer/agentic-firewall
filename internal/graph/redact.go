package graph

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"

	"github.com/Xipzer/agentic-firewall/internal/netx"
)

// Redact replaces every address inside hide with a stable token (lan-xxxxxxxx)
// and drops node names, so a briefing sent to a model, local or remote, does
// not hand over a map of the network. Whoever answers the model's endpoint
// sees everything we send it; this bounds what that is. The same address
// always maps to the same token under one key, so the briefing still reads
// coherently, and the mapping never leaves this machine.
func Redact(text string, hide []netip.Prefix, key []byte) string {
	isAddrChar := func(r byte) bool {
		return r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == ':' || r == '.'
	}
	var b strings.Builder
	lines := strings.Split(text, "\n")
	for li, line := range lines {
		if strings.HasPrefix(line, "nodes: ") {
			continue
		}
		for i := 0; i < len(line); {
			if !isAddrChar(line[i]) {
				b.WriteByte(line[i])
				i++
				continue
			}
			j := i
			for j < len(line) && isAddrChar(line[j]) {
				j++
			}
			b.WriteString(redactRun(line[i:j], hide, key))
			i = j
		}
		if li < len(lines)-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// Token is the pseudonym for one address under a key.
func Token(a netip.Addr, key []byte) string {
	m := hmac.New(sha256.New, key)
	raw := a.Unmap().As16()
	m.Write(raw[:])
	return "lan-" + hex.EncodeToString(m.Sum(nil))[:8]
}

// maxAddrText is the longest textual address: ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255.
const maxAddrText = 45

// redactRun redacts the addresses inside one run of address characters.
// Addresses do not always stand alone: a word made of hex letters ("id:",
// "add:"), a port, a trailing dot or a wider IPv6 form ("::10.0.0.5",
// "64:ff9b::10.0.0.5") can share the run. So at each position it takes the
// longest address that starts there. A hidden one becomes its token; a
// public IPv6 one is passed through one group at a time, so a hidden address
// written inside it is still found.
func redactRun(run string, hide []netip.Prefix, key []byte) string {
	var b strings.Builder
	for i := 0; i < len(run); {
		end := -1
		var a netip.Addr
		for j := min(len(run), i+maxAddrText); j > i; j-- {
			if x, err := netip.ParseAddr(run[i:j]); err == nil {
				end, a = j, x
				break
			}
		}
		switch {
		case end < 0:
			b.WriteByte(run[i])
			i++
		case netx.Contains(hide, a):
			b.WriteString(Token(a, key))
			i = end
		case strings.IndexByte(run[i:end], ':') >= 0:
			k := i + strings.IndexByte(run[i:end], ':') + 1
			b.WriteString(run[i:k])
			i = k
		default:
			b.WriteString(run[i:end])
			i = end
		}
	}
	return b.String()
}
