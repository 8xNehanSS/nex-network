// Package netutil holds small address and text helpers shared across the analyser.
package netutil

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
)

// Scope classifies an address for display and for direction/exfiltration logic.
type Scope uint8

const (
	ScopeUnknown Scope = iota
	ScopeLoopback
	ScopePrivate
	ScopeLinkLocal
	ScopeMulticast
	ScopeBroadcast
	ScopePublic
)

func (s Scope) String() string {
	switch s {
	case ScopeLoopback:
		return "loopback"
	case ScopePrivate:
		return "private"
	case ScopeLinkLocal:
		return "link-local"
	case ScopeMulticast:
		return "multicast"
	case ScopeBroadcast:
		return "broadcast"
	case ScopePublic:
		return "public"
	}
	return "unknown"
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Classify returns the scope of an address.
func Classify(a netip.Addr) Scope {
	if !a.IsValid() {
		return ScopeUnknown
	}
	a = a.Unmap()
	switch {
	case a.IsLoopback():
		return ScopeLoopback
	case a.IsMulticast():
		return ScopeMulticast
	case a.Is4() && (a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || a.As4()[3] == 255 && a.IsPrivate()):
		return ScopeBroadcast
	case a.IsLinkLocalUnicast():
		return ScopeLinkLocal
	case a.IsPrivate() || cgnat.Contains(a):
		return ScopePrivate
	case a.IsUnspecified():
		return ScopeUnknown
	}
	return ScopePublic
}

// IsExternal reports whether the address is a routable internet address.
func IsExternal(a netip.Addr) bool { return Classify(a) == ScopePublic }

// IsInternal reports whether the address belongs to a local network.
func IsInternal(a netip.Addr) bool {
	switch Classify(a) {
	case ScopePrivate, ScopeLinkLocal, ScopeLoopback:
		return true
	}
	return false
}

// MAC formats a 6-byte hardware address.
func MAC(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

// Bytes renders a byte count in human units.
func Bytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// Entropy returns the Shannon entropy (bits per symbol) of s.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// twoLevelSuffixes are public suffixes where the registrable domain has three labels.
var twoLevelSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true, "com.au": true, "net.au": true,
	"org.au": true, "co.jp": true, "co.nz": true, "co.in": true, "com.br": true, "com.cn": true,
	"com.sg": true, "co.za": true, "com.mx": true, "co.kr": true, "com.tr": true, "com.lk": true,
}

// RegisteredDomain approximates the registrable domain ("example.co.uk" for "a.b.example.co.uk").
func RegisteredDomain(name string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	labels := strings.Split(name, ".")
	if len(labels) <= 2 {
		return name
	}
	last2 := strings.Join(labels[len(labels)-2:], ".")
	if twoLevelSuffixes[last2] && len(labels) >= 3 {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return last2
}

// Printable returns a short printable rendering of a payload prefix.
func Printable(b []byte, max int) string {
	if len(b) > max {
		b = b[:max]
	}
	var sb strings.Builder
	for _, c := range b {
		if c >= 32 && c < 127 {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

// FirstLine returns the first CRLF/LF terminated line of b (without the terminator).
func FirstLine(b []byte, max int) string {
	for i, c := range b {
		if c == '\r' || c == '\n' {
			b = b[:i]
			break
		}
	}
	if len(b) > max {
		b = b[:max]
	}
	return string(b)
}
