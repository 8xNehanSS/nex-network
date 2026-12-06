// Package decode parses captured frames into Packet values and identifies
// application protocols. Decoding never panics on malformed input.
package decode

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// LinkType is a pcap DLT/LINKTYPE value.
type LinkType uint32

const (
	LinkNull      LinkType = 0
	LinkEthernet  LinkType = 1
	LinkRawAlt1   LinkType = 12
	LinkRawAlt2   LinkType = 14
	LinkRaw       LinkType = 101
	LinkLoop      LinkType = 108
	LinkLinuxSLL  LinkType = 113
	LinkIPv4      LinkType = 228
	LinkIPv6      LinkType = 229
	LinkLinuxSLL2 LinkType = 276
)

func (l LinkType) String() string {
	switch l {
	case LinkNull:
		return "BSD loopback"
	case LinkEthernet:
		return "Ethernet"
	case LinkRaw, LinkRawAlt1, LinkRawAlt2:
		return "Raw IP"
	case LinkLoop:
		return "OpenBSD loopback"
	case LinkLinuxSLL:
		return "Linux cooked"
	case LinkLinuxSLL2:
		return "Linux cooked v2"
	case LinkIPv4:
		return "Raw IPv4"
	case LinkIPv6:
		return "Raw IPv6"
	}
	return fmt.Sprintf("LINKTYPE %d", uint32(l))
}

// TCP flag bits.
const (
	FIN uint8 = 0x01
	SYN uint8 = 0x02
	RST uint8 = 0x04
	PSH uint8 = 0x08
	ACK uint8 = 0x10
	URG uint8 = 0x20
	ECE uint8 = 0x40
	CWR uint8 = 0x80
)

// IP protocol numbers.
const (
	ProtoICMP   uint8 = 1
	ProtoTCP    uint8 = 6
	ProtoUDP    uint8 = 17
	ProtoICMPv6 uint8 = 58
)

// Packet is one decoded frame. Offsets are into Data; -1 means absent.
type Packet struct {
	Seq      uint64
	TS       time.Time
	Data     []byte
	WireLen  int
	LinkType LinkType

	HasEth    bool
	SrcMAC    [6]byte
	DstMAC    [6]byte
	EtherType uint16
	VLAN      uint16

	L3Off, L4Off, PayOff, PayLen int

	IPVersion uint8
	Src, Dst  netip.Addr
	TTL       uint8
	IPProto   uint8
	IPID      uint16
	Fragment  bool

	SrcPort, DstPort uint16
	TCPFlags         uint8
	TCPSeq, TCPAck   uint32
	TCPWin           uint16
	ICMPType         uint8
	ICMPCode         uint8

	Transport string // TCP, UDP, ICMP, ICMPv6, ARP, IGMP, ...
	App       string // application protocol detected in this packet
	Info      string
	// InfoIsSummary is true when Info is the generic TCP/UDP summary (no
	// application dissector replaced it), so it may be rewritten later.
	InfoIsSummary bool

	DNS    *DNSMsg
	TLS    *TLSInfo
	HTTP   *HTTPInfo
	ARP    *ARPInfo
	Cred   *Credential
	Banner string

	Malformed bool
}

// ARPInfo holds the fields of an ARP packet.
type ARPInfo struct {
	Op        uint16
	SenderMAC [6]byte
	SenderIP  netip.Addr
	TargetMAC [6]byte
	TargetIP  netip.Addr
}

// Credential marks a cleartext authentication secret seen in a packet.
// The secret itself is never stored.
type Credential struct {
	Proto  string // FTP, HTTP, POP3, IMAP, SMTP, Telnet
	User   string
	Secret bool // true when the packet carried a password/secret (not just a user name)
}

// Payload returns the transport payload, if any.
func (p *Packet) Payload() []byte {
	if p.PayLen <= 0 || p.PayOff < 0 || p.PayOff+p.PayLen > len(p.Data) {
		return nil
	}
	return p.Data[p.PayOff : p.PayOff+p.PayLen]
}

// Proto is the most specific protocol name for display.
func (p *Packet) Proto() string {
	if p.App != "" {
		return p.App
	}
	if p.Transport != "" {
		return p.Transport
	}
	return "Unknown"
}

// Has reports whether all bits in f are set in the TCP flags.
func (p *Packet) Has(f uint8) bool { return p.TCPFlags&f == f }

// IsTCP / IsUDP helpers.
func (p *Packet) IsTCP() bool { return p.Transport == "TCP" }
func (p *Packet) IsUDP() bool { return p.Transport == "UDP" }

// SrcString/DstString render network-layer (or link-layer) endpoints.
func (p *Packet) SrcString() string {
	if p.Src.IsValid() {
		return p.Src.String()
	}
	if p.HasEth {
		return macStr(p.SrcMAC)
	}
	return ""
}

func (p *Packet) DstString() string {
	if p.Dst.IsValid() {
		return p.Dst.String()
	}
	if p.HasEth {
		if p.DstMAC == [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff} {
			return "Broadcast"
		}
		return macStr(p.DstMAC)
	}
	return ""
}

// FlagString renders TCP flags the way packet analysers usually do.
func FlagString(f uint8) string {
	if f == 0 {
		return "<None>"
	}
	var parts []string
	order := []struct {
		bit  uint8
		name string
	}{{SYN, "SYN"}, {FIN, "FIN"}, {RST, "RST"}, {PSH, "PSH"}, {ACK, "ACK"}, {URG, "URG"}, {ECE, "ECE"}, {CWR, "CWR"}}
	for _, o := range order {
		if f&o.bit != 0 {
			parts = append(parts, o.name)
		}
	}
	return strings.Join(parts, ", ")
}

// TCPSummary renders a TCP info line using relative sequence numbers.
func TCPSummary(p *Packet, relSeq, relAck uint32) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d → %d [%s] Seq=%d", p.SrcPort, p.DstPort, FlagString(p.TCPFlags), relSeq)
	if p.TCPFlags&ACK != 0 {
		fmt.Fprintf(&sb, " Ack=%d", relAck)
	}
	fmt.Fprintf(&sb, " Win=%d Len=%d", p.TCPWin, max(p.PayLen, 0))
	return sb.String()
}

func macStr(m [6]byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// MACString formats a hardware address.
func MACString(m [6]byte) string { return macStr(m) }

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }
