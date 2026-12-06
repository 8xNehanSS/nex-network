package decode

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"
)

// Decode parses a captured frame. data is retained by the returned Packet.
func Decode(data []byte, lt LinkType, ts time.Time, wireLen int) *Packet {
	p := &Packet{Data: data, LinkType: lt, TS: ts, WireLen: wireLen, L3Off: -1, L4Off: -1, PayOff: -1}
	if p.WireLen < len(data) {
		p.WireLen = len(data)
	}
	switch lt {
	case LinkEthernet:
		p.decodeEthernet()
	case LinkRaw, LinkRawAlt1, LinkRawAlt2:
		p.decodeRawIP(0)
	case LinkIPv4:
		p.decodeIPv4(0)
	case LinkIPv6:
		p.decodeIPv6(0)
	case LinkNull, LinkLoop:
		if len(data) < 4 {
			p.malformed("truncated loopback header")
			break
		}
		fam := binary.LittleEndian.Uint32(data)
		if lt == LinkLoop || fam > 0xffff {
			fam = binary.BigEndian.Uint32(data)
		}
		switch fam {
		case 2:
			p.decodeIPv4(4)
		case 10, 24, 28, 30:
			p.decodeIPv6(4)
		default:
			p.Transport = "Loopback"
			p.Info = fmt.Sprintf("Unknown address family %d", fam)
		}
	case LinkLinuxSLL:
		if len(data) < 16 {
			p.malformed("truncated SLL header")
			break
		}
		if be16(data[4:]) == 6 {
			copy(p.SrcMAC[:], data[6:12])
		}
		p.decodeEtherType(be16(data[14:]), 16)
	case LinkLinuxSLL2:
		if len(data) < 20 {
			p.malformed("truncated SLL2 header")
			break
		}
		if data[11] == 6 {
			copy(p.SrcMAC[:], data[12:18])
		}
		p.decodeEtherType(be16(data[0:]), 20)
	default:
		p.Transport = "Unknown"
		p.Info = "Unsupported link type " + lt.String()
	}
	if (p.Transport == "TCP" || p.Transport == "UDP") && !p.Malformed {
		before := p.Info
		identifyApp(p)
		p.InfoIsSummary = p.Info == before
	}
	return p
}

func (p *Packet) malformed(why string) {
	p.Malformed = true
	if p.Transport == "" {
		p.Transport = "Malformed"
	}
	p.Info = "Malformed packet: " + why
}

func (p *Packet) decodeEthernet() {
	b := p.Data
	if len(b) < 14 {
		p.malformed("truncated Ethernet header")
		return
	}
	p.HasEth = true
	copy(p.DstMAC[:], b[0:6])
	copy(p.SrcMAC[:], b[6:12])
	et := be16(b[12:])
	off := 14
	for (et == 0x8100 || et == 0x88a8 || et == 0x9100) && len(b) >= off+4 {
		p.VLAN = be16(b[off:]) & 0x0fff
		et = be16(b[off+2:])
		off += 4
	}
	p.decodeEtherType(et, off)
}

func (p *Packet) decodeEtherType(et uint16, off int) {
	p.EtherType = et
	switch et {
	case 0x0800:
		p.decodeIPv4(off)
	case 0x86dd:
		p.decodeIPv6(off)
	case 0x0806:
		p.decodeARP(off)
	default:
		if et <= 1500 {
			if len(p.Data) >= off+2 && p.Data[off] == 0x42 && p.Data[off+1] == 0x42 {
				p.Transport = "STP"
				p.Info = "Spanning Tree BPDU"
			} else {
				p.Transport = "LLC"
				p.Info = fmt.Sprintf("IEEE 802.3 LLC, length %d", et)
			}
			return
		}
		p.Transport = etherTypeName(et)
		p.Info = fmt.Sprintf("EtherType 0x%04x", et)
	}
}

func etherTypeName(et uint16) string {
	switch et {
	case 0x88cc:
		return "LLDP"
	case 0x888e:
		return "EAPOL"
	case 0x8863, 0x8864:
		return "PPPoE"
	case 0x8847, 0x8848:
		return "MPLS"
	case 0x88e5:
		return "MACsec"
	case 0x893a:
		return "IEEE1905"
	case 0x8035:
		return "RARP"
	case 0x8899:
		return "Realtek"
	case 0x88f7:
		return "PTP"
	}
	return fmt.Sprintf("0x%04x", et)
}

func (p *Packet) decodeRawIP(off int) {
	if len(p.Data) <= off {
		p.malformed("empty IP packet")
		return
	}
	switch p.Data[off] >> 4 {
	case 4:
		p.decodeIPv4(off)
	case 6:
		p.decodeIPv6(off)
	default:
		p.malformed(fmt.Sprintf("unknown IP version %d", p.Data[off]>>4))
	}
}

func (p *Packet) decodeIPv4(off int) {
	b := p.Data[off:]
	if len(b) < 20 || b[0]>>4 != 4 {
		p.malformed("truncated or invalid IPv4 header")
		return
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || ihl > len(b) {
		p.malformed("bad IPv4 header length")
		return
	}
	total := int(be16(b[2:]))
	// Segmentation offload can leave total length 0 or larger than what was captured.
	if total == 0 || total > len(b) {
		total = len(b)
	}
	if total < ihl {
		p.malformed("IPv4 total length shorter than header")
		return
	}
	p.IPVersion = 4
	p.L3Off = off
	p.IPID = be16(b[4:])
	fl := be16(b[6:])
	fragOff := fl & 0x1fff
	mf := fl&0x2000 != 0
	p.TTL = b[8]
	p.IPProto = b[9]
	p.Src = netip.AddrFrom4([4]byte(b[12:16]))
	p.Dst = netip.AddrFrom4([4]byte(b[16:20]))
	p.Fragment = fragOff != 0 || mf
	if fragOff != 0 {
		p.Transport = ipProtoName(p.IPProto)
		p.Info = fmt.Sprintf("Fragmented IP protocol (proto=%s, off=%d, ID=0x%04x)", ipProtoName(p.IPProto), int(fragOff)*8, p.IPID)
		return
	}
	p.decodeL4(p.IPProto, off+ihl, off+total)
}

func (p *Packet) decodeIPv6(off int) {
	b := p.Data[off:]
	if len(b) < 40 || b[0]>>4 != 6 {
		p.malformed("truncated or invalid IPv6 header")
		return
	}
	p.IPVersion = 6
	p.L3Off = off
	plen := int(be16(b[4:]))
	nh := b[6]
	p.TTL = b[7]
	p.Src = netip.AddrFrom16([16]byte(b[8:24]))
	p.Dst = netip.AddrFrom16([16]byte(b[24:40]))
	end := off + 40 + plen
	if plen == 0 || end > len(p.Data) {
		end = len(p.Data)
	}
	cur := off + 40
	for i := 0; i < 8; i++ {
		switch nh {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if cur+2 > end {
				p.malformed("truncated IPv6 extension header")
				return
			}
			next := p.Data[cur]
			cur += (int(p.Data[cur+1]) + 1) * 8
			nh = next
			continue
		case 44: // fragment
			if cur+8 > end {
				p.malformed("truncated IPv6 fragment header")
				return
			}
			next := p.Data[cur]
			fragOff := be16(p.Data[cur+2:]) >> 3
			mf := p.Data[cur+3]&1 != 0
			cur += 8
			nh = next
			p.Fragment = fragOff != 0 || mf
			if fragOff != 0 {
				p.IPProto = nh
				p.Transport = ipProtoName(nh)
				p.Info = fmt.Sprintf("IPv6 fragment (proto=%s, off=%d)", ipProtoName(nh), int(fragOff)*8)
				return
			}
			continue
		case 51: // AH
			if cur+2 > end {
				p.malformed("truncated AH header")
				return
			}
			next := p.Data[cur]
			cur += (int(p.Data[cur+1]) + 2) * 4
			nh = next
			continue
		}
		break
	}
	if cur > end {
		p.malformed("IPv6 extension headers exceed packet")
		return
	}
	p.IPProto = nh
	p.decodeL4(nh, cur, end)
}

func ipProtoName(n uint8) string {
	switch n {
	case 1:
		return "ICMP"
	case 2:
		return "IGMP"
	case 4:
		return "IPIP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 41:
		return "IPv6-in-IPv4"
	case 47:
		return "GRE"
	case 50:
		return "ESP"
	case 51:
		return "AH"
	case 58:
		return "ICMPv6"
	case 59:
		return "IPv6-NoNxt"
	case 89:
		return "OSPF"
	case 103:
		return "PIM"
	case 112:
		return "VRRP"
	case 132:
		return "SCTP"
	}
	return fmt.Sprintf("IP-%d", n)
}

func (p *Packet) decodeL4(proto uint8, off, end int) {
	p.L4Off = off
	if end > len(p.Data) {
		end = len(p.Data)
	}
	if off > end {
		p.malformed("transport header beyond packet")
		return
	}
	b := p.Data[off:end]
	switch proto {
	case ProtoTCP:
		p.Transport = "TCP"
		if len(b) < 20 {
			p.malformed("truncated TCP header")
			return
		}
		p.SrcPort, p.DstPort = be16(b), be16(b[2:])
		p.TCPSeq, p.TCPAck = be32(b[4:]), be32(b[8:])
		doff := int(b[12]>>4) * 4
		p.TCPFlags = b[13]
		p.TCPWin = be16(b[14:])
		if doff < 20 || doff > len(b) {
			p.malformed("bad TCP data offset")
			return
		}
		p.PayOff = off + doff
		p.PayLen = len(b) - doff
		p.Info = TCPSummary(p, p.TCPSeq, p.TCPAck)
	case ProtoUDP:
		p.Transport = "UDP"
		if len(b) < 8 {
			p.malformed("truncated UDP header")
			return
		}
		p.SrcPort, p.DstPort = be16(b), be16(b[2:])
		ulen := int(be16(b[4:]))
		if ulen < 8 || ulen > len(b) {
			ulen = len(b)
		}
		p.PayOff = off + 8
		p.PayLen = ulen - 8
		p.Info = fmt.Sprintf("%d → %d Len=%d", p.SrcPort, p.DstPort, p.PayLen)
	case ProtoICMP:
		p.Transport = "ICMP"
		if len(b) < 4 {
			p.malformed("truncated ICMP header")
			return
		}
		p.ICMPType, p.ICMPCode = b[0], b[1]
		hdr := 4
		if len(b) >= 8 {
			hdr = 8
		}
		p.PayOff, p.PayLen = off+hdr, len(b)-hdr
		p.Info = icmpInfo(p.ICMPType, p.ICMPCode, b)
	case ProtoICMPv6:
		p.Transport = "ICMPv6"
		if len(b) < 4 {
			p.malformed("truncated ICMPv6 header")
			return
		}
		p.ICMPType, p.ICMPCode = b[0], b[1]
		hdr := 4
		if len(b) >= 8 {
			hdr = 8
		}
		p.PayOff, p.PayLen = off+hdr, len(b)-hdr
		p.Info = icmp6Info(p.ICMPType, b)
	default:
		p.Transport = ipProtoName(proto)
		p.PayOff, p.PayLen = off, len(b)
		p.Info = fmt.Sprintf("%s, %d bytes", ipProtoName(proto), len(b))
		if proto == 2 && len(b) >= 8 {
			p.Info = igmpInfo(b)
		}
	}
}

// ICMPTypeName names common ICMPv4 types.
func ICMPTypeName(t, c uint8) string {
	switch t {
	case 0:
		return "Echo (ping) reply"
	case 3:
		names := map[uint8]string{0: "network unreachable", 1: "host unreachable", 2: "protocol unreachable", 3: "port unreachable", 4: "fragmentation needed", 9: "network prohibited", 10: "host prohibited", 13: "communication prohibited"}
		if n, ok := names[c]; ok {
			return "Destination unreachable (" + n + ")"
		}
		return fmt.Sprintf("Destination unreachable (code %d)", c)
	case 4:
		return "Source quench"
	case 5:
		return "Redirect"
	case 8:
		return "Echo (ping) request"
	case 9:
		return "Router advertisement"
	case 10:
		return "Router solicitation"
	case 11:
		if c == 1 {
			return "Time exceeded (fragment reassembly)"
		}
		return "Time-to-live exceeded"
	case 12:
		return "Parameter problem"
	case 13:
		return "Timestamp request"
	case 14:
		return "Timestamp reply"
	}
	return fmt.Sprintf("Type %d code %d", t, c)
}

func icmpInfo(t, c uint8, b []byte) string {
	s := ICMPTypeName(t, c)
	if (t == 0 || t == 8) && len(b) >= 8 {
		s += fmt.Sprintf("  id=0x%04x, seq=%d, len=%d", be16(b[4:]), be16(b[6:]), len(b)-8)
	}
	return s
}

// ICMPv6TypeName names common ICMPv6 types.
func ICMPv6TypeName(t uint8) string {
	switch t {
	case 1:
		return "Destination unreachable"
	case 2:
		return "Packet too big"
	case 3:
		return "Time exceeded"
	case 4:
		return "Parameter problem"
	case 128:
		return "Echo (ping) request"
	case 129:
		return "Echo (ping) reply"
	case 130:
		return "Multicast listener query"
	case 131:
		return "Multicast listener report"
	case 133:
		return "Router solicitation"
	case 134:
		return "Router advertisement"
	case 135:
		return "Neighbor solicitation"
	case 136:
		return "Neighbor advertisement"
	case 137:
		return "Redirect"
	case 143:
		return "Multicast listener report v2"
	}
	return fmt.Sprintf("Type %d", t)
}

func icmp6Info(t uint8, b []byte) string {
	s := ICMPv6TypeName(t)
	if (t == 135 || t == 136) && len(b) >= 24 {
		s += " for " + netip.AddrFrom16([16]byte(b[8:24])).String()
	}
	if (t == 128 || t == 129) && len(b) >= 8 {
		s += fmt.Sprintf("  id=0x%04x, seq=%d", be16(b[4:]), be16(b[6:]))
	}
	return s
}

func igmpInfo(b []byte) string {
	switch b[0] {
	case 0x11:
		return "Membership query"
	case 0x16:
		return "Membership report v2 group " + netip.AddrFrom4([4]byte(b[4:8])).String()
	case 0x17:
		return "Leave group " + netip.AddrFrom4([4]byte(b[4:8])).String()
	case 0x22:
		return "Membership report v3"
	}
	return fmt.Sprintf("IGMP type 0x%02x", b[0])
}

func (p *Packet) decodeARP(off int) {
	p.Transport = "ARP"
	b := p.Data[off:]
	if len(b) < 28 || be16(b[0:]) != 1 || be16(b[2:]) != 0x0800 || b[4] != 6 || b[5] != 4 {
		p.Info = "ARP (non Ethernet/IPv4)"
		if len(b) < 8 {
			p.malformed("truncated ARP")
		}
		return
	}
	a := &ARPInfo{Op: be16(b[6:])}
	copy(a.SenderMAC[:], b[8:14])
	a.SenderIP = netip.AddrFrom4([4]byte(b[14:18]))
	copy(a.TargetMAC[:], b[18:24])
	a.TargetIP = netip.AddrFrom4([4]byte(b[24:28]))
	p.ARP = a
	p.L3Off = off
	p.Src, p.Dst = netip.Addr{}, netip.Addr{}
	switch a.Op {
	case 1:
		if a.SenderIP == a.TargetIP {
			p.Info = fmt.Sprintf("Gratuitous ARP for %s (Request)", a.SenderIP)
		} else if !a.SenderIP.IsUnspecified() {
			p.Info = fmt.Sprintf("Who has %s? Tell %s", a.TargetIP, a.SenderIP)
		} else {
			p.Info = fmt.Sprintf("ARP probe: who has %s?", a.TargetIP)
		}
	case 2:
		p.Info = fmt.Sprintf("%s is at %s", a.SenderIP, macStr(a.SenderMAC))
		if a.SenderIP == a.TargetIP {
			p.Info += " (gratuitous)"
		}
	default:
		p.Info = fmt.Sprintf("ARP opcode %d", a.Op)
	}
}
