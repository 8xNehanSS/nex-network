package capture

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"nexnetwork/internal/decode"
)

// FileSource replays a pcap or pcapng file.
type FileSource struct {
	path     string
	f        *os.File
	r        *bufio.Reader
	ng       bool
	order    binary.ByteOrder
	nanos    bool
	link     decode.LinkType
	ifaces   []ngIface
	Realtime bool // pace replay using capture timestamps
}

type ngIface struct {
	link  decode.LinkType
	tsDiv uint64 // timestamp ticks per second
}

const (
	pcapMagicMicro = 0xa1b2c3d4
	pcapMagicNano  = 0xa1b23c4d
	ngSHB          = 0x0a0d0d0a
	maxFrame       = 256 * 1024
)

// OpenFile opens a capture file and reads its header.
func OpenFile(path string) (*FileSource, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	s := &FileSource{path: path, f: f, r: bufio.NewReaderSize(f, 1<<20)}
	if err := s.readHeader(); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return s, nil
}

func (s *FileSource) readHeader() error {
	hdr, err := s.r.Peek(4)
	if err != nil {
		return errors.New("file too short to be a capture")
	}
	le, be := binary.LittleEndian.Uint32(hdr), binary.BigEndian.Uint32(hdr)
	switch {
	case le == ngSHB:
		s.ng = true
		return s.readNGHeader()
	case le == pcapMagicMicro || le == pcapMagicNano:
		s.order = binary.LittleEndian
		s.nanos = le == pcapMagicNano
	case be == pcapMagicMicro || be == pcapMagicNano:
		s.order = binary.BigEndian
		s.nanos = be == pcapMagicNano
	default:
		return errors.New("not a pcap or pcapng file")
	}
	var g [24]byte
	if _, err := io.ReadFull(s.r, g[:]); err != nil {
		return errors.New("truncated pcap header")
	}
	s.link = decode.LinkType(s.order.Uint32(g[20:]) & 0xffff)
	return nil
}

// readNGHeader reads the section header and the interface blocks after it so
// LinkType is known before replay starts.
func (s *FileSource) readNGHeader() error {
	if _, _, err := s.nextNGBlock(); err != nil {
		return err
	}
	for {
		p, err := s.r.Peek(4)
		if err != nil || s.order.Uint32(p) != 1 {
			break
		}
		if _, _, err := s.nextNGBlock(); err != nil {
			return err
		}
	}
	s.link = decode.LinkEthernet
	if len(s.ifaces) > 0 {
		s.link = s.ifaces[0].link
	}
	return nil
}

// nextNGBlock reads one pcapng block; returns a frame for packet blocks.
func (s *FileSource) nextNGBlock() (*Frame, bool, error) {
	var h [8]byte
	if _, err := io.ReadFull(s.r, h[:]); err != nil {
		return nil, false, err
	}
	typ := binary.LittleEndian.Uint32(h[:])
	if typ == ngSHB {
		var bom [4]byte
		if _, err := io.ReadFull(s.r, bom[:]); err != nil {
			return nil, false, err
		}
		switch binary.LittleEndian.Uint32(bom[:]) {
		case 0x1a2b3c4d:
			s.order = binary.LittleEndian
		case 0x4d3c2b1a:
			s.order = binary.BigEndian
		default:
			return nil, false, errors.New("pcapng: bad byte-order magic")
		}
		total := s.order.Uint32(h[4:])
		if total < 16 || total > maxFrame*4 {
			return nil, false, errors.New("pcapng: bad section length")
		}
		if _, err := s.r.Discard(int(total) - 12); err != nil {
			return nil, false, err
		}
		s.ifaces = nil
		return nil, false, nil
	}
	if s.order == nil {
		return nil, false, errors.New("pcapng: missing section header")
	}
	typ = s.order.Uint32(h[:])
	total := s.order.Uint32(h[4:])
	if total < 12 || total > maxFrame*2 || total%4 != 0 {
		return nil, false, fmt.Errorf("pcapng: bad block length %d", total)
	}
	body := make([]byte, total-12)
	if _, err := io.ReadFull(s.r, body); err != nil {
		return nil, false, err
	}
	if _, err := s.r.Discard(4); err != nil {
		return nil, false, err
	}
	switch typ {
	case 1: // Interface Description Block
		if len(body) < 8 {
			return nil, false, errors.New("pcapng: short IDB")
		}
		ifc := ngIface{link: decode.LinkType(s.order.Uint16(body)), tsDiv: 1_000_000}
		opts := body[8:]
		for len(opts) >= 4 {
			code, l := s.order.Uint16(opts), int(s.order.Uint16(opts[2:]))
			if code == 0 || 4+l > len(opts) {
				break
			}
			if code == 9 && l >= 1 {
				v := opts[4]
				if v&0x80 != 0 && v&0x7f < 64 {
					ifc.tsDiv = 1 << (v & 0x7f)
				} else if v < 20 {
					ifc.tsDiv = 1
					for i := byte(0); i < v; i++ {
						ifc.tsDiv *= 10
					}
				}
			}
			opts = opts[4+(l+3)&^3:]
		}
		s.ifaces = append(s.ifaces, ifc)
	case 6, 2: // Enhanced / obsolete Packet Block
		if len(body) < 20 {
			return nil, false, errors.New("pcapng: short packet block")
		}
		var ifID uint32
		if typ == 6 {
			ifID = s.order.Uint32(body)
		} else {
			ifID = uint32(s.order.Uint16(body))
		}
		ts := uint64(s.order.Uint32(body[4:]))<<32 | uint64(s.order.Uint32(body[8:]))
		capLen, origLen := s.order.Uint32(body[12:]), s.order.Uint32(body[16:])
		if int(capLen) > len(body)-20 {
			return nil, false, errors.New("pcapng: packet exceeds block")
		}
		ifc := ngIface{link: s.link, tsDiv: 1_000_000}
		if int(ifID) < len(s.ifaces) {
			ifc = s.ifaces[ifID]
		}
		// Exact integer conversion: float64 cannot hold nanosecond epoch timestamps.
		sec, frac := ts/ifc.tsDiv, ts%ifc.tsDiv
		hi, lo := bits.Mul64(frac, 1_000_000_000)
		ns, _ := bits.Div64(hi, lo, ifc.tsDiv)
		fr := &Frame{Data: body[20 : 20+capLen], WireLen: int(origLen), Link: ifc.link, LinkSet: true,
			TS: time.Unix(int64(sec), int64(ns))}
		return fr, true, nil
	case 3: // Simple Packet Block
		if len(body) < 4 || len(s.ifaces) == 0 {
			return nil, false, nil
		}
		orig := int(s.order.Uint32(body))
		data := body[4:]
		if orig < len(data) {
			data = data[:orig]
		}
		return &Frame{Data: data, WireLen: orig, Link: s.ifaces[0].link, LinkSet: true}, true, nil
	}
	return nil, false, nil
}

func (s *FileSource) next() (*Frame, error) {
	if s.ng {
		for {
			fr, ok, err := s.nextNGBlock()
			if err != nil {
				return nil, err
			}
			if ok {
				return fr, nil
			}
		}
	}
	var h [16]byte
	if _, err := io.ReadFull(s.r, h[:]); err != nil {
		return nil, err
	}
	sec, frac := s.order.Uint32(h[0:]), s.order.Uint32(h[4:])
	capLen, origLen := s.order.Uint32(h[8:]), s.order.Uint32(h[12:])
	if capLen > maxFrame {
		return nil, fmt.Errorf("pcap: record of %d bytes is too large (corrupt file?)", capLen)
	}
	data := make([]byte, capLen)
	if _, err := io.ReadFull(s.r, data); err != nil {
		return nil, err
	}
	ns := int64(frac) * 1000
	if s.nanos {
		ns = int64(frac)
	}
	return &Frame{Data: data, TS: time.Unix(int64(sec), ns), WireLen: int(origLen)}, nil
}

// Name returns the file name.
func (s *FileSource) Name() string { return filepath.Base(s.path) }

// LinkType returns the file's (first) link type.
func (s *FileSource) LinkType() decode.LinkType { return s.link }

// Live is false for file replay.
func (s *FileSource) Live() bool { return false }

// LocalAddrs is unknown for files.
func (s *FileSource) LocalAddrs() []netip.Addr { return nil }

// Run replays every frame.
func (s *FileSource) Run(ctx context.Context, emit func(Frame)) error {
	defer s.f.Close()
	var first, startWall time.Time
	for n := 0; ; n++ {
		if n%1024 == 0 && ctx.Err() != nil {
			return nil
		}
		fr, err := s.next()
		if err == io.EOF || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if s.Realtime && !fr.TS.IsZero() {
			if first.IsZero() {
				first, startWall = fr.TS, time.Now()
			}
			if wait := fr.TS.Sub(first) - time.Since(startWall); wait > 0 {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(min(wait, 2*time.Second)):
				}
			}
		}
		emit(*fr)
	}
}

// PcapWriter writes classic little-endian microsecond pcap files.
type PcapWriter struct {
	w *bufio.Writer
}

// NewPcapWriter writes the global header.
func NewPcapWriter(w io.Writer, link decode.LinkType) (*PcapWriter, error) {
	bw := bufio.NewWriterSize(w, 1<<20)
	var g [24]byte
	binary.LittleEndian.PutUint32(g[0:], pcapMagicMicro)
	binary.LittleEndian.PutUint16(g[4:], 2)
	binary.LittleEndian.PutUint16(g[6:], 4)
	binary.LittleEndian.PutUint32(g[16:], 262144)
	binary.LittleEndian.PutUint32(g[20:], uint32(link))
	if _, err := bw.Write(g[:]); err != nil {
		return nil, err
	}
	return &PcapWriter{w: bw}, nil
}

// Write appends one record.
func (p *PcapWriter) Write(ts time.Time, data []byte, wireLen int) error {
	var h [16]byte
	binary.LittleEndian.PutUint32(h[0:], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(h[4:], uint32(ts.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(h[8:], uint32(len(data)))
	binary.LittleEndian.PutUint32(h[12:], uint32(max(wireLen, len(data))))
	if _, err := p.w.Write(h[:]); err != nil {
		return err
	}
	_, err := p.w.Write(data)
	return err
}

// Flush writes buffered data.
func (p *PcapWriter) Flush() error { return p.w.Flush() }
