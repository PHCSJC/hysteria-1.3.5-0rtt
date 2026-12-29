package wzry

import (
	"encoding/binary"
	"errors"
	"math/rand"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/apernet/hysteria/core/pktconns/obfs"
)

const (
	udpBufferSize = 4096

	// Asymmetric header sizes derived from cross-capture analysis of real game
	// uplink and downlink UDP flows:
	//
	// Uplink (Client -> Server, 22 bytes):
	//   [0..3]   00 2d c1 5b      -- fixed protocol magic (100%)
	//   [4..7]   nonce (4B)       -- per-packet pseudo-random dynamic bytes
	//   [8..9]   upSeq (uint16LE) -- rolling counter
	//   [10..14] b7 6a 17 f4 00   -- fixed protocol tag (100%)
	//   [15]     0x2f             -- dominant uplink packet type (~85-87%)
	//   [16..17] 00 00            -- reserved/flags (100%)
	//   [18..20] sessionID (3B)   -- per-connection random ID
	//   [21]     0x00             -- terminator (~97.8%)
	//
	// Downlink (Server -> Client, 14 bytes):
	//   [0..3]   00 0b 00 00      -- dominant downlink header (~84.4-85.6%)
	//   [4]      nonce (1B)       -- per-packet pseudo-random dynamic byte
	//   [5]      dnTick (uint8)   -- increments by 2 per packet
	//   [6..7]   dnSeq (uint16LE) -- increments by 1 per packet
	//   [8]      0x01             -- dominant flag (~84.4-85.6%)
	//   [9..13]  sessionTok (5B)  -- per-listener random token
	UpHeaderSize   = 22
	DownHeaderSize = 14
)

// ObfsWzryUDPPacketConn wraps a net.PacketConn with asymmetric uplink/downlink
// headers modeled after real game UDP traffic, with dynamic per-packet fields
// and per-session random identifiers. Obfs may be nil.
type ObfsWzryUDPPacketConn struct {
	orig     net.PacketConn
	obfs     obfs.Obfuscator
	isServer bool

	writeHdrSize int
	readHdrSize  int

	readBuf    []byte
	readMutex  sync.Mutex
	writeBuf   []byte
	writeMutex sync.Mutex

	rng        *rand.Rand
	upSeq      uint16
	upSessID   [3]byte
	dnTick     uint8
	dnSeq      uint16
	dnSessTok  [5]byte
}

func NewObfsWzryUDPConn(orig net.PacketConn, obfs obfs.Obfuscator, isServer bool) *ObfsWzryUDPPacketConn {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	c := &ObfsWzryUDPPacketConn{
		orig:     orig,
		obfs:     obfs,
		isServer: isServer,
		readBuf:  make([]byte, udpBufferSize),
		writeBuf: make([]byte, udpBufferSize),
		rng:      rng,
		upSeq:    uint16(rng.Intn(0x10000)),
		dnTick:   uint8(rng.Intn(0x100)),
		dnSeq:    uint16(rng.Intn(0x10000)),
	}
	rng.Read(c.upSessID[:])
	rng.Read(c.dnSessTok[:])
	if isServer {
		c.writeHdrSize = DownHeaderSize
		c.readHdrSize = UpHeaderSize
	} else {
		c.writeHdrSize = UpHeaderSize
		c.readHdrSize = DownHeaderSize
	}
	return c
}

func (c *ObfsWzryUDPPacketConn) Overhead() int {
	n := c.writeHdrSize
	if oh, ok := c.obfs.(interface{ Overhead() int }); ok {
		n += oh.Overhead()
	}
	return n
}

func (c *ObfsWzryUDPPacketConn) writeHeaderLocked() {
	b := c.writeBuf
	if !c.isServer {
		// Client -> Server (22B)
		b[0] = 0x00
		b[1] = 0x2d
		b[2] = 0xc1
		b[3] = 0x5b
		binary.LittleEndian.PutUint32(b[4:8], c.rng.Uint32())
		binary.LittleEndian.PutUint16(b[8:10], c.upSeq)
		c.upSeq++
		b[10] = 0xb7
		b[11] = 0x6a
		b[12] = 0x17
		b[13] = 0xf4
		b[14] = 0x00
		b[15] = 0x2f
		b[16] = 0x00
		b[17] = 0x00
		b[18] = c.upSessID[0]
		b[19] = c.upSessID[1]
		b[20] = c.upSessID[2]
		b[21] = 0x00
	} else {
		// Server -> Client (14B)
		b[0] = 0x00
		b[1] = 0x0b
		b[2] = 0x00
		b[3] = 0x00
		b[4] = byte(c.rng.Intn(0x100))
		b[5] = c.dnTick
		c.dnTick += 2
		binary.LittleEndian.PutUint16(b[6:8], c.dnSeq)
		c.dnSeq++
		b[8] = 0x01
		copy(b[9:14], c.dnSessTok[:])
	}
}

func (c *ObfsWzryUDPPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.readMutex.Lock()
		n, addr, err := c.orig.ReadFrom(c.readBuf)
		if n <= c.readHdrSize {
			c.readMutex.Unlock()
			if err != nil {
				return 0, addr, err
			}
			continue
		}
		var newN int
		if c.obfs != nil {
			newN = c.obfs.Deobfuscate(c.readBuf[c.readHdrSize:n], p)
		} else {
			newN = copy(p, c.readBuf[c.readHdrSize:n])
		}
		c.readMutex.Unlock()
		if newN > 0 {
			return newN, addr, err
		} else if err != nil {
			return 0, addr, err
		}
	}
}

func (c *ObfsWzryUDPPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if len(p)+c.Overhead() > udpBufferSize {
		return 0, errors.New("packet too large for obfs buffer")
	}
	c.writeMutex.Lock()
	c.writeHeaderLocked()
	var bn int
	if c.obfs != nil {
		bn = c.obfs.Obfuscate(p, c.writeBuf[c.writeHdrSize:])
	} else {
		bn = copy(c.writeBuf[c.writeHdrSize:], p)
	}
	_, err = c.orig.WriteTo(c.writeBuf[:c.writeHdrSize+bn], addr)
	c.writeMutex.Unlock()
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *ObfsWzryUDPPacketConn) Close() error {
	return c.orig.Close()
}

func (c *ObfsWzryUDPPacketConn) LocalAddr() net.Addr {
	return c.orig.LocalAddr()
}

func (c *ObfsWzryUDPPacketConn) SetDeadline(t time.Time) error {
	return c.orig.SetDeadline(t)
}

func (c *ObfsWzryUDPPacketConn) SetReadDeadline(t time.Time) error {
	return c.orig.SetReadDeadline(t)
}

func (c *ObfsWzryUDPPacketConn) SetWriteDeadline(t time.Time) error {
	return c.orig.SetWriteDeadline(t)
}

func (c *ObfsWzryUDPPacketConn) SetReadBuffer(bytes int) error {
	if u, ok := c.orig.(*net.UDPConn); ok {
		return u.SetReadBuffer(bytes)
	}
	return nil
}

func (c *ObfsWzryUDPPacketConn) SetWriteBuffer(bytes int) error {
	if u, ok := c.orig.(*net.UDPConn); ok {
		return u.SetWriteBuffer(bytes)
	}
	return nil
}

func (c *ObfsWzryUDPPacketConn) SyscallConn() (syscall.RawConn, error) {
	if u, ok := c.orig.(*net.UDPConn); ok {
		return u.SyscallConn()
	}
	return nil, syscall.EINVAL
}

func (c *ObfsWzryUDPPacketConn) File() (f *os.File, err error) {
	if u, ok := c.orig.(*net.UDPConn); ok {
		return u.File()
	}
	return nil, syscall.EINVAL
}
