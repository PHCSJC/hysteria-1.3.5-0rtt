package wzry

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/pktconns/obfs"
)

func TestWzryOverhead(t *testing.T) {
	xp := obfs.NewXPlusObfuscator([]byte("secret"))
	if got := NewObfsWzryUDPConn(nil, nil, false).Overhead(); got != UpHeaderSize {
		t.Fatalf("client plain overhead = %d, want %d", got, UpHeaderSize)
	}
	if got := NewObfsWzryUDPConn(nil, xp, false).Overhead(); got != UpHeaderSize+16 {
		t.Fatalf("client xplus overhead = %d, want %d", got, UpHeaderSize+16)
	}
	if got := NewObfsWzryUDPConn(nil, nil, true).Overhead(); got != DownHeaderSize {
		t.Fatalf("server plain overhead = %d, want %d", got, DownHeaderSize)
	}
	if got := NewObfsWzryUDPConn(nil, xp, true).Overhead(); got != DownHeaderSize+16 {
		t.Fatalf("server xplus overhead = %d, want %d", got, DownHeaderSize+16)
	}
}

func TestWzryAsymmetricHeadersAndDynamicFields(t *testing.T) {
	// Inspect raw wire packets captured via raw UDP listeners.
	rawSrv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rawSrv.Close()

	rawCli, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rawCli.Close()

	cli := NewObfsWzryUDPConn(rawCli, nil, false)
	payload := []byte("hello-wzry")
	if _, err := cli.WriteTo(payload, rawSrv.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.WriteTo(payload, rawSrv.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	buf1 := make([]byte, 2048)
	buf2 := make([]byte, 2048)
	n1, _, err := rawSrv.ReadFrom(buf1)
	if err != nil {
		t.Fatal(err)
	}
	n2, _, err := rawSrv.ReadFrom(buf2)
	if err != nil {
		t.Fatal(err)
	}
	p1, p2 := buf1[:n1], buf2[:n2]
	if len(p1) != UpHeaderSize+len(payload) {
		t.Fatalf("uplink wire len = %d, want %d", len(p1), UpHeaderSize+len(payload))
	}
	if !bytes.Equal(p1[:4], []byte{0x00, 0x2d, 0xc1, 0x5b}) {
		t.Fatalf("uplink magic mismatch: %x", p1[:4])
	}
	if !bytes.Equal(p1[10:15], []byte{0xb7, 0x6a, 0x17, 0xf4, 0x00}) {
		t.Fatalf("uplink tag mismatch: %x", p1[10:15])
	}
	if p1[15] != 0x2f || p1[16] != 0x00 || p1[17] != 0x00 || p1[21] != 0x00 {
		t.Fatalf("uplink fixed fields mismatch: %x", p1[:UpHeaderSize])
	}
	if !bytes.Equal(p1[18:21], p2[18:21]) {
		t.Fatalf("uplink sessionID should stay stable within a conn: %x vs %x", p1[18:21], p2[18:21])
	}
	seq1 := binary.LittleEndian.Uint16(p1[8:10])
	seq2 := binary.LittleEndian.Uint16(p2[8:10])
	if seq2 != seq1+1 {
		t.Fatalf("uplink seq did not increment: %d -> %d", seq1, seq2)
	}
	if bytes.Equal(p1[4:8], p2[4:8]) {
		t.Fatalf("uplink nonce unexpectedly identical: %x", p1[4:8])
	}
	if !bytes.Equal(p1[UpHeaderSize:], payload) {
		t.Fatalf("uplink payload mismatch: %q", p1[UpHeaderSize:])
	}

	// Now test downlink wire format.
	srv := NewObfsWzryUDPConn(rawSrv, nil, true)
	if _, err := srv.WriteTo(payload, rawCli.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.WriteTo(payload, rawCli.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	n1, _, err = rawCli.ReadFrom(buf1)
	if err != nil {
		t.Fatal(err)
	}
	n2, _, err = rawCli.ReadFrom(buf2)
	if err != nil {
		t.Fatal(err)
	}
	d1, d2 := buf1[:n1], buf2[:n2]
	if len(d1) != DownHeaderSize+len(payload) {
		t.Fatalf("downlink wire len = %d, want %d", len(d1), DownHeaderSize+len(payload))
	}
	if !bytes.Equal(d1[:4], []byte{0x00, 0x0b, 0x00, 0x00}) || d1[8] != 0x01 {
		t.Fatalf("downlink fixed fields mismatch: %x", d1[:DownHeaderSize])
	}
	if d2[5] != d1[5]+2 {
		t.Fatalf("downlink tick did not step by 2: %d -> %d", d1[5], d2[5])
	}
	dSeq1 := binary.LittleEndian.Uint16(d1[6:8])
	dSeq2 := binary.LittleEndian.Uint16(d2[6:8])
	if dSeq2 != dSeq1+1 {
		t.Fatalf("downlink seq did not increment: %d -> %d", dSeq1, dSeq2)
	}
	if !bytes.Equal(d1[9:14], d2[9:14]) {
		t.Fatalf("downlink session token should stay stable: %x vs %x", d1[9:14], d2[9:14])
	}
}

func TestWzryRoundtripWithXPlusAndShortPacketSkip(t *testing.T) {
	cliUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer cliUDP.Close()
	srvUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvUDP.Close()

	cli := NewObfsWzryUDPConn(cliUDP, obfs.NewXPlusObfuscator([]byte("test-obfs-key")), false)
	srv := NewObfsWzryUDPConn(srvUDP, obfs.NewXPlusObfuscator([]byte("test-obfs-key")), true)

	// Inject a short malformed packet to server first; ReadFrom must skip it.
	noise, err := net.DialUDP("udp", nil, srvUDP.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer noise.Close()
	_, _ = noise.Write([]byte("short"))

	wantUp := bytes.Repeat([]byte{0x42}, 1149)
	wantDn := bytes.Repeat([]byte{0x99}, 1157)

	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))

	if _, err := cli.WriteTo(wantUp, srvUDP.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, addr, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatalf("srv ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], wantUp) {
		t.Fatalf("uplink roundtrip mismatch: got len %d, want %d", n, len(wantUp))
	}

	if _, err := srv.WriteTo(wantDn, addr); err != nil {
		t.Fatal(err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil {
		t.Fatalf("cli ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], wantDn) {
		t.Fatalf("downlink roundtrip mismatch: got len %d, want %d", n, len(wantDn))
	}
}

func TestWzryConcurrentWriteRace(t *testing.T) {
	u1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u1.Close()
	u2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u2.Close()

	cli := NewObfsWzryUDPConn(u1, obfs.NewXPlusObfuscator([]byte("race-key")), false)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			msg := []byte("concurrent-packet")
			for i := 0; i < 30; i++ {
				_, _ = cli.WriteTo(msg, u2.LocalAddr())
			}
		}()
	}
	wg.Wait()
}
