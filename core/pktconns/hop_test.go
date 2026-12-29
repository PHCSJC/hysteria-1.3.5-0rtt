package pktconns

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestWrappedHopOverheadAndRoundtrip(t *testing.T) {
	type ohGetter interface{ Overhead() int }

	cases := []struct {
		name     string
		cliFunc  ClientPacketConnFuncFactory
		srvFunc  ServerPacketConnFuncFactory
		obfsPwd  string
		wantCliO int
	}{
		{"wechat-plain", NewClientWeChatConnFunc, NewServerWeChatConnFunc, "", 13},
		{"wechat-xplus", NewClientWeChatConnFunc, NewServerWeChatConnFunc, "test-key", 29},
		{"wzry-plain", NewClientWzryConnFunc, NewServerWzryConnFunc, "", 22},
		{"wzry-xplus", NewClientWzryConnFunc, NewServerWzryConnFunc, "test-key", 38},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := tc.srvFunc(tc.obfsPwd)("127.0.0.1:0")
			if err != nil {
				t.Fatalf("server listen: %v", err)
			}
			defer srv.Close()

			port := srv.LocalAddr().(*net.UDPAddr).Port
			multiAddr := fmt.Sprintf("127.0.0.1:%d,%d", port, port)
			cli, addr, err := tc.cliFunc(tc.obfsPwd, 10*time.Second)(multiAddr)
			if err != nil {
				t.Fatalf("client hop dial: %v", err)
			}
			defer cli.Close()

			oh, ok := cli.(ohGetter)
			if !ok {
				t.Fatalf("client conn missing Overhead()")
			}
			if got := oh.Overhead(); got != tc.wantCliO {
				t.Fatalf("Overhead() = %d, want %d", got, tc.wantCliO)
			}

			_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
			_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))

			want := []byte("hop-roundtrip-payload")
			if _, err := cli.WriteTo(want, addr); err != nil {
				t.Fatalf("cli WriteTo: %v", err)
			}
			buf := make([]byte, 2048)
			n, rAddr, err := srv.ReadFrom(buf)
			if err != nil {
				t.Fatalf("srv ReadFrom: %v", err)
			}
			if !bytes.Equal(buf[:n], want) {
				t.Fatalf("srv got %q, want %q", buf[:n], want)
			}

			if _, err := srv.WriteTo(want, rAddr); err != nil {
				t.Fatalf("srv WriteTo: %v", err)
			}
			n, _, err = cli.ReadFrom(buf)
			if err != nil {
				t.Fatalf("cli ReadFrom: %v", err)
			}
			if !bytes.Equal(buf[:n], want) {
				t.Fatalf("cli got %q, want %q", buf[:n], want)
			}
		})
	}
}
