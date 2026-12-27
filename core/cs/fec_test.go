package cs

import (
	"bytes"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/pktconns/obfs"
	"github.com/apernet/hysteria/core/pktconns/udp"
	"github.com/apernet/hysteria/core/pktconns/wechat"
)

func makeTestPayloads(count int, rng *rand.Rand) [][]byte {
	out := make([][]byte, count)
	for i := 0; i < count; i++ {
		n := 10 + rng.Intn(1100)
		b := make([]byte, n)
		rng.Read(b)
		out[i] = b
	}
	return out
}

func assertPayloadSet(t *testing.T, want, got [][]byte) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d payloads, want %d", len(got), len(want))
	}
	used := make([]bool, len(want))
	for _, g := range got {
		found := false
		for i, w := range want {
			if !used[i] && bytes.Equal(g, w) {
				used[i] = true
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("unexpected or duplicate payload of len %d", len(g))
		}
	}
}

func TestFEC_FullGroup_AllPairsRecovered(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	payloads := makeTestPayloads(fecMaxDataShards, rng)

	var sent [][]byte
	enc := newFECEncoder(func(b []byte) error {
		cp := make([]byte, len(b))
		copy(cp, b)
		sent = append(sent, cp)
		return nil
	})
	defer enc.Close()

	for _, p := range payloads {
		if err := enc.Send(p); err != nil {
			t.Fatalf("Send: %v", err)
		}
	}
	if len(sent) != fecMaxDataShards+fecMaxParityShards {
		t.Fatalf("sent %d packets, want %d", len(sent), fecMaxDataShards+fecMaxParityShards)
	}

	// Zero loss: every data shard delivered immediately, no duplicates from parity.
	var dec fecDecoder
	var got [][]byte
	for idx, pkt := range sent {
		res := dec.Feed(pkt)
		if idx < fecMaxDataShards && len(res) != 1 {
			t.Fatalf("data shard %d returned %d payloads, want 1", idx, len(res))
		}
		got = append(got, res...)
	}
	assertPayloadSet(t, payloads, got)

	// Drop every single pair of data shards and verify exact RS recovery.
	for i := 0; i < fecMaxDataShards; i++ {
		for j := i + 1; j < fecMaxDataShards; j++ {
			var d fecDecoder
			var rec [][]byte
			for idx, pkt := range sent {
				if idx == i || idx == j {
					continue
				}
				rec = append(rec, d.Feed(pkt)...)
			}
			assertPayloadSet(t, payloads, rec)
		}
	}
}

func TestFEC_OutOfOrderParityFirst(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	payloads := makeTestPayloads(fecMaxDataShards, rng)

	var sent [][]byte
	enc := newFECEncoder(func(b []byte) error {
		cp := make([]byte, len(b))
		copy(cp, b)
		sent = append(sent, cp)
		return nil
	})
	defer enc.Close()

	for _, p := range payloads {
		if err := enc.Send(p); err != nil {
			t.Fatalf("Send: %v", err)
		}
	}

	// Reverse order (parity shards arrive before data shards), dropping 0 and 5.
	var dec fecDecoder
	var got [][]byte
	for idx := len(sent) - 1; idx >= 0; idx-- {
		if idx == 0 || idx == 5 {
			continue
		}
		got = append(got, dec.Feed(sent[idx])...)
	}
	assertPayloadSet(t, payloads, got)
}

func TestFEC_PartialGroupFlushAndSmallDup(t *testing.T) {
	// 1) Small single packet (e.g. DNS) gets 1 parity (= duplicate).
	var mu sync.Mutex
	var sent [][]byte
	enc := newFECEncoder(func(b []byte) error {
		cp := make([]byte, len(b))
		copy(cp, b)
		mu.Lock()
		sent = append(sent, cp)
		mu.Unlock()
		return nil
	})
	dnsPkt := bytes.Repeat([]byte{0xAB}, 64)
	if err := enc.Send(dnsPkt); err != nil {
		t.Fatalf("Send dns: %v", err)
	}
	time.Sleep(fecFlushDelay + 30*time.Millisecond)
	enc.Close()

	mu.Lock()
	if len(sent) != 2 {
		mu.Unlock()
		t.Fatalf("small single pkt sent %d packets, want 2 (1 data + 1 parity)", len(sent))
	}
	parity := sent[1]
	mu.Unlock()

	var dec fecDecoder
	got := dec.Feed(parity)
	assertPayloadSet(t, [][]byte{dnsPkt}, got)

	// 2) Large single idle packet (> 300B) should NOT be doubled.
	sent = nil
	enc2 := newFECEncoder(func(b []byte) error {
		cp := make([]byte, len(b))
		copy(cp, b)
		mu.Lock()
		sent = append(sent, cp)
		mu.Unlock()
		return nil
	})
	bigPkt := bytes.Repeat([]byte{0xCD}, 800)
	if err := enc2.Send(bigPkt); err != nil {
		t.Fatalf("Send big: %v", err)
	}
	time.Sleep(fecFlushDelay + 30*time.Millisecond)
	enc2.Close()

	mu.Lock()
	if len(sent) != 1 {
		mu.Unlock()
		t.Fatalf("large single pkt sent %d packets, want 1", len(sent))
	}
	mu.Unlock()
}

func TestFEC_DuplicateAndOverheadReservation(t *testing.T) {
	// Verify overhead calculation matches wechat-video (13B) + XPlus (16B) = 29B.
	xp := obfs.NewXPlusObfuscator([]byte("secret"))
	if got := packetConnOverhead(wechat.NewObfsWeChatUDPConn(nil, xp)); got != 29 {
		t.Fatalf("wechat+xplus overhead = %d, want 29", got)
	}
	if got := packetConnOverhead(wechat.NewObfsWeChatUDPConn(nil, nil)); got != 13 {
		t.Fatalf("wechat overhead = %d, want 13", got)
	}
	if got := packetConnOverhead(udp.NewObfsUDPConn(nil, xp)); got != 16 {
		t.Fatalf("udp+xplus overhead = %d, want 16", got)
	}

	const overhead = 29
	maxAllowedOnQUIC := quicMaxDatagramFramePayload - overhead
	var mu sync.Mutex
	var sent [][]byte
	enc := newFECEncoder(func(b []byte) error {
		if len(b) > maxAllowedOnQUIC {
			t.Errorf("encoded packet len %d exceeds QUIC budget %d (overhead=%d)", len(b), maxAllowedOnQUIC, overhead)
		}
		cp := make([]byte, len(b))
		copy(cp, b)
		mu.Lock()
		sent = append(sent, cp)
		mu.Unlock()
		return nil
	})
	defer enc.Close()

	// Send 1200B YouTube-sized QUIC payload: must fragment under 1158B and stay
	// strictly within the 29B-reserved budget including FEC headers.
	msg := udpMessage{
		SessionID: 42,
		Host:      "142.250.190.46",
		Port:      443,
		FragCount: 1,
		Data:      bytes.Repeat([]byte{0x5A}, 1200),
	}
	if err := sendUDPMessage(enc, msg, overhead); err != nil {
		t.Fatalf("sendUDPMessage: %v", err)
	}
	time.Sleep(fecFlushDelay + 30*time.Millisecond)
	enc.Close()
	mu.Lock()
	if len(sent) < 2 {
		mu.Unlock()
		t.Fatalf("expected fragmented + parity packets, got %d", len(sent))
	}
	first := sent[0]
	mu.Unlock()

	// Duplicate data shard should only be delivered once.
	var dec fecDecoder
	if got := dec.Feed(first); len(got) != 1 {
		t.Fatalf("first feed got %d, want 1", len(got))
	}
	if got := dec.Feed(first); len(got) != 0 {
		t.Fatalf("duplicate feed got %d, want 0", len(got))
	}
}

func TestFEC_ConcurrentRace(t *testing.T) {
	var dec fecDecoder
	enc := newFECEncoder(func(b []byte) error {
		dec.Feed(b)
		return nil
	})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := make([]byte, 100+id*17)
			for i := 0; i < 40; i++ {
				_ = enc.Send(payload)
			}
		}(g)
	}
	wg.Wait()
	enc.Close()
}
