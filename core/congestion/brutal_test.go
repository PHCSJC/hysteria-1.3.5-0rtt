package congestion

import (
	"math"
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

type fakeRTTStats struct {
	rtt time.Duration
}

func (f fakeRTTStats) MinRTT() time.Duration                        { return f.rtt }
func (f fakeRTTStats) LatestRTT() time.Duration                     { return f.rtt }
func (f fakeRTTStats) SmoothedRTT() time.Duration                   { return f.rtt }
func (f fakeRTTStats) MeanDeviation() time.Duration                 { return 0 }
func (f fakeRTTStats) MaxAckDelay() time.Duration                   { return 0 }
func (f fakeRTTStats) PTO(bool) time.Duration                       { return f.rtt * 2 }
func (f fakeRTTStats) UpdateRTT(time.Duration, time.Duration, time.Time) {}
func (f fakeRTTStats) SetMaxAckDelay(time.Duration)                 {}
func (f fakeRTTStats) SetInitialRTT(time.Duration)                  {}
func (f fakeRTTStats) OnConnectionMigration()                       {}
func (f fakeRTTStats) ExpireSmoothedMetrics()                       {}

var _ congestion.RTTStatsProvider = fakeRTTStats{}

func TestBrutalUpdateAckRateBounds(t *testing.T) {
	bs := NewBrutalSender(1_000_000)
	now := time.Unix(1000, 0)

	// Single loss before minSampleCount must NOT drive ackRate to 0 (+Inf rate).
	bs.pktInfoSlots[0] = pktInfo{Timestamp: now.Unix(), AckCount: 0, LossCount: 1}
	bs.updateAckRate(now.Unix())
	if bs.ackRate != 1.0 || math.IsInf(bs.ackRate, 0) {
		t.Fatalf("low sample ackRate = %v, want 1.0", bs.ackRate)
	}

	// Heavy loss (>20%) with enough samples must clamp ackRate to minAckRate (0.8).
	bs.pktInfoSlots[0] = pktInfo{Timestamp: now.Unix(), AckCount: 20, LossCount: 40}
	bs.updateAckRate(now.Unix())
	if bs.ackRate != minAckRate {
		t.Fatalf("clamped ackRate = %v, want %v", bs.ackRate, minAckRate)
	}

	// Moderate loss (10%) should track exact ratio.
	bs.pktInfoSlots[0] = pktInfo{Timestamp: now.Unix(), AckCount: 90, LossCount: 10}
	bs.updateAckRate(now.Unix())
	if math.Abs(bs.ackRate-0.9) > 1e-9 {
		t.Fatalf("tracked ackRate = %v, want 0.9", bs.ackRate)
	}
}

func TestBrutalCongestionWindowFloorAndMultiplier(t *testing.T) {
	// Very low BPS must still return at least maxDatagramSize.
	low := NewBrutalSender(100)
	low.SetRTTStatsProvider(fakeRTTStats{rtt: 10 * time.Millisecond})
	if got := low.GetCongestionWindow(); got != initMaxDatagramSize {
		t.Fatalf("low cwnd = %d, want >= %d", got, initMaxDatagramSize)
	}

	// Normal BPS uses multiplier 2.0.
	bs := NewBrutalSender(1_000_000)
	bs.SetRTTStatsProvider(fakeRTTStats{rtt: 100 * time.Millisecond})
	want := congestion.ByteCount(1_000_000 * 0.1 * 2.0)
	if got := bs.GetCongestionWindow(); got != want {
		t.Fatalf("cwnd = %d, want %d", got, want)
	}
}
