package cs

import (
	"sync"
	"time"
)

const (
	defraggerMaxEntries    = 64
	defraggerEntryTTL      = 10 * time.Second
	defraggerSweepInterval = 200 * time.Millisecond
)

func fragUDPMessage(m udpMessage, maxSize int) []udpMessage {
	if m.Size() <= maxSize {
		return []udpMessage{m}
	}
	fullPayload := m.Data
	maxPayloadSize := maxSize - m.HeaderSize()
	if maxPayloadSize <= 0 {
		return []udpMessage{m}
	}
	off := 0
	fragID := uint8(0)
	fragCountInt := (len(fullPayload) + maxPayloadSize - 1) / maxPayloadSize // round up
	if fragCountInt > 0xFF {
		return nil
	}
	fragCount := uint8(fragCountInt)
	var frags []udpMessage
	for off < len(fullPayload) {
		payloadSize := len(fullPayload) - off
		if payloadSize > maxPayloadSize {
			payloadSize = maxPayloadSize
		}
		frag := m
		frag.FragID = fragID
		frag.FragCount = fragCount
		frag.DataLen = uint16(payloadSize)
		frag.Data = fullPayload[off : off+payloadSize]
		frags = append(frags, frag)
		off += payloadSize
		fragID++
	}
	return frags
}

type fragKey struct {
	sessionID uint32
	msgID     uint16
}

type fragEntry struct {
	frags []*udpMessage
	count uint8
	size  int
	at    time.Time
}

type defragger struct {
	mu        sync.Mutex
	entries   map[fragKey]*fragEntry
	lastSweep time.Time
}

func (d *defragger) Reset() {
	d.mu.Lock()
	d.entries = nil
	d.lastSweep = time.Time{}
	d.mu.Unlock()
}

func (d *defragger) Feed(m udpMessage) *udpMessage {
	if m.FragCount <= 1 {
		return &m
	}
	if m.FragID >= m.FragCount {
		// invalid fragment index
		return nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.entries == nil {
		d.entries = make(map[fragKey]*fragEntry)
	}
	now := time.Now()
	if len(d.entries) >= defraggerMaxEntries || now.Sub(d.lastSweep) >= defraggerSweepInterval {
		for k, e := range d.entries {
			if now.Sub(e.at) > defraggerEntryTTL {
				delete(d.entries, k)
			}
		}
		d.lastSweep = now
	}

	key := fragKey{sessionID: m.SessionID, msgID: m.MsgID}
	entry, ok := d.entries[key]
	if !ok || int(m.FragCount) != len(entry.frags) {
		if !ok && len(d.entries) >= defraggerMaxEntries {
			var oldestKey fragKey
			var oldestTime time.Time
			first := true
			for k, e := range d.entries {
				if first || e.at.Before(oldestTime) {
					oldestKey = k
					oldestTime = e.at
					first = false
				}
			}
			delete(d.entries, oldestKey)
		}
		entry = &fragEntry{
			frags: make([]*udpMessage, m.FragCount),
			count: 1,
			size:  len(m.Data),
			at:    now,
		}
		entry.frags[m.FragID] = &m
		d.entries[key] = entry
		return nil
	}

	entry.at = now
	if entry.frags[m.FragID] != nil {
		return nil
	}
	entry.frags[m.FragID] = &m
	entry.count++
	entry.size += len(m.Data)
	if int(entry.count) != len(entry.frags) {
		return nil
	}

	delete(d.entries, key)
	if entry.size > 0xFFFF {
		return nil
	}
	data := make([]byte, entry.size)
	off := 0
	for _, frag := range entry.frags {
		off += copy(data[off:], frag.Data)
	}
	m.DataLen = uint16(len(data))
	m.Data = data
	m.FragID = 0
	m.FragCount = 1
	return &m
}
