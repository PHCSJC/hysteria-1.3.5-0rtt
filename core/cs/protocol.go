package cs

import (
	"time"

	"github.com/quic-go/quic-go"
)

const (
	// protocolVersion is the single protocol version both sides speak.
	//
	// Version 4 introduced 0-RTT UDP session establishment: the client picks
	// its own UDP session IDs, so the first packet of a new UDP session can be
	// sent without waiting for the server to assign one.
	//
	// Version 5 wraps QUIC datagrams in a lightweight systematic Cauchy RS FEC
	// frame (zero send/receive delay on data shards, no outer retransmission).
	//
	// Versions are deliberately incompatible with no negotiation: both ends
	// must be upgraded together. An old peer is rejected right at the control
	// stream, instead of failing in confusing ways later on.
	protocolVersion = uint8(5)
	protocolTimeout = 10 * time.Second
)

type qError struct {
	Code quic.ApplicationErrorCode
	Msg  string
}

func (e qError) Send(c quic.Connection) error {
	return c.CloseWithError(e.Code, e.Msg)
}

var (
	qErrorGeneric  = qError{0, ""}
	qErrorProtocol = qError{1, "protocol error"}
	qErrorAuth     = qError{2, "auth error"}
)

type maxRate struct {
	SendBPS uint64
	RecvBPS uint64
}

type clientHello struct {
	Rate    maxRate
	AuthLen uint16 `struc:"sizeof=Auth"`
	Auth    []byte
}

type serverHello struct {
	OK         bool
	Rate       maxRate
	MessageLen uint16 `struc:"sizeof=Message"`
	Message    string
}

type clientRequest struct {
	UDP     bool
	HostLen uint16 `struc:"sizeof=Host"`
	Host    string
	Port    uint16
	// UDPSessionID is only meaningful when UDP is true, and must not be 0
	// then. The client picks it itself instead of waiting for the server to
	// assign one, which is what enables 0-RTT UDP session establishment: the
	// ID is known before the request is even sent, so the first packet does
	// not have to wait for a round trip.
	UDPSessionID uint32
}

type serverResponse struct {
	OK           bool
	UDPSessionID uint32
	MessageLen   uint16 `struc:"sizeof=Message"`
	Message      string
}

type udpMessage struct {
	SessionID uint32
	HostLen   uint16 `struc:"sizeof=Host"`
	Host      string
	Port      uint16
	MsgID     uint16 // doesn't matter when not fragmented, but must not be 0 when fragmented
	FragID    uint8  // doesn't matter when not fragmented, starts at 0 when fragmented
	FragCount uint8  // must be 1 when not fragmented
	DataLen   uint16 `struc:"sizeof=Data"`
	Data      []byte
}

func (m udpMessage) HeaderSize() int {
	return 4 + 2 + len(m.Host) + 2 + 2 + 1 + 1 + 2
}

func (m udpMessage) Size() int {
	return m.HeaderSize() + len(m.Data)
}
