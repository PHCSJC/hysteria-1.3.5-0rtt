package cs

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/hysteria/core/pktconns"

	"github.com/apernet/hysteria/core/congestion"

	"github.com/apernet/hysteria/core/pmtud"
	"github.com/apernet/hysteria/core/utils"
	"github.com/lunixbochs/struc"
	"github.com/quic-go/quic-go"
)

var ErrClosed = errors.New("closed")

type Client struct {
	serverAddr string

	sendBPS, recvBPS uint64
	auth             []byte
	fastOpen         bool

	tlsConfig  *tls.Config
	quicConfig *quic.Config

	pktConnFunc pktconns.ClientPacketConnFunc

	reconnectMutex sync.Mutex
	pktConn         net.PacketConn
	pktConnOverhead int
	quicConn        quic.Connection
	fecEnc          *fecEncoder
	closed          bool

	udpSessionMutex sync.RWMutex
	udpSessionMap   map[uint32]chan *udpMessage
	udpDefragger    defragger

	// nextUDPSessionID hands out IDs for new UDP sessions. IDs are picked by
	// the client rather than assigned by the server, so that the first packet
	// of a session can be sent without waiting for a server response.
	nextUDPSessionID uint32

	quicReconnectFunc func(err error)
}

func NewClient(serverAddr string, auth []byte, tlsConfig *tls.Config, quicConfig *quic.Config,
	pktConnFunc pktconns.ClientPacketConnFunc, sendBPS, recvBPS uint64, fastOpen, lazyStart bool,
	quicReconnectFunc func(err error),
) (*Client, error) {
	quicConfig.DisablePathMTUDiscovery = quicConfig.DisablePathMTUDiscovery || pmtud.DisablePathMTUDiscovery
	c := &Client{
		serverAddr:        serverAddr,
		sendBPS:           sendBPS,
		recvBPS:           recvBPS,
		auth:              auth,
		fastOpen:          fastOpen,
		tlsConfig:         tlsConfig,
		quicConfig:        quicConfig,
		pktConnFunc:       pktConnFunc,
		quicReconnectFunc: quicReconnectFunc,
		// Random starting point, so the IDs we hand out cannot collide with
		// the small sequential IDs a protocol v3 server would assign.
		nextUDPSessionID: rand.Uint32(),
	}
	if lazyStart {
		return c, nil
	}
	if err := c.connect(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Client) connect() error {
	// Clear previous connection
	if c.fecEnc != nil {
		c.fecEnc.Close()
		c.fecEnc = nil
	}
	if c.quicConn != nil {
		_ = c.quicConn.CloseWithError(0, "")
		c.quicConn = nil
	}
	if c.pktConn != nil {
		_ = c.pktConn.Close()
		c.pktConn = nil
	}
	// New connection
	pktConn, sAddr, err := c.pktConnFunc(c.serverAddr)
	if err != nil {
		return err
	}
	// Dial QUIC
	quicConn, err := quic.Dial(pktConn, sAddr, c.serverAddr, c.tlsConfig, c.quicConfig)
	if err != nil {
		_ = pktConn.Close()
		return err
	}
	// Control stream
	ctx, ctxCancel := context.WithTimeout(context.Background(), protocolTimeout)
	stream, err := quicConn.OpenStreamSync(ctx)
	ctxCancel()
	if err != nil {
		_ = qErrorProtocol.Send(quicConn)
		_ = pktConn.Close()
		return err
	}
	ok, msg, err := c.handleControlStream(quicConn, stream)
	if err != nil {
		_ = qErrorProtocol.Send(quicConn)
		_ = pktConn.Close()
		return err
	}
	if !ok {
		_ = qErrorAuth.Send(quicConn)
		_ = pktConn.Close()
		return fmt.Errorf("auth error: %s", msg)
	}
	// All good
	fecEnc := newFECEncoder(quicConn.SendMessage)
	fecDec := &fecDecoder{}
	c.udpDefragger.Reset()
	c.udpSessionMutex.Lock()
	c.udpSessionMap = make(map[uint32]chan *udpMessage)
	c.fecEnc = fecEnc
	c.pktConnOverhead = packetConnOverhead(pktConn)
	c.udpSessionMutex.Unlock()
	go c.handleMessage(quicConn, fecDec)
	c.pktConn = pktConn
	c.quicConn = quicConn
	return nil
}

func (c *Client) handleControlStream(qc quic.Connection, stream quic.Stream) (bool, string, error) {
	// Send protocol version
	_, err := stream.Write([]byte{protocolVersion})
	if err != nil {
		return false, "", err
	}
	// Send client hello
	err = struc.Pack(stream, &clientHello{
		Rate: maxRate{
			SendBPS: c.sendBPS,
			RecvBPS: c.recvBPS,
		},
		Auth: c.auth,
	})
	if err != nil {
		return false, "", err
	}
	// Receive server hello
	var sh serverHello
	err = struc.Unpack(stream, &sh)
	if err != nil {
		return false, "", err
	}
	// Set the congestion accordingly
	if sh.OK {
		qc.SetCongestionControl(congestion.NewBrutalSender(sh.Rate.RecvBPS))
	}
	return sh.OK, sh.Message, nil
}

func (c *Client) handleMessage(qc quic.Connection, fecDec *fecDecoder) {
	for {
		msg, err := qc.ReceiveMessage()
		if err != nil {
			break
		}
		for _, payload := range fecDec.Feed(msg) {
			var udpMsg udpMessage
			err = struc.Unpack(bytes.NewBuffer(payload), &udpMsg)
			if err != nil {
				continue
			}
			dfMsg := c.udpDefragger.Feed(udpMsg)
			if dfMsg == nil {
				continue
			}
			c.udpSessionMutex.RLock()
			ch, ok := c.udpSessionMap[dfMsg.SessionID]
			if ok {
				select {
				case ch <- dfMsg:
					// OK
				default:
					// Silently drop the message when the channel is full
				}
			}
			c.udpSessionMutex.RUnlock()
		}
	}
}

type connSnapshot struct {
	quicConn   quic.Connection
	stream     quic.Stream
	sessionMap map[uint32]chan *udpMessage
	fecEnc     *fecEncoder
	overhead   int
}

func (c *Client) snapshotLocked(stream quic.Stream) connSnapshot {
	c.udpSessionMutex.RLock()
	snap := connSnapshot{
		quicConn:   c.quicConn,
		stream:     &qStream{stream},
		sessionMap: c.udpSessionMap,
		fecEnc:     c.fecEnc,
		overhead:   c.pktConnOverhead,
	}
	c.udpSessionMutex.RUnlock()
	return snap
}

func (c *Client) openStreamWithReconnect() (connSnapshot, error) {
	c.reconnectMutex.Lock()
	defer c.reconnectMutex.Unlock()
	if c.closed {
		return connSnapshot{}, ErrClosed
	}
	if c.quicConn != nil {
		stream, err := c.quicConn.OpenStream()
		if err == nil {
			return c.snapshotLocked(stream), nil
		}
		var nErr net.Error
		if errors.As(err, &nErr) && nErr.Temporary() {
			return connSnapshot{}, err
		}
		if c.quicReconnectFunc != nil {
			c.quicReconnectFunc(err)
		}
	}
	if err := c.connect(); err != nil {
		return connSnapshot{}, err
	}
	stream, err := c.quicConn.OpenStream()
	if err != nil {
		return connSnapshot{}, err
	}
	return c.snapshotLocked(stream), nil
}

func (c *Client) DialTCP(addr string) (net.Conn, error) {
	host, port, err := utils.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	snap, err := c.openStreamWithReconnect()
	if err != nil {
		return nil, err
	}
	session, stream := snap.quicConn, snap.stream
	// Send request
	err = struc.Pack(stream, &clientRequest{
		UDP:  false,
		Host: host,
		Port: port,
	})
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	// If fast open is enabled, we return the stream immediately
	// and defer the response handling to the first Read() call
	if !c.fastOpen {
		// Read response
		var sr serverResponse
		err = struc.Unpack(stream, &sr)
		if err != nil {
			_ = stream.Close()
			return nil, err
		}
		if !sr.OK {
			_ = stream.Close()
			return nil, fmt.Errorf("connection rejected: %s", sr.Message)
		}
	}
	return &hyTCPConn{
		Orig:             stream,
		PseudoLocalAddr:  session.LocalAddr(),
		PseudoRemoteAddr: session.RemoteAddr(),
		Established:      !c.fastOpen,
	}, nil
}

func (c *Client) DialUDP() (HyUDPConn, error) {
	snap, err := c.openStreamWithReconnect()
	if err != nil {
		return nil, err
	}
	session, stream := snap.quicConn, snap.stream
	// Pick our own UDP session ID instead of waiting for the server to assign
	// one. This is what enables 0-RTT UDP session establishment: the ID is
	// known before the request is even sent, so the caller can push the first
	// packet into the datagram channel without waiting for a round trip.
	// Skip 0 because protocol.go reserves 0 for "server assigns".
	var sessionID uint32
	for sessionID == 0 {
		sessionID = atomic.AddUint32(&c.nextUDPSessionID, 1)
	}
	err = struc.Pack(stream, &clientRequest{
		UDP:          true,
		UDPSessionID: sessionID,
	})
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	// Create a session in the map, *before* returning to the caller, so that
	// responses arriving early are not dropped.
	// Use the snapshot captured atomically with stream open so a concurrent
	// reconnect cannot mix a stream from an old QUIC conn with the new fecEnc.
	sessionMap := snap.sessionMap
	fecEnc := snap.fecEnc
	overhead := snap.overhead
	nCh := make(chan *udpMessage, 1024)
	c.udpSessionMutex.Lock()
	sessionMap[sessionID] = nCh
	c.udpSessionMutex.Unlock()

	pktConn := &hyUDPConn{
		Session:    session,
		Stream:     stream,
		FECEncoder: fecEnc,
		Overhead:   overhead,
		CloseFunc: func() {
			c.udpSessionMutex.Lock()
			if ch, ok := sessionMap[sessionID]; ok {
				close(ch)
				delete(sessionMap, sessionID)
			}
			c.udpSessionMutex.Unlock()
		},
		UDPSessionID: sessionID,
		MsgCh:        nCh,
	}
	// Hold() consumes the server's response and tears the session down if the
	// server rejected it. It deliberately runs in the background: DialUDP must
	// not block on that round trip.
	go pktConn.Hold()
	return pktConn, nil
}

func (c *Client) Close() error {
	c.reconnectMutex.Lock()
	defer c.reconnectMutex.Unlock()
	if c.fecEnc != nil {
		c.fecEnc.Close()
		c.fecEnc = nil
	}
	var err error
	if c.quicConn != nil {
		err = qErrorGeneric.Send(c.quicConn)
	}
	if c.pktConn != nil {
		_ = c.pktConn.Close()
	}
	c.closed = true
	return err
}

// hyTCPConn wraps a QUIC stream and implements net.Conn returned by Client.DialTCP
type hyTCPConn struct {
	Orig             quic.Stream
	PseudoLocalAddr  net.Addr
	PseudoRemoteAddr net.Addr
	Established      bool
}

func (w *hyTCPConn) Read(b []byte) (n int, err error) {
	if !w.Established {
		var sr serverResponse
		err := struc.Unpack(w.Orig, &sr)
		if err != nil {
			_ = w.Close()
			return 0, err
		}
		if !sr.OK {
			_ = w.Close()
			return 0, fmt.Errorf("connection rejected: %s", sr.Message)
		}
		w.Established = true
	}
	return w.Orig.Read(b)
}

func (w *hyTCPConn) Write(b []byte) (n int, err error) {
	return w.Orig.Write(b)
}

func (w *hyTCPConn) Close() error {
	return w.Orig.Close()
}

func (w *hyTCPConn) LocalAddr() net.Addr {
	return w.PseudoLocalAddr
}

func (w *hyTCPConn) RemoteAddr() net.Addr {
	return w.PseudoRemoteAddr
}

func (w *hyTCPConn) SetDeadline(t time.Time) error {
	return w.Orig.SetDeadline(t)
}

func (w *hyTCPConn) SetReadDeadline(t time.Time) error {
	return w.Orig.SetReadDeadline(t)
}

func (w *hyTCPConn) SetWriteDeadline(t time.Time) error {
	return w.Orig.SetWriteDeadline(t)
}

type HyUDPConn interface {
	ReadFrom() ([]byte, string, error)
	WriteTo([]byte, string) error
	Close() error
}

type hyUDPConn struct {
	Session      quic.Connection
	Stream       quic.Stream
	FECEncoder   *fecEncoder
	Overhead     int
	CloseFunc    func()
	UDPSessionID uint32
	MsgCh        <-chan *udpMessage
}

func (c *hyUDPConn) Hold() {
	// Consume the server's response here rather than in DialUDP: the stream's
	// bytes can only be read once, and DialUDP deliberately does not wait for
	// them (that is the whole point of 0-RTT). By the time we get here the
	// caller is already sending data, so a rejected session is torn down
	// instead of being reported back.
	var sr serverResponse
	if err := struc.Unpack(c.Stream, &sr); err != nil {
		_ = c.Close()
		return
	}
	if !sr.OK || sr.UDPSessionID != c.UDPSessionID {
		_ = c.Close()
		return
	}
	// Hold the stream until it's closed
	buf := make([]byte, 1024)
	for {
		_, err := c.Stream.Read(buf)
		if err != nil {
			break
		}
	}
	_ = c.Close()
}

func (c *hyUDPConn) ReadFrom() ([]byte, string, error) {
	msg := <-c.MsgCh
	if msg == nil {
		// Closed
		return nil, "", ErrClosed
	}
	return msg.Data, net.JoinHostPort(msg.Host, strconv.Itoa(int(msg.Port))), nil
}

func (c *hyUDPConn) WriteTo(p []byte, addr string) error {
	host, port, err := utils.SplitHostPort(addr)
	if err != nil {
		return err
	}
	msg := udpMessage{
		SessionID: c.UDPSessionID,
		Host:      host,
		Port:      port,
		FragCount: 1,
		Data:      p,
	}
	return sendUDPMessage(c.FECEncoder, msg, c.Overhead)
}

func (c *hyUDPConn) Close() error {
	c.CloseFunc()
	return c.Stream.Close()
}
