package cs

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/apernet/hysteria/core/acl"
	"github.com/apernet/hysteria/core/transport"
	"github.com/apernet/hysteria/core/utils"
	"github.com/lunixbochs/struc"
	"github.com/quic-go/quic-go"
)

const udpBufferSize = 4096

type serverClient struct {
	CC              quic.Connection
	Transport       *transport.ServerTransport
	Auth            []byte
	AuthLabel       string // Base64 encoded auth
	DisableUDP      bool
	ACLEngine       *acl.Engine
	CTCPRequestFunc TCPRequestFunc
	CTCPErrorFunc   TCPErrorFunc
	CUDPRequestFunc UDPRequestFunc
	CUDPErrorFunc   UDPErrorFunc

	TrafficCounter TrafficCounter

	udpSessionMutex  sync.RWMutex
	udpSessionMap    map[uint32]transport.STPacketConn
	nextUDPSessionID uint32
	udpDefragger     defragger

	pktConnOverhead int
	fecEnc          *fecEncoder
	fecDec          fecDecoder

	// Packets that arrived before their session existed, waiting to be
	// replayed once handleUDP() registers it. See routeUDPMessage().
	pendingUDPMutex   sync.Mutex
	pendingUDPMap     map[uint32]*pendingUDPBatch
	pendingLastSweep  time.Time
}

func newServerClient(cc quic.Connection, tr *transport.ServerTransport, auth []byte, disableUDP bool, ACLEngine *acl.Engine,
	CTCPRequestFunc TCPRequestFunc, CTCPErrorFunc TCPErrorFunc,
	CUDPRequestFunc UDPRequestFunc, CUDPErrorFunc UDPErrorFunc,
	TrafficCounter TrafficCounter, pktConnOverhead int,
) *serverClient {
	sc := &serverClient{
		CC:               cc,
		Transport:        tr,
		Auth:             auth,
		AuthLabel:        base64.StdEncoding.EncodeToString(auth),
		DisableUDP:       disableUDP,
		ACLEngine:        ACLEngine,
		CTCPRequestFunc:  CTCPRequestFunc,
		CTCPErrorFunc:    CTCPErrorFunc,
		CUDPRequestFunc:  CUDPRequestFunc,
		CUDPErrorFunc:    CUDPErrorFunc,
		TrafficCounter:   TrafficCounter,
		udpSessionMap:    make(map[uint32]transport.STPacketConn),
		nextUDPSessionID: 1,
		pktConnOverhead:  pktConnOverhead,
		fecEnc:           newFECEncoder(cc.SendMessage),
	}
	return sc
}

func (c *serverClient) ClientAddr() net.Addr {
	// quic.Connection's remote address may change since we have connection migration now,
	// so logs need to dynamically get the remote address every time.
	return c.CC.RemoteAddr()
}

func (c *serverClient) Run() error {
	defer c.fecEnc.Close()
	if !c.DisableUDP {
		go func() {
			for {
				msg, err := c.CC.ReceiveMessage()
				if err != nil {
					break
				}
				for _, payload := range c.fecDec.Feed(msg) {
					c.handleMessage(payload)
				}
			}
		}()
	}
	for {
		stream, err := c.CC.AcceptStream(context.Background())
		if err != nil {
			return err
		}
		if c.TrafficCounter != nil {
			c.TrafficCounter.IncConn(c.AuthLabel)
		}
		go func() {
			stream := &qStream{stream}
			c.handleStream(stream)
			_ = stream.Close()
			if c.TrafficCounter != nil {
				c.TrafficCounter.DecConn(c.AuthLabel)
			}
		}()
	}
}

// A UDP packet can reach us before its session exists (see routeUDPMessage).
// Packets are parked here until handleUDP() registers the session and are then
// replayed in order. The bounds are deliberately small: this only has to cover
// a sub-millisecond race on a healthy link, and dropping a packet is far
// better than letting a client pin memory.
const (
	pendingUDPHoldDuration = 3 * time.Second
	pendingUDPMaxPerSess   = 8
	pendingUDPMaxSessions   = 1024
	pendingUDPSweepInterval = 200 * time.Millisecond
)

type pendingUDPBatch struct {
	at   time.Time
	msgs []*udpMessage
}

// holdPendingUDPLocked parks dfMsg until its session shows up.
// Caller must hold c.udpSessionMutex (read or write) to preserve lock order
// (udpSessionMutex -> pendingUDPMutex) and prevent the lost-packet race with handleUDP.
func (c *serverClient) holdPendingUDPLocked(dfMsg *udpMessage) {
	c.pendingUDPMutex.Lock()
	defer c.pendingUDPMutex.Unlock()

	if c.pendingUDPMap == nil {
		c.pendingUDPMap = make(map[uint32]*pendingUDPBatch)
	}
	now := time.Now()
	// Opportunistic sweep on a throttled interval or when approaching capacity.
	if len(c.pendingUDPMap) >= pendingUDPMaxSessions || now.Sub(c.pendingLastSweep) >= pendingUDPSweepInterval {
		for id, b := range c.pendingUDPMap {
			if now.Sub(b.at) > pendingUDPHoldDuration {
				delete(c.pendingUDPMap, id)
			}
		}
		c.pendingLastSweep = now
	}
	b := c.pendingUDPMap[dfMsg.SessionID]
	if b == nil {
		if len(c.pendingUDPMap) >= pendingUDPMaxSessions {
			// Evict the oldest pending batch so stale entries cannot starve
			// brand-new 0-RTT UDP sessions.
			var oldestID uint32
			var oldestTime time.Time
			first := true
			for id, eb := range c.pendingUDPMap {
				if first || eb.at.Before(oldestTime) {
					oldestID = id
					oldestTime = eb.at
					first = false
				}
			}
			delete(c.pendingUDPMap, oldestID)
		}
		b = &pendingUDPBatch{at: now}
		c.pendingUDPMap[dfMsg.SessionID] = b
	}
	if len(b.msgs) >= pendingUDPMaxPerSess {
		return
	}
	b.msgs = append(b.msgs, dfMsg)
}

// popPendingUDPLocked removes and returns any batch parked for sessionID.
// Caller must hold c.udpSessionMutex.Lock().
func (c *serverClient) popPendingUDPLocked(sessionID uint32) *pendingUDPBatch {
	c.pendingUDPMutex.Lock()
	b := c.pendingUDPMap[sessionID]
	delete(c.pendingUDPMap, sessionID)
	c.pendingUDPMutex.Unlock()
	return b
}

func (c *serverClient) handleStream(stream quic.Stream) {
	// Read request
	var req clientRequest
	err := struc.Unpack(stream, &req)
	if err != nil {
		return
	}
	if !req.UDP {
		// TCP connection
		c.handleTCP(stream, req.Host, req.Port)
	} else if !c.DisableUDP {
		// UDP connection. req.UDPSessionID is the ID the client picked for
		// itself, which is what lets it push the first packet out immediately.
		c.handleUDP(stream, req.UDPSessionID)
	} else {
		// UDP disabled
		_ = struc.Pack(stream, &serverResponse{
			OK:      false,
			Message: "UDP disabled",
		})
	}
}

func (c *serverClient) handleMessage(msg []byte) {
	var udpMsg udpMessage
	err := struc.Unpack(bytes.NewBuffer(msg), &udpMsg)
	if err != nil {
		return
	}
	dfMsg := c.udpDefragger.Feed(udpMsg)
	if dfMsg == nil {
		return
	}
	c.routeUDPMessage(dfMsg)
}

// routeUDPMessage delivers a defragmented UDP message to its session, holding
// it back briefly if that session has not been established yet.
func (c *serverClient) routeUDPMessage(dfMsg *udpMessage) {
	c.udpSessionMutex.RLock()
	conn, ok := c.udpSessionMap[dfMsg.SessionID]
	if !ok {
		// Hold while still holding RLock so handleUDP cannot register the
		// session and pop the pending batch between the lookup and the park.
		c.holdPendingUDPLocked(dfMsg)
		c.udpSessionMutex.RUnlock()
		return
	}
	c.udpSessionMutex.RUnlock()
	{
		// Session found, send the message
		action, arg := acl.ActionDirect, ""
		var isDomain bool
		var ipAddr *net.IPAddr
		var err error
		if c.ACLEngine != nil {
			action, arg, isDomain, ipAddr, err = c.ACLEngine.ResolveAndMatch(dfMsg.Host, dfMsg.Port, true)
		} else if c.Transport.ProxyEnabled() { // Case for SOCKS5 outbound
			ipAddr, isDomain = c.Transport.ParseIPAddr(dfMsg.Host) // It is safe to leave ipAddr as nil since addrExToSOCKS5Addr will ignore it when there is a domain
			err = nil
		} else {
			ipAddr, isDomain, err = c.Transport.ResolveIPAddr(dfMsg.Host)
		}
		if err != nil {
			return
		}
		switch action {
		case acl.ActionDirect, acl.ActionProxy: // Treat proxy as direct on server side
			addrEx := &transport.AddrEx{
				IPAddr: ipAddr,
				Port:   int(dfMsg.Port),
			}
			if isDomain {
				addrEx.Domain = dfMsg.Host
			}
			_, _ = conn.WriteTo(dfMsg.Data, addrEx)
			if c.TrafficCounter != nil {
				c.TrafficCounter.Tx(c.AuthLabel, len(dfMsg.Data))
			}
		case acl.ActionBlock:
			// Do nothing
		case acl.ActionHijack:
			var isDomain bool
			var hijackIPAddr *net.IPAddr
			var err error
			if c.Transport.ProxyEnabled() { // Case for domain requests + SOCKS5 outbound
				hijackIPAddr, isDomain = c.Transport.ParseIPAddr(arg) // It is safe to leave ipAddr as nil since addrExToSOCKS5Addr will ignore it when there is a domain
				err = nil
			} else {
				hijackIPAddr, isDomain, err = c.Transport.ResolveIPAddr(arg)
			}
			if err == nil {
				addrEx := &transport.AddrEx{
					IPAddr: hijackIPAddr,
					Port:   int(dfMsg.Port),
				}
				if isDomain {
					addrEx.Domain = arg
				}
				_, _ = conn.WriteTo(dfMsg.Data, addrEx)
				if c.TrafficCounter != nil {
					c.TrafficCounter.Tx(c.AuthLabel, len(dfMsg.Data))
				}
			}
		default:
			// Do nothing
		}
	}
}

func (c *serverClient) handleTCP(stream quic.Stream, host string, port uint16) {
	addrStr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	action, arg := acl.ActionDirect, ""
	var isDomain bool
	var ipAddr *net.IPAddr
	var err error
	if c.ACLEngine != nil {
		action, arg, isDomain, ipAddr, err = c.ACLEngine.ResolveAndMatch(host, port, false)
	} else if c.Transport.ProxyEnabled() { // Case for domain requests + SOCKS5 outbound
		ipAddr, isDomain = c.Transport.ParseIPAddr(host) // It is safe to leave ipAddr as nil since addrExToSOCKS5Addr will ignore it when there is a domain
		err = nil
	} else {
		ipAddr, isDomain, err = c.Transport.ResolveIPAddr(host)
	}
	if err != nil {
		_ = struc.Pack(stream, &serverResponse{
			OK:      false,
			Message: "host resolution failure",
		})
		c.CTCPErrorFunc(c.ClientAddr(), c.Auth, addrStr, err)
		return
	}
	c.CTCPRequestFunc(c.ClientAddr(), c.Auth, addrStr, action, arg)

	var conn net.Conn // Connection to be piped
	switch action {
	case acl.ActionDirect, acl.ActionProxy: // Treat proxy as direct on server side
		addrEx := &transport.AddrEx{
			IPAddr: ipAddr,
			Port:   int(port),
		}
		if isDomain {
			addrEx.Domain = host
		}
		conn, err = c.Transport.DialTCP(addrEx)
		if err != nil {
			_ = struc.Pack(stream, &serverResponse{
				OK:      false,
				Message: err.Error(),
			})
			c.CTCPErrorFunc(c.ClientAddr(), c.Auth, addrStr, err)
			return
		}
	case acl.ActionBlock:
		_ = struc.Pack(stream, &serverResponse{
			OK:      false,
			Message: "blocked by ACL",
		})
		return
	case acl.ActionHijack:
		var isDomain bool
		var hijackIPAddr *net.IPAddr
		var err error
		if c.Transport.ProxyEnabled() { // Case for domain requests + SOCKS5 outbound
			hijackIPAddr, isDomain = c.Transport.ParseIPAddr(arg) // It is safe to leave ipAddr as nil since addrExToSOCKS5Addr will ignore it when there is a domain
			err = nil
		} else {
			hijackIPAddr, isDomain, err = c.Transport.ResolveIPAddr(arg)
		}
		if err != nil {
			_ = struc.Pack(stream, &serverResponse{
				OK:      false,
				Message: err.Error(),
			})
			c.CTCPErrorFunc(c.ClientAddr(), c.Auth, addrStr, err)
			return
		}
		addrEx := &transport.AddrEx{
			IPAddr: hijackIPAddr,
			Port:   int(port),
		}
		if isDomain {
			addrEx.Domain = arg
		}
		conn, err = c.Transport.DialTCP(addrEx)
		if err != nil {
			_ = struc.Pack(stream, &serverResponse{
				OK:      false,
				Message: err.Error(),
			})
			c.CTCPErrorFunc(c.ClientAddr(), c.Auth, addrStr, err)
			return
		}
	default:
		_ = struc.Pack(stream, &serverResponse{
			OK:      false,
			Message: "ACL error",
		})
		return
	}
	// So far so good if we reach here
	defer conn.Close()
	err = struc.Pack(stream, &serverResponse{
		OK: true,
	})
	if err != nil {
		return
	}
	if c.TrafficCounter != nil {
		err = utils.Pipe2Way(stream, conn, func(i int) {
			if i > 0 {
				c.TrafficCounter.Tx(c.AuthLabel, i)
			} else {
				c.TrafficCounter.Rx(c.AuthLabel, -i)
			}
		})
	} else {
		err = utils.Pipe2Way(stream, conn, nil)
	}
	c.CTCPErrorFunc(c.ClientAddr(), c.Auth, addrStr, err)
}

func (c *serverClient) handleUDP(stream quic.Stream, clientSessionID uint32) {
	// Like in SOCKS5, the stream here is only used to maintain the UDP session. No need to read anything from it
	conn, err := c.Transport.ListenUDP()
	if err != nil {
		_ = struc.Pack(stream, &serverResponse{
			OK:      false,
			Message: "UDP initialization failed",
		})
		c.CUDPErrorFunc(c.ClientAddr(), c.Auth, 0, err)
		return
	}
	defer conn.Close()

	var id uint32
	c.udpSessionMutex.Lock()
	allocFreeID := func() uint32 {
		if c.nextUDPSessionID == 0 {
			c.nextUDPSessionID = 1
		}
		for {
			cand := c.nextUDPSessionID
			c.nextUDPSessionID++
			if c.nextUDPSessionID == 0 {
				c.nextUDPSessionID = 1
			}
			if _, taken := c.udpSessionMap[cand]; !taken {
				return cand
			}
		}
	}
	if clientSessionID != 0 {
		// The client picked this ID itself so that it could start sending
		// right away (0-RTT). Honour it, otherwise the packets it has
		// already pushed out would not map to this session.
		id = clientSessionID
		if _, taken := c.udpSessionMap[id]; taken {
			// Should never happen within a single connection, but never
			// silently steal a live session either.
			id = allocFreeID()
		}
	} else {
		id = allocFreeID()
	}
	c.udpSessionMap[id] = conn
	// Keep the allocator above every ID in use, skipping 0 (reserved for
	// "server assigns") on uint32 wraparound.
	if id >= c.nextUDPSessionID {
		c.nextUDPSessionID = id + 1
		if c.nextUDPSessionID == 0 {
			c.nextUDPSessionID = 1
		}
	}
	pendingBatch := c.popPendingUDPLocked(id)
	c.udpSessionMutex.Unlock()

	// Always remove the session entry even if writing serverResponse fails.
	defer func() {
		c.udpSessionMutex.Lock()
		delete(c.udpSessionMap, id)
		c.udpSessionMutex.Unlock()
	}()

	err = struc.Pack(stream, &serverResponse{
		OK:           true,
		UDPSessionID: id,
	})
	if err != nil {
		return
	}
	c.CUDPRequestFunc(c.ClientAddr(), c.Auth, id)

	// Replay any packet that arrived while the session was still being set up.
	if pendingBatch != nil {
		for _, m := range pendingBatch.msgs {
			c.routeUDPMessage(m)
		}
	}

	// Receive UDP packets, send them to the client
	go func() {
		buf := make([]byte, udpBufferSize)
		for {
			n, rAddr, err := conn.ReadFrom(buf)
			if n > 0 {
				msg := udpMessage{
					SessionID: id,
					Host:      rAddr.IP.String(),
					Port:      uint16(rAddr.Port),
					FragCount: 1,
					Data:      buf[:n],
				}
				_ = sendUDPMessage(c.fecEnc, msg, c.pktConnOverhead)
				if c.TrafficCounter != nil {
					c.TrafficCounter.Rx(c.AuthLabel, n)
				}
			}
			if err != nil {
				break
			}
		}
		_ = stream.Close()
	}()

	// Hold the stream until it's closed by the client
	buf := make([]byte, 1024)
	for {
		_, err = stream.Read(buf)
		if err != nil {
			break
		}
	}
	c.CUDPErrorFunc(c.ClientAddr(), c.Auth, id, err)
}
