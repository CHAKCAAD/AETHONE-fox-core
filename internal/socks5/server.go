// SPDX-License-Identifier: GPL-3.0-only
//
// Package socks5 is the SOCKS5 listener of the AETHONE Fox core. It is
// deliberately small:
//
//   - RFC 1928 SOCKS5 with ONLY username/password authentication (RFC 1929);
//     the "no authentication" method is never offered, so a client that does
//     not present the per-session credentials is refused.
//   - TCP CONNECT only. UDP ASSOCIATE and BIND are answered with
//     REP=0x07 "command not supported" (TCP-only v1, UDP explicitly rejected).
//   - The listener binds to 127.0.0.1 only; any other host is refused before
//     a socket is opened.
//
// The host supplies Dial: in "direct" mode a CONNECT is dialled directly (the
// :fox process runs under the AETHONE uid, which the VpnService excludes from
// the tunnel); in "guardian" mode it is a CONNECT tunnel through Mozilla's
// proxy (internal/guardian). A domain target (ATYP 0x03) is passed to Dial
// as a name, never resolved here, so in guardian mode Mozilla resolves it.
// PortAllowed lets the host refuse ports the upstream cannot carry with
// REP=0x02 at once instead of a slow upstream failure.
package socks5

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	version5        = 0x05
	methodUserPass  = 0x02
	methodNoAccept  = 0xFF
	authVersion     = 0x01
	cmdConnect      = 0x01
	cmdBind         = 0x02
	cmdUDPAssociate = 0x03
	atypIPv4        = 0x01
	atypDomain      = 0x03
	atypIPv6        = 0x04

	RepSucceeded           = 0x00
	RepGeneralFailure      = 0x01
	RepNotAllowed          = 0x02
	RepNetworkUnreachable  = 0x03
	RepHostUnreachable     = 0x04
	RepConnectionRefused   = 0x05
	RepCommandNotSupported = 0x07
	RepAddrNotSupported    = 0x08
)

// ErrNotLoopback is returned when a listen address other than 127.0.0.1 is requested.
var ErrNotLoopback = errors.New("socks5: listener must bind 127.0.0.1")

// Dialer opens the upstream connection for a CONNECT request.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// Config of one listener. Username and Password are mandatory (1..255 bytes,
// RFC 1929 limits); the host generates them per session.
type Config struct {
	Host             string // must be "127.0.0.1"
	Port             int    // 0 = ephemeral (tests); 1823 in production
	Username         string
	Password         string
	HandshakeTimeout time.Duration
	Dial             Dialer
	// PortAllowed, when set, refuses other destination ports with REP=0x02.
	PortAllowed func(port uint16) bool
	// ReplyFor, when set, maps a Dial error to the REP code (default 0x04).
	ReplyFor func(err error) byte
	// DialTimeout bounds one Dial (default 20 s).
	DialTimeout time.Duration
}

// Stats are cumulative counters, safe to read concurrently.
type Stats struct {
	Accepted, AuthFailed, Connects, Rejected int64
}

// Server is a running listener.
type Server struct {
	ln     net.Listener
	cfg    Config
	wg     sync.WaitGroup
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed atomic.Bool
	stats  struct{ accepted, authFailed, connects, rejected atomic.Int64 }
}

// Listen validates cfg and binds the listener.
func Listen(cfg Config) (*Server, error) {
	if cfg.Host != "127.0.0.1" {
		return nil, ErrNotLoopback
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("socks5: bad port %d", cfg.Port)
	}
	if l := len(cfg.Username); l < 1 || l > 255 {
		return nil, errors.New("socks5: username must be 1..255 bytes")
	}
	if l := len(cfg.Password); l < 1 || l > 255 {
		return nil, errors.New("socks5: password must be 1..255 bytes")
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 20 * time.Second
	}
	if cfg.Dial == nil {
		d := &net.Dialer{Timeout: 15 * time.Second}
		cfg.Dial = d.DialContext
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return nil, err
	}
	s := &Server{ln: ln, cfg: cfg, conns: map[net.Conn]struct{}{}}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Addr is the bound address.
func (s *Server) Addr() *net.TCPAddr { return s.ln.Addr().(*net.TCPAddr) }

// Stats snapshot.
func (s *Server) Stats() Stats {
	return Stats{s.stats.accepted.Load(), s.stats.authFailed.Load(), s.stats.connects.Load(), s.stats.rejected.Load()}
}

// Close stops accepting, closes every live connection and waits for handlers.
func (s *Server) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return err
}

func (s *Server) track(c net.Conn, add bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		if s.closed.Load() {
			return false
		}
		s.conns[c] = struct{}{}
	} else {
		delete(s.conns, c)
	}
	return true
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if s.closed.Load() {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		if !s.track(c, true) {
			_ = c.Close()
			return
		}
		s.stats.accepted.Add(1)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.track(c, false)
			defer c.Close()
			s.handle(c)
		}()
	}
}

func (s *Server) handle(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	if !s.negotiate(c) {
		return
	}
	target, ok := s.request(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.DialTimeout)
	up, err := s.cfg.Dial(ctx, "tcp", target)
	cancel()
	if err != nil {
		s.stats.rejected.Add(1)
		rep := byte(RepHostUnreachable)
		if s.cfg.ReplyFor != nil {
			rep = s.cfg.ReplyFor(err)
		}
		reply(c, rep)
		return
	}
	s.stats.connects.Add(1)
	if !s.track(up, true) {
		_ = up.Close()
		return
	}
	defer s.track(up, false)
	defer up.Close()
	if reply(c, RepSucceeded) != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	pipe(c, up)
}

// negotiate runs the method selection and the RFC 1929 sub-negotiation.
func (s *Server) negotiate(c net.Conn) bool {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != version5 || hdr[1] == 0 {
		return false
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return false
	}
	offered := false
	for _, m := range methods {
		if m == methodUserPass {
			offered = true
		}
	}
	if !offered {
		s.stats.authFailed.Add(1)
		_, _ = c.Write([]byte{version5, methodNoAccept})
		return false
	}
	if _, err := c.Write([]byte{version5, methodUserPass}); err != nil {
		return false
	}
	var v [2]byte
	if _, err := io.ReadFull(c, v[:]); err != nil || v[0] != authVersion || v[1] == 0 {
		return false
	}
	user := make([]byte, v[1])
	if _, err := io.ReadFull(c, user); err != nil {
		return false
	}
	var pl [1]byte
	if _, err := io.ReadFull(c, pl[:]); err != nil || pl[0] == 0 {
		return false
	}
	pass := make([]byte, pl[0])
	if _, err := io.ReadFull(c, pass); err != nil {
		return false
	}
	uOK := subtle.ConstantTimeCompare(user, []byte(s.cfg.Username))
	pOK := subtle.ConstantTimeCompare(pass, []byte(s.cfg.Password))
	if uOK&pOK != 1 {
		s.stats.authFailed.Add(1)
		_, _ = c.Write([]byte{authVersion, 0x01})
		return false
	}
	_, err := c.Write([]byte{authVersion, 0x00})
	return err == nil
}

// request parses the SOCKS request; it answers and returns ok=false for
// anything but a well-formed CONNECT.
func (s *Server) request(c net.Conn) (string, bool) {
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != version5 {
		return "", false
	}
	var host string
	switch h[3] {
	case atypIPv4:
		var a [4]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			return "", false
		}
		host = net.IP(a[:]).String()
	case atypIPv6:
		var a [16]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			return "", false
		}
		host = net.IP(a[:]).String()
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil || l[0] == 0 {
			return "", false
		}
		d := make([]byte, l[0])
		if _, err := io.ReadFull(c, d); err != nil {
			return "", false
		}
		host = string(d)
	default:
		s.stats.rejected.Add(1)
		reply(c, RepAddrNotSupported)
		return "", false
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return "", false
	}
	switch h[1] {
	case cmdConnect:
	case cmdUDPAssociate, cmdBind:
		// TCP-only v1: UDP is explicitly rejected, never silently dropped.
		s.stats.rejected.Add(1)
		reply(c, RepCommandNotSupported)
		return "", false
	default:
		s.stats.rejected.Add(1)
		reply(c, RepCommandNotSupported)
		return "", false
	}
	port := binary.BigEndian.Uint16(p[:])
	if port == 0 || (s.cfg.PortAllowed != nil && !s.cfg.PortAllowed(port)) {
		s.stats.rejected.Add(1)
		reply(c, RepNotAllowed)
		return "", false
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), true
}

func reply(c net.Conn, rep byte) error {
	_, err := c.Write([]byte{version5, rep, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		// Half-close: *net.TCPConn and upstream CONNECT tunnels both have it.
		if hc, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = hc.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}
