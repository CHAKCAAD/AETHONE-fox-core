// SPDX-License-Identifier: GPL-3.0-only
package socks5

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func echoServer(t *testing.T) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

func start(t *testing.T) *Server {
	t.Helper()
	s, err := Listen(Config{Host: "127.0.0.1", Port: 0, Username: "u-session", Password: "p-0123456789abcdef", HandshakeTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func dial(t *testing.T, s *Server) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", s.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

func auth(t *testing.T, c net.Conn, user, pass string) byte {
	t.Helper()
	if _, err := c.Write([]byte{5, 1, 2}); err != nil {
		t.Fatal(err)
	}
	m := make([]byte, 2)
	if _, err := io.ReadFull(c, m); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m, []byte{5, 2}) {
		t.Fatalf("method reply %v", m)
	}
	req := []byte{1, byte(len(user))}
	req = append(req, user...)
	req = append(req, byte(len(pass)))
	req = append(req, pass...)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil {
		t.Fatal(err)
	}
	return r[1]
}

func connectReq(cmd byte, addr *net.TCPAddr) []byte {
	b := []byte{5, cmd, 0, 1}
	b = append(b, addr.IP.To4()...)
	p := make([]byte, 2)
	binary.BigEndian.PutUint16(p, uint16(addr.Port))
	return append(b, p...)
}

func TestRejectsNonLoopbackBind(t *testing.T) {
	for _, h := range []string{"0.0.0.0", "", "::1", "192.168.1.2", "localhost"} {
		if _, err := Listen(Config{Host: h, Username: "u", Password: "p"}); err != ErrNotLoopback {
			t.Errorf("host %q: got %v", h, err)
		}
	}
}

func TestRequiresCredentials(t *testing.T) {
	if _, err := Listen(Config{Host: "127.0.0.1", Username: "", Password: "p"}); err == nil {
		t.Error("empty username accepted")
	}
	if _, err := Listen(Config{Host: "127.0.0.1", Username: "u", Password: ""}); err == nil {
		t.Error("empty password accepted")
	}
}

func TestNoAuthMethodRefused(t *testing.T) {
	s := start(t)
	c := dial(t, s)
	_, _ = c.Write([]byte{5, 1, 0}) // offers only "no auth"
	m := make([]byte, 2)
	if _, err := io.ReadFull(c, m); err != nil {
		t.Fatal(err)
	}
	if m[1] != 0xFF {
		t.Fatalf("expected 0xFF no acceptable methods, got %v", m)
	}
}

func TestWrongPasswordRefused(t *testing.T) {
	s := start(t)
	c := dial(t, s)
	if st := auth(t, c, "u-session", "wrong"); st == 0 {
		t.Fatal("wrong password accepted")
	}
	if s.Stats().AuthFailed != 1 {
		t.Fatalf("stats %+v", s.Stats())
	}
}

func TestConnectEcho(t *testing.T) {
	echo := echoServer(t)
	s := start(t)
	c := dial(t, s)
	if st := auth(t, c, "u-session", "p-0123456789abcdef"); st != 0 {
		t.Fatalf("auth status %d", st)
	}
	_, _ = c.Write(connectReq(1, echo))
	r := make([]byte, 10)
	if _, err := io.ReadFull(c, r); err != nil {
		t.Fatal(err)
	}
	if r[1] != RepSucceeded {
		t.Fatalf("rep %d", r[1])
	}
	_, _ = c.Write([]byte("hello fox"))
	got := make([]byte, 9)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello fox" {
		t.Fatalf("echo %q", got)
	}
}

func TestUDPAssociateRejected(t *testing.T) {
	s := start(t)
	c := dial(t, s)
	auth(t, c, "u-session", "p-0123456789abcdef")
	_, _ = c.Write(connectReq(3, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}))
	r := make([]byte, 10)
	if _, err := io.ReadFull(c, r); err != nil {
		t.Fatal(err)
	}
	if r[1] != RepCommandNotSupported {
		t.Fatalf("UDP ASSOCIATE must be rejected with 0x07, got %d", r[1])
	}
}

func TestBindRejected(t *testing.T) {
	s := start(t)
	c := dial(t, s)
	auth(t, c, "u-session", "p-0123456789abcdef")
	_, _ = c.Write(connectReq(2, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80}))
	r := make([]byte, 10)
	if _, err := io.ReadFull(c, r); err != nil {
		t.Fatal(err)
	}
	if r[1] != RepCommandNotSupported {
		t.Fatalf("BIND must be rejected, got %d", r[1])
	}
}

func TestCloseStopsListener(t *testing.T) {
	s, err := Listen(Config{Host: "127.0.0.1", Username: "u", Password: "p"})
	if err != nil {
		t.Fatal(err)
	}
	addr := s.Addr().String()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if c, err := net.DialTimeout("tcp4", addr, 500*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("listener still accepting after Close")
	}
}
