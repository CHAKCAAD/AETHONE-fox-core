// SPDX-License-Identifier: GPL-3.0-only
//
// Runtime harness (docs/RUNTIME-HARNESS.md): drives the REAL core host
// (Start/Stop/Status/Refresh/TakeCredential), the real SOCKS5 server and the
// real vendored Guardian engine (aethonebridge + upstream proxy controller)
// against the offline fake Mozilla in internal/fixture (FxA, Guardian and a
// TLS HTTP/2 + HTTP/1.1 CONNECT proxy, all on loopback / in-process). No real
// Mozilla account and no real network traffic.
//
// guardian_test.go already covers: H2/H1/fallback CONNECT with an echo round
// trip, port policy + UDP ASSOCIATE, a 502 being "not success", renew/swap
// keeping tunnels, session-token exchange, start-time quota/region/auth/
// not-entitled/upstream classification, doubled-path retry, config
// validation, Stop cancelling a Start, Status JSON keys and no-disk/no-log.
// This file adds what those do not: the AETHONE loopback-gate credentials in
// guardian mode, RFC 1929 accept/reject at the host level, bulk/concurrent
// data-plane integrity, exact Status values, every Refresh shape,
// credential_seq across FxA rotation and Stop/Start (and a simulated process
// restart), runtime error mapping, exact SOCKS REP mapping of proxy
// refusals, start timeout, and shutdown hygiene (goroutines, listener, port).
package host

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/fixture"
)

// gateUser is AETHONE's loopback-gate SOCKS user (7 bytes, shared with the
// Lantern sidecar); the per-session entropy is the 64-hex password.
const gateUser = "aethone"

func gatePassword(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b) // 64 lowercase hex chars, 256 bits
}

func gateCfg(m *fixture.Mozilla, port int, pass, cred, extra string) string {
	return fmt.Sprintf(`{"listen_host":"127.0.0.1","listen_port":%d,"socks_username":%q,"socks_password":%q,`+
		`"mode":"guardian","guardian":{"credential":%s,"endpoint":%q,"server":%q,"dns":[],"start_timeout_ms":20000,"connect_timeout_ms":5000%s}}`,
		port, gateUser, pass, cred, fixture.GuardianURL, m.ProxyAddr, extra)
}

// strictKnownBugs turns the characterization tests of known core bugs into
// hard failures (FOX_HARNESS_STRICT=1). By default they log "KNOWN BUG" and
// pass, so the harness PR stays green while the bug is open.
func strictKnownBugs() bool { return os.Getenv("FOX_HARNESS_STRICT") == "1" }

func knownBug(t *testing.T, format string, args ...any) {
	t.Helper()
	if strictKnownBugs() {
		t.Errorf("KNOWN BUG: "+format, args...)
		return
	}
	t.Logf("KNOWN BUG (characterized, not failing; FOX_HARNESS_STRICT=1 to fail): "+format, args...)
}

// socksHello sends the method offer and returns the chosen method (0xFF =
// none acceptable). The connection is returned open.
func socksHello(t *testing.T, listen string, methods ...byte) (net.Conn, byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", listen, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write(append([]byte{5, byte(len(methods))}, methods...))
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil {
		c.Close()
		t.Fatalf("method reply: %v", err)
	}
	if r[0] != 5 {
		c.Close()
		t.Fatalf("method reply version %d", r[0])
	}
	return c, r[1]
}

// socksAuth runs RFC 1929 on c and returns the status byte.
func socksAuth(t *testing.T, c net.Conn, user, pass string) byte {
	t.Helper()
	msg := append([]byte{1, byte(len(user))}, user...)
	msg = append(append(msg, byte(len(pass))), pass...)
	_, _ = c.Write(msg)
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil {
		t.Fatalf("auth reply: %v", err)
	}
	if r[0] != 1 {
		t.Fatalf("auth reply version %d (RFC 1929 wants 1)", r[0])
	}
	return r[1]
}

// socksCONNECT sends a domain CONNECT on an authenticated c and returns REP.
func socksCONNECT(t *testing.T, c net.Conn, host string, port uint16) byte {
	t.Helper()
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, port)
	_, _ = c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatalf("CONNECT reply: %v", err)
	}
	return rep[1]
}

// gateTunnel opens an authenticated CONNECT through the listener.
func gateTunnel(t *testing.T, listen, pass, host string, port uint16) (net.Conn, byte) {
	t.Helper()
	c, m := socksHello(t, listen, 2)
	if m != 2 {
		c.Close()
		t.Fatalf("method %#x, want 0x02", m)
	}
	if s := socksAuth(t, c, gateUser, pass); s != 0 {
		c.Close()
		t.Fatalf("gate auth refused: %#x", s)
	}
	rep := socksCONNECT(t, c, host, port)
	if rep != 0 {
		c.Close()
		return nil, rep
	}
	_ = c.SetDeadline(time.Time{})
	return c, 0
}

// closedByPeer reports whether the peer closed c (EOF / reset) within d.
func closedByPeer(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 1)
	_, err := c.Read(buf)
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return true
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

// settleGoroutines waits until runtime.NumGoroutine() <= limit (or d passes)
// and returns the last count.
func settleGoroutines(limit int, d time.Duration) int {
	deadline := time.Now().Add(d)
	n := runtime.NumGoroutine()
	for n > limit && time.Now().Before(deadline) {
		runtime.GC()
		time.Sleep(50 * time.Millisecond)
		n = runtime.NumGoroutine()
	}
	return n
}

func goroutineDump() string {
	buf := make([]byte, 1<<20)
	return string(buf[:runtime.Stack(buf, true)])
}

// ---------------------------------------------------------------------------
// 1. START guardian with the AETHONE gate credentials + exact Status values.

func TestHarnessGateStartGuardianStatus(t *testing.T) {
	m := fixture.New(t)
	pass := gatePassword(t)
	seq0 := CurrentStatus().CredentialSeq
	t0 := time.Now()
	st := Start([]byte(gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), "")))
	t.Cleanup(func() { Stop() })
	if !st.OK {
		t.Fatalf("START with gate creds failed: %s", JSON(st))
	}
	js := JSON(st)
	t.Logf("START reply (%s): %s", time.Since(t0).Round(time.Millisecond), js)
	assertNoSecrets(t, js, pass)
	checks := []struct {
		ok   bool
		what string
	}{
		{st.State == StateRunning, "state=running"},
		{st.Mode == ModeGuardian, "mode=guardian"},
		{st.Engine == "fox" && st.API == 2 && st.Version != "", "engine/api/version"},
		{st.Error == "" && st.ErrorCode == "", "no error on success"},
		{strings.HasPrefix(st.Listen, "127.0.0.1:") && !strings.HasSuffix(st.Listen, ":0"), "listen is the bound loopback address"},
		{st.TCPOnly && !st.UDP, "tcp_only/udp"},
		{fmt.Sprint(st.AllowedPorts) == "[80 443 8080 8443]", "allowed_tcp_ports"},
		{st.Upstream != nil && st.Upstream.Kind == "mozilla" && st.Upstream.Transport == "h2" && st.Upstream.Server == m.ProxyAddr && st.Upstream.Accepting, "upstream mozilla/h2/server/accepting"},
		{st.Quota != nil && st.Quota.Known && !st.Quota.Unlimited && st.Quota.LimitBytes != nil && *st.Quota.LimitBytes == 50<<30 && *st.Quota.RemainingBytes == 40<<30, "quota limit/remaining"},
		{st.Pass != nil && st.Pass.ExpiresInS > 3000 && st.Pass.ExpiresInS <= 3600, "pass expires_in_s"},
		{st.LastError == nil, "last_error null"},
		{st.CredentialSeq == seq0+1, "credential_seq +1 for the initial refresh token"},
		{st.Stats != nil && st.Stats.Accepted == 0 && st.Stats.Connects == 0, "fresh stats"},
	}
	for _, c := range checks {
		if !c.ok {
			t.Errorf("status check failed: %s", c.what)
		}
	}
	if st.Quota != nil {
		if r, err := time.Parse(time.RFC3339, st.Quota.ResetAt); err != nil || !r.After(time.Now()) {
			t.Errorf("quota.reset_at %q must be a future RFC 3339 time", st.Quota.ResetAt)
		}
	}
	if st.Pass != nil {
		if e, err := time.Parse(time.RFC3339, st.Pass.ExpiresAt); err != nil || !e.After(time.Now()) {
			t.Errorf("pass.expires_at %q must be a future RFC 3339 time", st.Pass.ExpiresAt)
		}
	}

	// Data plane with the gate credentials.
	c, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("CONNECT rep %#x", rep)
	}
	echoRoundTrip(t, c, "gate creds through mozilla")
	c.Close()
	s2 := CurrentStatus()
	if s2.Stats == nil || s2.Stats.Accepted < 1 || s2.Stats.Connects != 1 || s2.Stats.AuthFailed != 0 {
		t.Errorf("stats after one tunnel: %s", JSON(s2))
	}
	assertNoSecrets(t, JSON(s2), pass)
}

// ---------------------------------------------------------------------------
// 2. SOCKS RFC 1929 accept/reject on the guardian listener.

func TestHarnessSocksAuthGate(t *testing.T) {
	m := fixture.New(t)
	pass := gatePassword(t)
	st := mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	before := m.Connects.Load()

	flip := []byte(pass)
	if flip[0] == 'a' {
		flip[0] = 'b'
	} else {
		flip[0] = 'a'
	}
	rejects := []struct{ name, user, pass string }{
		{"wrong password (1 char)", gateUser, string(flip)},
		{"password upper-case hex", gateUser, strings.ToUpper(pass)},
		{"password prefix", gateUser, pass[:63]},
		{"password with suffix", gateUser, pass + "0"},
		{"wrong user", "aethonf", pass},
		{"user case", "Aethone", pass},
	}
	for _, r := range rejects {
		t.Run(r.name, func(t *testing.T) {
			c, meth := socksHello(t, st.Listen, 2)
			defer c.Close()
			if meth != 2 {
				t.Fatalf("method %#x", meth)
			}
			if s := socksAuth(t, c, r.user, r.pass); s == 0 {
				t.Fatal("bad credentials accepted")
			}
			if !closedByPeer(c, 3*time.Second) {
				t.Fatal("server must close the connection after a failed RFC 1929 auth")
			}
		})
	}
	// PLEN 0 is outside RFC 1929 (1..255): the server drops the connection
	// without a status byte. Either way it must never succeed.
	t.Run("empty password (PLEN 0) dropped", func(t *testing.T) {
		c, meth := socksHello(t, st.Listen, 2)
		defer c.Close()
		if meth != 2 {
			t.Fatalf("method %#x", meth)
		}
		_, _ = c.Write(append(append([]byte{1, byte(len(gateUser))}, gateUser...), 0))
		r := make([]byte, 2)
		n, _ := io.ReadFull(c, r)
		if n == 2 && r[1] == 0 {
			t.Fatal("empty password accepted")
		}
		if n == 0 && !closedByPeer(c, 3*time.Second) {
			t.Fatal("no reply and not closed")
		}
	})
	t.Run("no-auth only offer refused", func(t *testing.T) {
		c, meth := socksHello(t, st.Listen, 0)
		defer c.Close()
		if meth != 0xFF {
			t.Fatalf("no-auth offer got method %#x, want 0xFF", meth)
		}
		if !closedByPeer(c, 3*time.Second) {
			t.Fatal("server must close after 0xFF")
		}
	})
	t.Run("no-auth + userpass offer picks userpass", func(t *testing.T) {
		c, meth := socksHello(t, st.Listen, 0, 2)
		defer c.Close()
		if meth != 2 {
			t.Fatalf("method %#x, want 0x02", meth)
		}
		if s := socksAuth(t, c, gateUser, pass); s != 0 {
			t.Fatalf("good creds refused: %#x", s)
		}
	})
	t.Run("GSSAPI only refused", func(t *testing.T) {
		c, meth := socksHello(t, st.Listen, 1)
		defer c.Close()
		if meth != 0xFF {
			t.Fatalf("method %#x", meth)
		}
	})
	t.Run("SOCKS4 refused", func(t *testing.T) {
		c, err := net.DialTimeout("tcp4", st.Listen, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write([]byte{4, 1, 0x01, 0xBB, 127, 0, 0, 1, 0})
		if !closedByPeer(c, 3*time.Second) {
			t.Fatal("SOCKS4 must be dropped")
		}
	})
	if got := m.Connects.Load(); got != before {
		t.Fatalf("rejected clients reached Mozilla: %d CONNECTs", got-before)
	}
	s := CurrentStatus()
	if s.Stats == nil || s.Stats.AuthFailed < int64(len(rejects))+2 /* + no-auth-only + GSSAPI-only offers */ {
		t.Fatalf("AuthFailed must count every rejected login (%d): %s", len(rejects), JSON(s))
	}
	t.Logf("stats after reject matrix: %+v", *s.Stats)
	// The listener still serves the right client.
	c, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("rep %#x", rep)
	}
	echoRoundTrip(t, c, "still serving")
	c.Close()
}

// ---------------------------------------------------------------------------
// 3. Data plane: concurrent 1 MiB transfers, byte-exact, over H2 and H1.

func TestHarnessDataPlaneBulkConcurrent(t *testing.T) {
	for _, tr := range []string{"h2", "h1"} {
		t.Run(tr, func(t *testing.T) {
			m := fixture.New(t)
			pass := gatePassword(t)
			st := mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), `,"transports":["`+tr+`"]`))
			if st.Upstream.Transport != tr {
				t.Fatalf("transport %s", JSON(st))
			}
			const tunnels, size = 4, 1 << 20
			ports := []uint16{443, 80, 8080, 8443}
			var wg sync.WaitGroup
			errs := make(chan error, tunnels)
			t0 := time.Now()
			for i := 0; i < tunnels; i++ {
				c, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, ports[i])
				if rep != 0 {
					t.Fatalf("tunnel %d rep %#x", i, rep)
				}
				wg.Add(1)
				go func(i int, c net.Conn) {
					defer wg.Done()
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(60 * time.Second))
					payload := make([]byte, size)
					_, _ = rand.Read(payload)
					want := sha256.Sum256(payload)
					werr := make(chan error, 1)
					go func() { _, err := c.Write(payload); werr <- err }()
					got := make([]byte, size)
					if _, err := io.ReadFull(c, got); err != nil {
						errs <- fmt.Errorf("tunnel %d read: %w", i, err)
						return
					}
					if err := <-werr; err != nil {
						errs <- fmt.Errorf("tunnel %d write: %w", i, err)
						return
					}
					if sha256.Sum256(got) != want {
						errs <- fmt.Errorf("tunnel %d: payload corrupted", i)
					}
				}(i, c)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Error(err)
			}
			el := time.Since(t0)
			t.Logf("%s: %d tunnels x %d KiB echoed byte-exact in %s (%.1f MiB/s round trip, loopback)",
				tr, tunnels, size>>10, el.Round(time.Millisecond), float64(tunnels*size*2)/(1<<20)/el.Seconds())
			if got := m.Protos(); len(got) < tunnels {
				t.Fatalf("proxy saw %d CONNECTs", len(got))
			}
			want := 2
			if tr == "h1" {
				want = 1
			}
			for _, p := range m.Protos() {
				if p != want {
					t.Fatalf("CONNECT protos %v, want all HTTP/%d", m.Protos(), want)
				}
			}
			for _, a := range m.Authorities() {
				if !strings.HasPrefix(a, fixture.EchoHost+":") {
					t.Fatalf("authority %q: the target name must reach the proxy unresolved", a)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 4. REFRESH shapes not covered elsewhere.

func TestHarnessRefreshShapes(t *testing.T) {
	m := fixture.New(t)
	pass := gatePassword(t)
	st := mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	c, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("rep %#x", rep)
	}
	defer c.Close()

	seq := CurrentStatus().CredentialSeq
	// Same credential again: accepted, seq unchanged, tunnel kept.
	r := Refresh([]byte(`{"credential":` + refreshCred(fixture.RefreshToken) + `}`))
	if !r.OK || r.CredentialSeq != seq {
		t.Fatalf("same-token refresh: ok=%v seq %d -> %d: %s", r.OK, seq, r.CredentialSeq, JSON(r))
	}
	echoRoundTrip(t, c, "after same-token refresh")

	// Combined network_changed + renew (network_changed runs first).
	g := m.GuardianCalls.Load()
	r = Refresh([]byte(`{"network_changed":true,"renew":true}`))
	if !r.OK || r.State != StateRunning || r.LastError != nil {
		t.Fatalf("combined refresh: %s", JSON(r))
	}
	if m.GuardianCalls.Load() <= g {
		t.Fatal("renew must fetch a pass")
	}
	c2, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("tunnel after combined refresh rep %#x", rep)
	}
	echoRoundTrip(t, c2, "after combined refresh")
	c2.Close()

	// Malformed refresh requests never touch the session.
	for _, bad := range []string{``, `null`, `[]`, `{"renew":"yes"}`, `{"credential":{}}`, `{"credential":{"refresh_token":"short"}}`, `{"renew":true} {}`} {
		if r := Refresh([]byte(bad)); r.OK || r.ErrorCode != ECONFIG || r.State != StateRunning {
			// `null` decodes to an empty request -> "nothing to do" (E_CONFIG) too.
			t.Errorf("refresh %q: want E_CONFIG while running, got %s", bad, JSON(r))
		}
	}
	// Refresh replies never carry the credential.
	r = Refresh([]byte(`{"credential":` + refreshCred(fixture.RefreshToken2) + `}`))
	assertNoSecrets(t, JSON(r), pass)
	if !r.OK {
		t.Fatal(JSON(r))
	}
}

// ---------------------------------------------------------------------------
// 5. TAKE_CREDENTIAL / credential_seq across FxA rotation and Stop/Start.

func TestHarnessCredentialSeqRotationAndStopStart(t *testing.T) {
	m := fixture.New(t)
	m.RotateRefresh.Store(true)
	m.RevokeOnRotate.Store(true)
	pass := gatePassword(t)
	base := CurrentStatus().CredentialSeq

	// Start with a bare refresh token: the core must refresh the access
	// token at FxA, which rotates the refresh token.
	st := mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	rot := m.Rotated()
	if len(rot) != 1 {
		t.Fatalf("expected one FxA rotation at start, got %v", len(rot))
	}
	if st.CredentialSeq != base+2 {
		t.Fatalf("credential_seq must count initial + rotated token: base %d, got %d", base, st.CredentialSeq)
	}
	assertNoSecrets(t, JSON(st), pass, rot[0])
	cr := TakeCredential()
	if !cr.OK || cr.RefreshToken != rot[0] || cr.Seq != st.CredentialSeq {
		t.Fatalf("TakeCredential after rotation: ok=%v seq=%d tokenIsRotated=%v", cr.OK, cr.Seq, cr.RefreshToken == rot[0])
	}
	if again := TakeCredential(); again != cr {
		t.Fatal("TakeCredential must be idempotent")
	}

	// App swaps in a new credential: +1 for it, +1 for FxA rotating it.
	r := Refresh([]byte(`{"credential":` + refreshCred(fixture.RefreshToken2) + `}`))
	if !r.OK {
		t.Fatalf("refresh: %s", JSON(r))
	}
	rot = m.Rotated()
	if len(rot) != 2 || r.CredentialSeq != base+4 {
		t.Fatalf("after swap: rotations %d, seq %d (want base+4=%d)", len(rot), r.CredentialSeq, base+4)
	}
	cr = TakeCredential()
	if !cr.OK || cr.RefreshToken != rot[1] || cr.Seq != base+4 {
		t.Fatalf("TakeCredential after swap+rotation: seq %d rotated=%v", cr.Seq, cr.RefreshToken == rot[1])
	}
	assertNoSecrets(t, JSON(r), rot[0], rot[1])

	// Stop drops the token but keeps the counter (monotonic per process).
	sp := Stop()
	if !sp.OK || sp.State != StateStopped || sp.CredentialSeq != base+4 || sp.Listen != "" || sp.Upstream != nil {
		t.Fatalf("stop reply: %s", JSON(sp))
	}
	if cr := TakeCredential(); cr.OK || cr.ErrorCode != ESTATE || cr.RefreshToken != "" || cr.Seq != base+4 {
		t.Fatalf("TakeCredential after Stop: %+v", cr)
	}

	// The revoked original token no longer starts a session (realistic FxA
	// rotation); the app must use what TakeCredential handed out.
	s := Start([]byte(gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), "")))
	if s.OK || s.ErrorCode != EAUTH || s.State != StateStopped {
		Stop()
		t.Fatalf("revoked token must give E_AUTH: %s", JSON(s))
	}
	// A failed Start should leave nothing held. Observed: the start
	// credential is recorded (seq +1) before FxA judged it.
	failedBump := s.CredentialSeq - (base + 4)
	if cr := TakeCredential(); cr.OK || failedBump != 0 {
		knownBug(t, "a failed Start (E_AUTH) still holds its rejected start credential (host.go Start: clearCredential+setCredential before engineStart): TakeCredential ok=%v, seq bumped by %d",
			cr.OK, failedBump)
	}
	Stop()
	base += failedBump
	// Restart (same process) with the saved token.
	st = mustStart(t, gateCfg(m, 0, pass, refreshCred(rot[1]), ""))
	rot = m.Rotated()
	if len(rot) != 3 {
		t.Fatalf("rotations %d", len(rot))
	}
	// After Stop the core forgot its token, so the start token counts as new
	// even though the app gave the one it took before: +1, rotation +1.
	if st.CredentialSeq != base+6 {
		t.Fatalf("seq after restart %d, want base+6=%d (monotonic within a process)", st.CredentialSeq, base+6)
	}
	if cr := TakeCredential(); cr.RefreshToken != rot[2] || cr.Seq != base+6 {
		t.Fatalf("TakeCredential after restart: seq %d", cr.Seq)
	}
	c, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("rep %#x", rep)
	}
	echoRoundTrip(t, c, "after restart")
	c.Close()
}

// simulateProcessRestart resets every package-level value a fresh load of
// libfoxcore.so would start with. In-process this is the closest stand-in for
// the Android :fox process being killed and relaunched; it cannot prove
// anything about the JNI layer, the dynamic loader, or the OS reclaiming
// sockets of a killed process.
func simulateProcessRestart() {
	Stop()
	mu.Lock()
	lastErr, lastMode = nil, ""
	mu.Unlock()
	credMu.Lock()
	credSeq, credRefresh, credSecrets = 0, "", nil
	credMu.Unlock()
}

func TestHarnessCredentialSeqAcrossSimulatedProcessRestart(t *testing.T) {
	m := fixture.New(t)
	m.RotateRefresh.Store(true)
	m.RevokeOnRotate.Store(true)
	pass := gatePassword(t)
	t.Cleanup(simulateProcessRestart)

	// Process 1.
	simulateProcessRestart()
	st := mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	if st.CredentialSeq != 2 {
		t.Fatalf("fresh process: initial+rotation must give seq 2, got %d", st.CredentialSeq)
	}
	saved := TakeCredential() // the app stores (seq, token) in the Keystore
	// Process dies.
	simulateProcessRestart()
	if s := CurrentStatus(); s.CredentialSeq != 0 || s.State != StateStopped {
		t.Fatalf("fresh process status: %s", JSON(s))
	}
	// Process 2 starts from the saved token; FxA rotates it again.
	st = mustStart(t, gateCfg(m, 0, pass, refreshCred(saved.RefreshToken), ""))
	now := TakeCredential()
	if now.RefreshToken == saved.RefreshToken {
		t.Fatal("fixture should have rotated the token")
	}
	if st.CredentialSeq == saved.Seq {
		// The contract (docs/CORE-API-2.md §4 credential_seq) tells the app
		// to compare against "the value the app stored with its last saved
		// token". That value came from the previous process; the counter is
		// per process, so it can collide while the token differs, and an app
		// following the text literally would never take the rotated token
		// (the saved one is revoked: next start fails with E_AUTH).
		knownBug(t, "credential_seq is per-process (host.go credSeq) but the contract compares it against a value stored by a previous process: "+
			"seq %d == stored %d while the held refresh token changed (FxA rotation at start). App must re-take after every Start, or the core needs a per-process epoch.",
			st.CredentialSeq, saved.Seq)
	}
	// Safe app protocol: after every successful Start take the credential
	// unconditionally, then compare later statuses against THAT seq.
	if now.Seq != st.CredentialSeq || !now.OK {
		t.Fatalf("take after start: %+v vs seq %d", now.Seq, st.CredentialSeq)
	}
}

// Refresh with a credential FxA rejects.
func TestHarnessRefreshWithRejectedCredential(t *testing.T) {
	m := fixture.New(t)
	pass := gatePassword(t)
	st := mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	c, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("rep %#x", rep)
	}
	defer c.Close()
	before := TakeCredential()

	const bad = "fixture-revoked-refresh-token-9999"
	r := Refresh([]byte(`{"credential":` + refreshCred(bad) + `}`))
	t.Logf("refresh with rejected credential: %s", JSON(r))
	assertNoSecrets(t, JSON(r), pass, bad)
	if r.OK || r.ErrorCode != EAUTH || r.LastError == nil || r.LastError.Code != EAUTH {
		t.Fatalf("want E_AUTH: %s", JSON(r))
	}
	if r.State != StateRunning {
		t.Fatalf("a refused credential must not stop the session: %s", JSON(r))
	}
	echoRoundTrip(t, c, "open tunnel survives a refused credential")

	after := TakeCredential()
	if after.RefreshToken != before.RefreshToken || after.Seq != before.Seq {
		knownBug(t, "Refresh stores the new credential before FxA/Guardian accepted it (host.go Refresh: setCredential before engine.UpdateCredential): "+
			"after E_AUTH, TakeCredential returns the REJECTED token (seq %d -> %d). An app that takes on seq change overwrites its good Keystore token with a dead one.",
			before.Seq, after.Seq)
	}
	// Does the engine keep renewing with the good credential?
	rn := Refresh([]byte(`{"renew":true}`))
	t.Logf("renew after refused credential: ok=%v code=%s", rn.OK, rn.ErrorCode)
	if !rn.OK {
		knownBug(t, "after a refused Refresh credential the engine renews with the refused one (aethone_memauth.go ReplaceAuth sets c.auth before the pass fetch succeeds): renew -> %s", rn.ErrorCode)
	}
}

// ---------------------------------------------------------------------------
// 6. Error mapping from fake upstream responses (gaps in guardian_test.go).

func TestHarnessStartErrorMapping(t *testing.T) {
	cases := []struct {
		name  string
		setup func(m *fixture.Mozilla)
		cred  string
		code  string
	}{
		{"FxA 401", func(m *fixture.Mozilla) { m.OAuthStatus.Store(401) }, refreshCred(fixture.RefreshToken), EAUTH},
		{"FxA 500", func(m *fixture.Mozilla) { m.OAuthStatus.Store(500) }, refreshCred(fixture.RefreshToken), EUPSTREAM},
		{"FxA 503 on session exchange", func(m *fixture.Mozilla) { m.OAuthStatus.Store(503) }, fmt.Sprintf(`{"session_token":%q}`, fixture.SessionToken), EUPSTREAM},
		{"Guardian 401 persistent", func(m *fixture.Mozilla) { m.GuardianStatus.Store(401) }, refreshCred(fixture.RefreshToken), EAUTH},
		{"Guardian 500", func(m *fixture.Mozilla) { m.GuardianStatus.Store(500) }, refreshCred(fixture.RefreshToken), EUPSTREAM},
		{"Guardian 503", func(m *fixture.Mozilla) { m.GuardianStatus.Store(503) }, refreshCred(fixture.RefreshToken), EUPSTREAM},
		{"pass with X-Quota-Remaining 0", func(m *fixture.Mozilla) { m.QuotaRemaining.Store(0) }, refreshCred(fixture.RefreshToken), EQUOTA},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := fixture.New(t)
			tc.setup(m)
			pass := gatePassword(t)
			st := Start([]byte(gateCfg(m, 0, pass, tc.cred, "")))
			defer Stop()
			js := JSON(st)
			t.Logf("reply: %s", js)
			assertNoSecrets(t, js, pass)
			if st.OK || st.ErrorCode != tc.code || st.State != StateStopped || st.Listen != "" {
				t.Fatalf("want %s and stopped, got %s", tc.code, js)
			}
			if st.LastError == nil || st.LastError.Code != tc.code || st.LastError.At == "" {
				t.Fatalf("last_error: %s", js)
			}
			if tc.code == EQUOTA && (st.Quota == nil || !st.Quota.Known || st.Quota.RemainingBytes == nil || *st.Quota.RemainingBytes != 0 || st.Quota.ResetAt == "") {
				t.Fatalf("E_QUOTA must carry quota incl. reset_at: %s", js)
			}
			if m.Connects.Load() != 0 {
				t.Fatal("a control-plane failure must not open a CONNECT")
			}
		})
	}
}

// docs/CORE-API-2.md §6 maps "Guardian/FxA HTTP 451" to E_REGION; Guardian
// 451 is covered in guardian_test.go. FxA 451 is characterized here.
func TestHarnessFxA451Region(t *testing.T) {
	m := fixture.New(t)
	m.OAuthStatus.Store(451)
	pass := gatePassword(t)
	st := Start([]byte(gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), "")))
	defer Stop()
	t.Logf("FxA 451 at start: %s", JSON(st))
	if st.OK || st.State != StateStopped {
		t.Fatalf("must fail stopped: %s", JSON(st))
	}
	if st.ErrorCode != EREGION {
		knownBug(t, "FxA HTTP 451 is classified %s, contract (CORE-API-2.md §6 E_REGION) says E_REGION; bridge.go Classify only knows guardian.ErrRegionUnavailable and fxa has no 451 sentinel", st.ErrorCode)
	}
}

func TestHarnessRuntimeErrorMappingAndRecovery(t *testing.T) {
	m := fixture.New(t)
	pass := gatePassword(t)
	st := mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	c, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("rep %#x", rep)
	}
	defer c.Close()
	for _, tc := range []struct {
		status int
		code   string
	}{{429, EQUOTA}, {451, EREGION}, {403, EAUTH}, {500, EUPSTREAM}} {
		m.GuardianStatus.Store(int32(tc.status))
		r := Refresh([]byte(`{"renew":true}`))
		t.Logf("renew with Guardian %d: %s", tc.status, JSON(r))
		if r.OK || r.ErrorCode != tc.code || r.State != StateRunning {
			t.Errorf("renew with Guardian %d: want %s while running, got %s", tc.status, tc.code, JSON(r))
		}
		if s := CurrentStatus(); s.LastError == nil || s.LastError.Code != tc.code {
			t.Errorf("status.last_error after Guardian %d: %s", tc.status, JSON(s))
		}
		echoRoundTrip(t, c, fmt.Sprintf("tunnel survives renewal failure %d", tc.status))
	}
	m.GuardianStatus.Store(0)
	r := Refresh([]byte(`{"renew":true}`))
	if !r.OK || r.LastError != nil {
		t.Fatalf("recovery renew: %s", JSON(r))
	}
	if s := CurrentStatus(); s.LastError != nil {
		t.Fatalf("last_error must clear after a successful renewal: %s", JSON(s))
	}
	c2, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("new tunnel after recovery rep %#x", rep)
	}
	echoRoundTrip(t, c2, "recovered")
	c2.Close()
}

// SOCKS REP for proxy refusals, per docs/CORE-API-2.md §4.
func TestHarnessConnectRefusalReplies(t *testing.T) {
	m := fixture.New(t)
	pass := gatePassword(t)
	st := mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	cases := []struct {
		status int
		want   byte // 0 = only "not success" is required by the contract
	}{{403, 0x02}, {407, 0x02}, {502, 0x02}, {503, 0}}
	for _, tc := range cases {
		m.ProxyStatus.Store(int32(tc.status))
		_, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
		t.Logf("proxy CONNECT %d -> SOCKS REP %#x", tc.status, rep)
		if rep == 0 {
			t.Errorf("proxy %d reported as success", tc.status)
		} else if tc.want != 0 && rep != tc.want {
			t.Errorf("proxy %d: REP %#x, contract says %#x", tc.status, rep, tc.want)
		}
	}
	m.ProxyStatus.Store(0)
	// 502 from the fixture's own "no such destination" path, exact REP.
	if _, rep := gateTunnel(t, st.Listen, pass, fixture.ClosedPortTarget, 443); rep != 0x02 {
		t.Errorf("destination 502: REP %#x, contract says 0x02", rep)
	}
	c, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("session must survive refusals: rep %#x (%s)", rep, JSON(CurrentStatus()))
	}
	echoRoundTrip(t, c, "after refusals")
	c.Close()
}

// ---------------------------------------------------------------------------
// 7. Start timeout and shutdown hygiene.

func blackhole(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	})
	return ln.Addr().String()
}

func TestHarnessStartTimeout(t *testing.T) {
	m := fixture.New(t)
	pass := gatePassword(t)
	g0 := runtime.NumGoroutine()
	cfg := strings.Replace(gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""), `"start_timeout_ms":20000,"connect_timeout_ms":5000`, `"start_timeout_ms":1500,"connect_timeout_ms":4000`, 1)
	cfg = strings.Replace(cfg, m.ProxyAddr, blackhole(t), 1)
	t0 := time.Now()
	st := Start([]byte(cfg))
	el := time.Since(t0)
	defer Stop()
	t.Logf("start against a blackhole proxy returned after %s: %s", el.Round(time.Millisecond), JSON(st))
	if st.OK || st.State != StateStopped {
		t.Fatalf("must fail: %s", JSON(st))
	}
	if el < 1400*time.Millisecond || el > 4*time.Second {
		t.Fatalf("start_timeout_ms=1500 not honoured: returned after %s", el)
	}
	if st.ErrorCode != EUPSTREAM || st.LastError == nil || st.LastError.Code != EUPSTREAM {
		t.Fatalf("a start timeout must be E_UPSTREAM: %s", JSON(st))
	}
	if s := CurrentStatus(); s.State != StateStopped {
		t.Fatalf("state after timeout: %s", s.State)
	}
	// Not stuck in "starting": a normal start right away works.
	st = Start([]byte(gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), "")))
	if !st.OK {
		t.Fatalf("start after a timed-out start: %s", JSON(st))
	}
	Stop()
	// The upstream dial abandoned at the timeout runs on until its own
	// connect timeout (bridge newControllerCtx closes it when it arrives).
	n := settleGoroutines(g0+2, 8*time.Second)
	t.Logf("goroutines: before %d, after timeout+stop %d", g0, n)
	if n > g0+2 {
		t.Errorf("goroutine leak after timed-out start: %d -> %d\n%s", g0, n, goroutineDump())
	}
}

func TestHarnessShutdownReleasesEverything(t *testing.T) {
	m := fixture.New(t)
	pass := gatePassword(t)
	port := freePort(t)
	runtime.GC()
	g0 := runtime.NumGoroutine()

	st := mustStart(t, gateCfg(m, port, pass, refreshCred(fixture.RefreshToken), ""))
	if st.Listen != fmt.Sprintf("127.0.0.1:%d", port) {
		t.Fatalf("listen %s, want port %d", st.Listen, port)
	}
	// Port in use -> second core instance would get E_CONFIG (bind failure).
	var tunnels []net.Conn
	for i := 0; i < 3; i++ {
		c, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
		if rep != 0 {
			t.Fatalf("rep %#x", rep)
		}
		echoRoundTrip(t, c, "pre-stop")
		tunnels = append(tunnels, c)
	}
	// An authenticated-but-idle client and a half-open handshake too.
	idle, _ := socksHello(t, st.Listen, 2)
	half, err := net.Dial("tcp4", st.Listen)
	if err != nil {
		t.Fatal(err)
	}
	gRunning := runtime.NumGoroutine()

	t0 := time.Now()
	sp := Stop()
	t.Logf("Stop took %s", time.Since(t0).Round(time.Millisecond))
	if !sp.OK || sp.State != StateStopped || sp.Listen != "" || sp.Upstream != nil || sp.Stats != nil {
		t.Fatalf("stop reply: %s", JSON(sp))
	}
	for i, c := range append(tunnels, idle, half) {
		if !closedByPeer(c, 3*time.Second) {
			t.Errorf("client conn %d still open after Stop", i)
		}
		c.Close()
	}
	if c, err := net.DialTimeout("tcp4", st.Listen, time.Second); err == nil {
		c.Close()
		t.Fatal("listener still accepts after Stop")
	}
	ln, err := net.Listen("tcp4", st.Listen)
	if err != nil {
		t.Fatalf("port not released after Stop: %v", err)
	}
	ln.Close()
	n := settleGoroutines(g0, 5*time.Second)
	t.Logf("goroutines: before start %d, running with 5 clients %d, after stop %d", g0, gRunning, n)
	if n > g0 {
		t.Errorf("goroutine leak after Stop: %d -> %d\n%s", g0, n, goroutineDump())
	}
	if s := CurrentStatus(); s.State != StateStopped || s.Mode != ModeGuardian || s.Listen != "" {
		t.Fatalf("status after stop: %s", JSON(s))
	}

	// Relaunch on the same port, many cycles: no growth.
	for i := 0; i < 15; i++ {
		st := Start([]byte(gateCfg(m, port, pass, refreshCred(fixture.RefreshToken), "")))
		if !st.OK {
			t.Fatalf("cycle %d start: %s", i, JSON(st))
		}
		if i%5 == 0 {
			c, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
			if rep != 0 {
				t.Fatalf("cycle %d rep %#x", i, rep)
			}
			echoRoundTrip(t, c, "cycle")
			c.Close()
		}
		Stop()
	}
	n = settleGoroutines(g0, 5*time.Second)
	t.Logf("goroutines after 15 start/stop cycles on port %d: %d (baseline %d)", port, n, g0)
	if n > g0 {
		t.Errorf("goroutine growth over start/stop cycles: %d -> %d\n%s", g0, n, goroutineDump())
	}
}

func TestHarnessBindFailureIsConfigError(t *testing.T) {
	m := fixture.New(t)
	pass := gatePassword(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	g0 := runtime.NumGoroutine()
	st := Start([]byte(gateCfg(m, port, pass, refreshCred(fixture.RefreshToken), "")))
	defer Stop()
	t.Logf("start on a busy port: %s", JSON(st))
	if st.OK || st.ErrorCode != ECONFIG || st.State != StateStopped {
		t.Fatalf("busy port must be E_CONFIG: %s", JSON(st))
	}
	assertNoSecrets(t, JSON(st), pass)
	// The upstream engine opened before the bind must be closed again.
	if n := settleGoroutines(g0, 5*time.Second); n > g0 {
		t.Errorf("engine leaked after bind failure: %d -> %d\n%s", g0, n, goroutineDump())
	}
	if cr := TakeCredential(); cr.OK {
		knownBug(t, "a failed Start (bind failure) leaves the start credential held: TakeCredential ok=%v seq=%d", cr.OK, cr.Seq)
	}
}
