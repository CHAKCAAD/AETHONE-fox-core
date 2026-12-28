// SPDX-License-Identifier: GPL-3.0-only
package host

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/fixture"
	bridge "github.com/armanlife/arman-vpn-client/core/aethonebridge"
)

const (
	tUser = "user-abcdef01"
	tPass = "pass-0123456789abcdef"
)

func guardianCfg(m *fixture.Mozilla, cred string, extra string) string {
	return fmt.Sprintf(`{"listen_host":"127.0.0.1","listen_port":0,"socks_username":%q,"socks_password":%q,`+
		`"mode":"guardian","guardian":{"credential":%s,"endpoint":%q,"server":%q,"dns":[],"start_timeout_ms":20000,"connect_timeout_ms":5000%s}}`,
		tUser, tPass, cred, fixture.GuardianURL, m.ProxyAddr, extra)
}

func refreshCred(tok string) string { return fmt.Sprintf(`{"refresh_token":%q}`, tok) }

// socksConnect opens a SOCKS5 CONNECT with a domain target and returns the
// connection (on success) and the REP byte.
func socksConnect(t *testing.T, listen, host string, port uint16) (net.Conn, byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", listen, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	_, _ = c.Write([]byte{5, 1, 2})
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil || r[1] != 2 {
		t.Fatalf("method: %v %v", r, err)
	}
	msg := []byte{1, byte(len(tUser))}
	msg = append(msg, tUser...)
	msg = append(msg, byte(len(tPass)))
	msg = append(msg, tPass...)
	_, _ = c.Write(msg)
	if _, err := io.ReadFull(c, r); err != nil || r[1] != 0 {
		t.Fatalf("auth: %v %v", r, err)
	}
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, port)
	_, _ = c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatalf("reply: %v", err)
	}
	if rep[1] != 0 {
		c.Close()
		return nil, rep[1]
	}
	_ = c.SetDeadline(time.Time{})
	return c, 0
}

func echoRoundTrip(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo: %q %v", buf, err)
	}
	_ = c.SetDeadline(time.Time{})
}

func mustStart(t *testing.T, cfg string) Status {
	t.Helper()
	st := Start([]byte(cfg))
	if !st.OK {
		t.Fatalf("start failed: %s", JSON(st))
	}
	t.Cleanup(func() { Stop() })
	return st
}

func assertNoSecrets(t *testing.T, js string, secrets ...string) {
	t.Helper()
	for _, s := range append(secrets, tPass, tUser, fixture.RefreshToken, fixture.RefreshToken2, fixture.SessionToken, fixture.SessionRefresh, "fixture-access-", "e30.") {
		if strings.Contains(js, s) {
			t.Fatalf("secret %q leaked in %s", s, js)
		}
	}
}

func TestGuardianEndToEndH2(t *testing.T) {
	m := fixture.New(t)
	st := mustStart(t, guardianCfg(m, refreshCred(fixture.RefreshToken), ""))
	js := JSON(st)
	assertNoSecrets(t, js)
	if st.State != StateRunning || st.Mode != ModeGuardian || st.API != 2 || st.UDP || !st.TCPOnly {
		t.Fatalf("status %s", js)
	}
	if !strings.HasPrefix(st.Listen, "127.0.0.1:") || strings.HasSuffix(st.Listen, ":0") {
		t.Fatalf("listen must be the bound address: %s", st.Listen)
	}
	if st.Upstream == nil || st.Upstream.Kind != "mozilla" || st.Upstream.Transport != "h2" || st.Upstream.Server != m.ProxyAddr {
		t.Fatalf("upstream %s", js)
	}
	if st.Quota == nil || !st.Quota.Known || st.Quota.LimitBytes == nil || *st.Quota.RemainingBytes != 40<<30 || st.Quota.ResetAt == "" {
		t.Fatalf("quota %s", js)
	}
	if st.Pass == nil || st.Pass.ExpiresInS < 3000 {
		t.Fatalf("pass %s", js)
	}
	c, rep := socksConnect(t, st.Listen, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("CONNECT rep %d", rep)
	}
	defer c.Close()
	echoRoundTrip(t, c, "hello through mozilla")
	if a := m.Authorities(); len(a) == 0 || a[len(a)-1] != fixture.EchoHost+":443" {
		t.Fatalf("proxy must receive the domain unresolved: %v", a)
	}
	if p := m.Protos(); p[len(p)-1] != 2 {
		t.Fatalf("expected HTTP/2 CONNECT, got %v", p)
	}
	if !strings.Contains(m.LastUserAgent(), "Firefox") {
		t.Fatalf("UA %q", m.LastUserAgent())
	}
	s2 := CurrentStatus()
	if s2.Stats == nil || s2.Stats.Connects != 1 {
		t.Fatalf("stats %s", JSON(s2))
	}
}

func TestGuardianHTTP1Transport(t *testing.T) {
	m := fixture.New(t)
	st := mustStart(t, guardianCfg(m, refreshCred(fixture.RefreshToken), `,"transports":["h1"]`))
	if st.Upstream.Transport != "h1" {
		t.Fatalf("transport %s", JSON(st))
	}
	c, rep := socksConnect(t, st.Listen, fixture.EchoHost, 8443)
	if rep != 0 {
		t.Fatalf("rep %d", rep)
	}
	defer c.Close()
	echoRoundTrip(t, c, "over http/1.1")
	if p := m.Protos(); p[len(p)-1] != 1 {
		t.Fatalf("expected HTTP/1.1 CONNECT, got %v", p)
	}
}

func TestGuardianH2FallsBackToH1(t *testing.T) {
	m := fixture.New(t)
	m.TLSConfig().NextProtos = []string{"http/1.1"} // proxy refuses h2 via ALPN
	st := mustStart(t, guardianCfg(m, refreshCred(fixture.RefreshToken), ""))
	if st.Upstream.Transport != "h1" {
		t.Fatalf("expected fallback to h1: %s", JSON(st))
	}
	c, rep := socksConnect(t, st.Listen, fixture.EchoHost, 80)
	if rep != 0 {
		t.Fatalf("rep %d", rep)
	}
	defer c.Close()
	echoRoundTrip(t, c, "fallback")
}

func TestGuardianPortPolicyAndUDP(t *testing.T) {
	m := fixture.New(t)
	st := mustStart(t, guardianCfg(m, refreshCred(fixture.RefreshToken), ""))
	before := m.Connects.Load()
	if _, rep := socksConnect(t, st.Listen, fixture.EchoHost, 22); rep != 0x02 {
		t.Fatalf("port 22 must be refused locally with 0x02, got %d", rep)
	}
	if m.Connects.Load() != before {
		t.Fatal("a refused port must not reach Mozilla")
	}
	if want := []int{80, 443, 8080, 8443}; fmt.Sprint(st.AllowedPorts) != fmt.Sprint(want) {
		t.Fatalf("allowed ports %v", st.AllowedPorts)
	}
	// UDP ASSOCIATE -> 0x07.
	c, err := net.Dial("tcp4", st.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write([]byte{5, 1, 2})
	r := make([]byte, 2)
	_, _ = io.ReadFull(c, r)
	msg := append([]byte{1, byte(len(tUser))}, tUser...)
	msg = append(append(msg, byte(len(tPass))), tPass...)
	_, _ = c.Write(msg)
	_, _ = io.ReadFull(c, r)
	_, _ = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0x07 {
		t.Fatalf("UDP ASSOCIATE must get 0x07: %v %v", rep, err)
	}
}

func TestGuardianUpstream502MapsToSocksReply(t *testing.T) {
	m := fixture.New(t)
	st := mustStart(t, guardianCfg(m, refreshCred(fixture.RefreshToken), ""))
	if _, rep := socksConnect(t, st.Listen, fixture.ClosedPortTarget, 443); rep == 0 {
		t.Fatal("a 502 from the proxy must not be reported as success")
	}
	// The session survives a destination failure.
	c, rep := socksConnect(t, st.Listen, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("rep %d", rep)
	}
	c.Close()
}

func TestGuardianRenewalAndCredentialSwapKeepTunnels(t *testing.T) {
	freshProcess(t)
	m := fixture.New(t)
	st := mustStart(t, guardianCfg(m, refreshCred(fixture.RefreshToken), ""))
	c, rep := socksConnect(t, st.Listen, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("rep %d", rep)
	}
	defer c.Close()
	echoRoundTrip(t, c, "before")
	exp1 := st.Pass.ExpiresAt
	calls := m.GuardianCalls.Load()

	r := Refresh([]byte(`{"renew":true}`))
	if !r.OK {
		t.Fatalf("renew: %s", JSON(r))
	}
	if m.GuardianCalls.Load() <= calls {
		t.Fatal("renew must fetch a new pass")
	}
	echoRoundTrip(t, c, "after renew") // same tunnel still works

	seqBefore := CurrentStatus().CredentialSeq
	r = Refresh([]byte(`{"credential":` + refreshCred(fixture.RefreshToken2) + `}`))
	if !r.OK {
		t.Fatalf("credential swap: %s", JSON(r))
	}
	assertNoSecrets(t, JSON(r))
	if r.CredentialSeq != seqBefore+1 {
		t.Fatalf("credential_seq must advance: %d -> %d", seqBefore, r.CredentialSeq)
	}
	echoRoundTrip(t, c, "after credential swap")
	c2, rep := socksConnect(t, st.Listen, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("new tunnel after swap: %d", rep)
	}
	c2.Close()
	passes := m.Passes()
	if passes[0] == passes[len(passes)-1] {
		t.Fatal("new tunnels must use the renewed pass")
	}
	_ = exp1
	if r := Refresh([]byte(`{"network_changed":true}`)); !r.OK {
		t.Fatalf("network_changed: %s", JSON(r))
	}
	c3, rep := socksConnect(t, st.Listen, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("tunnel after network change: %d", rep)
	}
	echoRoundTrip(t, c3, "new network")
	c3.Close()
}

func TestGuardianSessionTokenExchangeAndTakeCredential(t *testing.T) {
	freshProcess(t)
	m := fixture.New(t)
	st := mustStart(t, guardianCfg(m, fmt.Sprintf(`{"session_token":%q}`, fixture.SessionToken), ""))
	assertNoSecrets(t, JSON(st))
	if m.SessionExchanges.Load() != 1 {
		t.Fatal("session token must be exchanged once")
	}
	if st.CredentialSeq < 1 {
		t.Fatalf("credential_seq %d", st.CredentialSeq)
	}
	cr := TakeCredential()
	if !cr.OK || cr.RefreshToken != fixture.SessionRefresh || cr.Seq != st.CredentialSeq {
		t.Fatalf("take credential: %+v", cr)
	}
	if cr.Acked || !st.Credential.Unacked {
		t.Fatalf("a token from a session-token exchange is unacked until the app ACKs it: %s", JSON(st))
	}
	// M4.2: Stop keeps the unacknowledged token; ACK with drop forgets it.
	Stop()
	if again := TakeCredential(); !again.OK || again.RefreshToken != fixture.SessionRefresh || again.Gen != cr.Gen {
		t.Fatal("Stop must keep an unacknowledged token")
	}
	if a := AckCredential([]byte(fmt.Sprintf(`{"instance":%q,"gen":%d,"drop":true}`, cr.Instance, cr.Gen))); !a.OK || a.Held || a.Unacked {
		t.Fatalf("ack+drop: %+v", a)
	}
	if cr := TakeCredential(); cr.OK || cr.RefreshToken != "" || cr.ErrorCode != ESTATE {
		t.Fatal("ack with drop must forget the credential")
	}
}

func TestGuardianErrorsAreClassified(t *testing.T) {
	cases := []struct {
		name  string
		setup func(m *fixture.Mozilla)
		cred  string
		extra string
		code  string
	}{
		{"quota", func(m *fixture.Mozilla) { m.GuardianStatus.Store(429) }, refreshCred(fixture.RefreshToken), "", EQUOTA},
		{"region", func(m *fixture.Mozilla) { m.GuardianStatus.Store(451) }, refreshCred(fixture.RefreshToken), "", EREGION},
		{"auth", func(m *fixture.Mozilla) {}, refreshCred("fixture-revoked-refresh-token"), "", EAUTH},
		{"not entitled", func(m *fixture.Mozilla) { m.GuardianStatus.Store(403) }, refreshCred(fixture.RefreshToken), "", EAUTH},
		{"upstream", func(m *fixture.Mozilla) {}, refreshCred(fixture.RefreshToken), `,"server":"127.0.0.1:1"`, EUPSTREAM},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := fixture.New(t)
			tc.setup(m)
			cfg := guardianCfg(m, tc.cred, "")
			if tc.extra != "" {
				cfg = strings.Replace(cfg, fmt.Sprintf(`"server":%q`, m.ProxyAddr), tc.extra[1:], 1)
			}
			st := Start([]byte(cfg))
			defer Stop()
			js := JSON(st)
			assertNoSecrets(t, js, "fixture-revoked-refresh-token")
			if st.OK || st.ErrorCode != tc.code || st.State != StateStopped || st.LastError == nil || st.LastError.Code != tc.code {
				t.Fatalf("want %s, got %s", tc.code, js)
			}
			if tc.code == EQUOTA && (st.Quota == nil || st.Quota.RemainingBytes == nil || *st.Quota.RemainingBytes != 0) {
				t.Fatalf("quota error must carry the quota: %s", js)
			}
			t.Logf("%s reply: %s", tc.name, js)
			if s := CurrentStatus(); s.LastError == nil || s.LastError.Code != tc.code {
				t.Fatalf("status must keep last_error: %s", JSON(s))
			}
		})
	}
}

func TestGuardianDoubledPathRetryIsOptIn(t *testing.T) {
	m := fixture.New(t)
	m.GuardianStatus.Store(451)
	m.DoubledPathOK.Store(true)
	st := Start([]byte(guardianCfg(m, refreshCred(fixture.RefreshToken), "")))
	Stop()
	if st.OK || st.ErrorCode != EREGION || m.DoubledPathCalls.Load() != 0 {
		t.Fatalf("default must not try the doubled path: %s calls=%d", JSON(st), m.DoubledPathCalls.Load())
	}
	st = mustStart(t, guardianCfg(m, refreshCred(fixture.RefreshToken), `,"doubled_path_retry":true`))
	if m.DoubledPathCalls.Load() == 0 || st.State != StateRunning {
		t.Fatalf("opt-in must use the doubled path: %s", JSON(st))
	}
}

func TestGuardianConfigValidation(t *testing.T) {
	m := fixture.New(t)
	base := guardianCfg(m, refreshCred(fixture.RefreshToken), "")
	bad := []string{
		strings.Replace(base, `"mode":"guardian"`, `"mode":"warp"`, 1),
		strings.Replace(base, `,"guardian":{`, `,"x":{`, 1),
		guardianCfg(m, `{}`, ""),
		guardianCfg(m, `{"refresh_token":"short"}`, ""),
		guardianCfg(m, fmt.Sprintf(`{"refresh_token":%q,"session_token":%q}`, fixture.RefreshToken, fixture.SessionToken), ""),
		guardianCfg(m, refreshCred(fixture.RefreshToken), `,"transports":["h3"]`),
		guardianCfg(m, refreshCred(fixture.RefreshToken), `,"endpoint2":"x"`),
		guardianCfg(m, refreshCred(fixture.RefreshToken), `,"start_timeout_ms":999999`),
		strings.Replace(base, fixture.GuardianURL, "http://guardian.invalid", 1),
		`{"listen_host":"127.0.0.1","listen_port":0,"socks_username":"user-abcdef01","socks_password":"pass-0123456789abcdef","mode":"direct","guardian":{}}`,
		strings.Replace(base, `"listen_host":"127.0.0.1"`, `"listen_host":"0.0.0.0"`, 1),
	}
	for _, b := range bad {
		st := Start([]byte(b))
		if st.OK {
			Stop()
			t.Errorf("accepted bad config %s", b)
			continue
		}
		if st.ErrorCode != ECONFIG {
			t.Errorf("want E_CONFIG for %s, got %s", b, JSON(st))
		}
		assertNoSecrets(t, JSON(st))
	}
	if m.GuardianCalls.Load() != 0 || m.OAuthCalls.Load() != 0 {
		t.Fatal("a bad config must not reach the network")
	}
}

func TestRefreshNeedsGuardianSession(t *testing.T) {
	t.Cleanup(func() { Stop() })
	if r := Refresh([]byte(`{"renew":true}`)); r.OK || r.ErrorCode != ESTATE {
		t.Fatalf("%s", JSON(r))
	}
	mustStart(t, goodCfg)
	if r := Refresh([]byte(`{"renew":true}`)); r.OK || r.ErrorCode != ESTATE {
		t.Fatalf("direct mode must refuse refresh: %s", JSON(r))
	}
	if r := Refresh([]byte(`{}`)); r.OK || r.ErrorCode != ECONFIG {
		t.Fatalf("%s", JSON(r))
	}
	if r := Refresh([]byte(`{"bogus":1}`)); r.OK || r.ErrorCode != ECONFIG {
		t.Fatalf("%s", JSON(r))
	}
}

func TestStopCancelsAStartInProgress(t *testing.T) {
	m := fixture.New(t)
	// A blackhole server: TCP accepts but TLS never answers.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	cfg := strings.Replace(guardianCfg(m, refreshCred(fixture.RefreshToken), ""), m.ProxyAddr, ln.Addr().String(), 1)
	done := make(chan Status, 1)
	go func() { done <- Start([]byte(cfg)) }()
	deadline := time.Now().Add(5 * time.Second)
	for CurrentStatus().State != StateStarting {
		if time.Now().After(deadline) {
			t.Fatal("never saw state starting")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s := Start([]byte(goodCfg)); s.OK || s.ErrorCode != ESTATE {
		t.Fatalf("a second Start during starting must fail with E_STATE: %s", JSON(s))
	}
	t0 := time.Now()
	Stop()
	select {
	case st := <-done:
		if st.OK {
			t.Fatalf("start must fail after Stop: %s", JSON(st))
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Start did not return after Stop")
	}
	if CurrentStatus().State != StateStopped {
		t.Fatal("must be stopped")
	}
	t.Logf("start returned %s after Stop", time.Since(t0).Round(time.Millisecond))
}

func TestStatusJSONShape(t *testing.T) {
	m := fixture.New(t)
	st := mustStart(t, guardianCfg(m, refreshCred(fixture.RefreshToken), ""))
	var obj map[string]any
	if err := json.Unmarshal([]byte(JSON(st)), &obj); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"ok", "state", "engine", "version", "api", "mode", "listen", "tcp_only", "udp", "upstream", "quota", "pass", "credential_seq", "instance", "capabilities", "credential"} {
		if _, ok := obj[k]; !ok {
			t.Errorf("status lacks %q: %s", k, JSON(st))
		}
	}
}

// TestGuardianWritesNothingToDiskAndLogsNoSecret runs a whole session (start,
// tunnel, renewal, credential swap, stop) with the working directory, HOME,
// XDG and TMPDIR pointed at empty directories, and the upstream log captured
// (the host discards it in production): nothing may be written, and the log
// may not contain any credential or pass.
func TestGuardianWritesNothingToDiskAndLogsNoSecret(t *testing.T) {
	root := t.TempDir()
	dirs := map[string]string{}
	for _, k := range []string{"HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "TMPDIR", "USERPROFILE"} {
		d := filepath.Join(root, k)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(k, d)
		dirs[k] = d
	}
	wd := filepath.Join(root, "cwd")
	_ = os.Mkdir(wd, 0o700)
	old, _ := os.Getwd()
	if err := os.Chdir(wd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	dirs["cwd"] = wd

	var logbuf bytes.Buffer
	bridge.SetLogOutput(&logbuf)
	t.Cleanup(func() { bridge.SetLogOutput(nil) })

	m := fixture.New(t)
	st := mustStart(t, guardianCfg(m, fmt.Sprintf(`{"session_token":%q}`, fixture.SessionToken), ""))
	c, rep := socksConnect(t, st.Listen, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("rep %d", rep)
	}
	echoRoundTrip(t, c, "disk check")
	if r := Refresh([]byte(`{"renew":true}`)); !r.OK {
		t.Fatal(JSON(r))
	}
	if r := Refresh([]byte(`{"credential":` + refreshCred(fixture.RefreshToken2) + `}`)); !r.OK {
		t.Fatal(JSON(r))
	}
	c.Close()
	Stop()
	for name, d := range dirs {
		var found []string
		_ = filepath.Walk(d, func(p string, info os.FileInfo, err error) error {
			if err == nil && p != d {
				found = append(found, p)
			}
			return nil
		})
		if len(found) > 0 {
			t.Errorf("core wrote to %s: %v", name, found)
		}
	}
	log := logbuf.String()
	for _, p := range m.Passes() {
		if strings.Contains(log, p) {
			t.Fatal("upstream log contains a ProxyPass")
		}
	}
	for _, s := range []string{fixture.SessionToken, fixture.SessionRefresh, fixture.RefreshToken2, "fixture-access-", tPass} {
		if strings.Contains(log, s) {
			t.Fatalf("upstream log contains a secret (%q)", s[:8])
		}
	}
	t.Logf("upstream log lines captured: %d", strings.Count(log, "\n"))
}
