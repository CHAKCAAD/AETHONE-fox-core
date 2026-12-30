// SPDX-License-Identifier: GPL-3.0-only

package harness

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/fakemozilla"
	"github.com/CHAKCAAD/AETHONE-fox-core/internal/fixture"
	"github.com/CHAKCAAD/AETHONE-fox-core/internal/host"
	bridge "github.com/armanlife/arman-vpn-client/core/aethonebridge"
)

func TestMain(m *testing.M) {
	// nothing in this binary may reach a real Mozilla host before Install
	bridge.SetControlPlaneTransport(fixture.DenyAll)
	code := m.Run()
	bridge.SetControlPlaneTransport(fixture.DenyAll)
	os.Exit(code)
}

func startFake(t *testing.T) (*fakemozilla.Server, []byte) {
	t.Helper()
	dir := t.TempDir()
	if err := fakemozilla.GenerateCA(dir); err != nil {
		t.Fatal(err)
	}
	rd := func(n string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	s, err := fakemozilla.Start(fakemozilla.Config{CPAddr: "127.0.0.1:0", ProxyAddr: "127.0.0.1:0", CtlAddr: "127.0.0.1:0", CertPEM: rd("leaf.pem"), KeyPEM: rd("leaf.key")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		host.Stop()
		bridge.SetControlPlaneTransport(fixture.DenyAll)
		bridge.SetUpstreamRoots(nil)
		s.Close()
	})
	return s, rd("ca.pem")
}

func pw() string { var b [32]byte; _, _ = rand.Read(b[:]); return hex.EncodeToString(b[:]) }

func socksHTTP(t *testing.T, listen, user, pass, target string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", listen, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = c.Write([]byte{5, 1, 2})
	r := bufio.NewReader(c)
	b := make([]byte, 2)
	if _, err := io.ReadFull(r, b); err != nil || b[1] != 2 {
		t.Fatalf("method: %v %v", b, err)
	}
	_, _ = c.Write(append(append(append([]byte{1, byte(len(user))}, user...), byte(len(pass))), pass...))
	if _, err := io.ReadFull(r, b); err != nil || b[1] != 0 {
		t.Fatalf("auth: %v %v", b, err)
	}
	h, p, _ := net.SplitHostPort(target)
	var port int
	fmt.Sscan(p, &port)
	ip := net.ParseIP(h).To4()
	_, _ = c.Write(append(append([]byte{5, 1, 0, 1}, ip...), byte(port>>8), byte(port)))
	rep := make([]byte, 10)
	if _, err := io.ReadFull(r, rep); err != nil || rep[1] != 0 {
		t.Fatalf("connect reply %v %v", rep, err)
	}
	fmt.Fprintf(c, "GET /harness HTTP/1.1\r\nHost: harness.example\r\n\r\n")
	out, _ := io.ReadAll(r)
	return string(out)
}

// TestHarnessEndToEnd: the real host + guardian engine through the harness
// transport and trust against fakemozilla on loopback sockets: start with a
// mock-signed-in refresh token, FxA rotation, TAKE/ACK, data through the
// SOCKS listener, renew, every control-plane request recorded with the host
// the core meant — and nothing unexpected.
func TestHarnessEndToEnd(t *testing.T) {
	s, ca := startFake(t)
	if err := Install(ca, s.CPAddr()); err != nil {
		t.Fatal(err)
	}
	s.Rotate.Store(true)
	s.AccessTTL.Store(4) // short-lived access tokens: a later renew needs FxA again
	tok := s.SignIn()
	user, pass := "aethone", pw()
	cfg := fmt.Sprintf(`{"listen_host":"127.0.0.1","listen_port":0,"socks_username":%q,"socks_password":%q,"mode":"guardian","guardian":{"credential":{"refresh_token":%q},"endpoint":"https://guardian.harness.invalid","server":%q,"dns":["https://127.0.0.1:9/dns-query"],"credential_ack":true,"start_timeout_ms":30000,"connect_timeout_ms":8000}}`, user, pass, tok, s.ProxyAddr())
	st := host.Start([]byte(cfg))
	if !st.OK || st.State != host.StateRunning {
		t.Fatalf("start: %+v", st)
	}
	if !contains(st.Capabilities, Capability) {
		t.Fatalf("capabilities %v lack %s", st.Capabilities, Capability)
	}
	take := host.TakeCredential()
	if !take.OK || take.RefreshToken == "" || take.RefreshToken == tok {
		t.Fatalf("take after rotating start: ok=%v rotated=%v", take.OK, take.RefreshToken != tok)
	}
	if fakemozilla.Fingerprint(take.RefreshToken) != s.Snapshot().LatestFP {
		t.Fatal("TAKE did not return the newest rotated token")
	}
	a := host.AckCredential([]byte(fmt.Sprintf(`{"instance":%q,"gen":%d}`, take.Instance, take.Gen)))
	if !a.OK || a.Unacked {
		t.Fatalf("ack: %+v", a)
	}
	body := socksHTTP(t, st.Listen, user, pass, "203.0.113.7:80")
	if !strings.Contains(body, "FAKEMOZILLA-OK authority=203.0.113.7:80") {
		t.Fatalf("data plane: %q", body)
	}
	// renew once the access token expired: a second FxA refresh rotates again
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) && s.Snapshot().Rotations < 2 {
		host.Refresh([]byte(`{"renew":true}`))
		time.Sleep(500 * time.Millisecond)
	}
	snap := s.Snapshot()
	if snap.Rotations < 2 {
		t.Fatalf("no second rotation (rotations=%d)", snap.Rotations)
	}
	take2 := host.TakeCredential()
	if fakemozilla.Fingerprint(take2.RefreshToken) != s.Snapshot().LatestFP || take2.Gen <= take.Gen {
		t.Fatalf("second take not newest: gen %d -> %d", take.Gen, take2.Gen)
	}
	hosts := map[string]bool{}
	for _, rec := range snap.Records {
		hosts[rec.OriginalHost+rec.Path] = true
		if rec.ClientID != "" && rec.ClientID != "5882386c6d801776" {
			t.Fatalf("unexpected client_id %q", rec.ClientID)
		}
	}
	if !hosts["api.accounts.firefox.com/v1/oauth/token"] || !hosts["guardian.harness.invalid/api/v1/fpn/token"] {
		j, _ := json.Marshal(snap.Records)
		t.Fatalf("records: %s", j)
	}
	if snap.Unexpected != 0 {
		t.Fatalf("unexpected control-plane requests: %d", snap.Unexpected)
	}
	// M4.5 task 4: the happy path (START, rotation, TAKE/ACK, data, renew)
	// addresses EXACTLY two control-plane endpoints — E1 (FxA OAuth refresh)
	// and E3 (Guardian pass, here at the test endpoint). Anything else (E1b
	// /v1/token, the challenge solver, Guardian status/activate, Remote
	// Settings, device registration) fails the test. Hosts/paths only.
	want := map[string]bool{"api.accounts.firefox.com/v1/oauth/token": true, "guardian.harness.invalid/api/v1/fpn/token": true}
	for hp := range hosts {
		if !want[hp] {
			t.Fatalf("control-plane endpoint outside {E1,E3}: %s", hp)
		}
	}
	for hp := range hosts {
		n := 0
		for _, rec := range snap.Records {
			if rec.OriginalHost+rec.Path == hp {
				n++
			}
		}
		t.Logf("E-ENDPOINT %s x%d", hp, n)
	}
	t.Logf("E-SUMMARY records=%d rotations=%d unexpected=%d", len(snap.Records), snap.Rotations, snap.Unexpected)
	if out := host.JSON(host.CurrentStatus()); strings.Contains(out, "FMOCK-") {
		t.Fatal("status leaks a token")
	}
	host.Stop()
}

func TestInstallFailsClosed(t *testing.T) {
	defer bridge.SetControlPlaneTransport(fixture.DenyAll)
	for _, cp := range []string{"10.0.0.1:443", "api.accounts.firefox.com:443", "127.0.0.1"} {
		if err := Install([]byte("x"), cp); err == nil || Installed.OK {
			t.Fatalf("%s accepted", cp)
		}
	}
	if err := InstallFromBuild("", "127.0.0.1:18443"); err == nil {
		t.Fatal("empty CA accepted")
	}
}

func TestReleaseBuildDoesNotLinkHarness(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	list := func(tags ...string) string {
		args := append([]string{"list", "-deps"}, tags...)
		args = append(args, "github.com/CHAKCAAD/AETHONE-fox-core/cmd/libfoxcore")
		cmd := exec.Command(gobin, args...)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list %v: %v\n%s", tags, err, out)
		}
		return string(out)
	}
	const pkg = "github.com/CHAKCAAD/AETHONE-fox-core/internal/harness"
	if strings.Contains(list(), pkg) {
		t.Fatal("the release build (no tags) links internal/harness")
	}
	if !strings.Contains(list("-tags", "foxharness"), pkg) {
		t.Fatal("the foxharness build does not link internal/harness")
	}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// TestHarnessTwoPhaseSignInExchange (M4.6.1, rev. 2.3 draft): the browser
// sign-in exchange through the real host, the harness transport and real
// loopback HTTPS sockets to fakemozilla. Two-phase: exchange with
// destroy_session:false → TAKE → ACK → FoxEndSession. Records prove the
// exact request set: status ×2 (one unverified), one fxa-credentials grant,
// one session destroy — all addressed to Mozilla's FxA hosts by the core,
// all answered by the fake; nothing unexpected; no secret in any reply.
func TestHarnessTwoPhaseSignInExchange(t *testing.T) {
	s, ca := startFake(t)
	if err := Install(ca, s.CPAddr()); err != nil {
		t.Fatal(err)
	}
	s.SessionUnverified.Store(1)
	session := strings.Repeat("ab", 32) // made-up 64-hex session token
	req := fmt.Sprintf(`{"session_token":%q,"wait_ms":10000,"destroy_session":false,"dns":["https://127.0.0.1:9/dns-query"]}`, session)
	var before int64
	if c := host.CurrentStatus().Credential; c != nil {
		before = c.Gen // earlier tests in this process may have held tokens
	}
	r := host.ExchangeSession([]byte(req))
	js := host.JSON(r)
	if !r.OK || !r.Verified || r.SessionDestroyed || r.Gen != before+1 || !r.Unacked || r.AccountEmail != "mock-user@fakemozilla.invalid" {
		t.Fatalf("exchange: %s", js)
	}
	if strings.Contains(js, session) {
		t.Fatal("exchange reply leaks the session token")
	}
	tk := host.TakeCredential()
	if !tk.OK || tk.Instance != r.Instance || tk.Gen != r.Gen || fakemozilla.Fingerprint(tk.RefreshToken) != s.Snapshot().LatestFP {
		t.Fatalf("take: ok=%v gen=%d", tk.OK, tk.Gen)
	}
	if a := host.AckCredential([]byte(fmt.Sprintf(`{"instance":%q,"gen":%d}`, tk.Instance, tk.Gen))); !a.OK || a.Unacked {
		t.Fatalf("ack: %+v", a)
	}
	e := host.EndSession([]byte(fmt.Sprintf(`{"session_token":%q}`, session)))
	if ej := host.JSON(e); !e.OK || !e.SessionDestroyed || strings.Contains(ej, session) {
		t.Fatalf("end: %s", ej)
	}
	// a second exchange of the ended session: refused by the fake, no grant
	if r2 := host.ExchangeSession([]byte(req)); r2.OK || r2.Detail != host.DetailSessionInvalid {
		t.Fatalf("exchange after end: %s", host.JSON(r2))
	}
	st := s.Snapshot()
	count := map[string]int{}
	for _, rec := range st.Records {
		k := rec.Method + " " + rec.OriginalHost + rec.Path
		if rec.GrantType != "" {
			k += " grant=" + rec.GrantType
		}
		count[k]++
		t.Logf("E-ENDPOINT %s status=%d %s", k, rec.Status, rec.Note)
	}
	want := map[string]int{
		"GET api.accounts.firefox.com/v1/recovery_email/status":              3, // unverified, verified, after-end (401)
		"POST api.accounts.firefox.com/v1/oauth/token grant=fxa-credentials": 1,
		"POST api.accounts.firefox.com/v1/session/destroy":                   1,
	}
	for k, n := range want {
		if count[k] != n {
			t.Errorf("%s: got %d want %d (all: %v)", k, count[k], n, count)
		}
	}
	if len(count) != len(want) || st.Unexpected != 0 || st.SignIns != 1 {
		t.Fatalf("request set: %v unexpected=%d signins=%d", count, st.Unexpected, st.SignIns)
	}
}
