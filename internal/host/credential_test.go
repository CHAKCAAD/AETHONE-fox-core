// SPDX-License-Identifier: GPL-3.0-only
//
// M4.2 durable credential contract (docs/CORE-API-2.md §9): TAKE/ACK,
// (instance, gen), Stop/failed Start keep unacked tokens, stale engine
// callbacks, rotation deferral, process restart, plus the small validation
// fixes of M4.2. Offline only: internal/fixture answers every control-plane
// request; TestMain installs a deny-all control-plane transport first so no
// code path in this test binary can reach a real Mozilla host.
package host

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/fixture"
	bridge "github.com/armanlife/arman-vpn-client/core/aethonebridge"
)

func TestMain(m *testing.M) {
	bridge.SetControlPlaneTransport(fixture.DenyAll)
	os.Exit(m.Run())
}

func ack(t *testing.T, instance string, gen int64, extra string) AckReply {
	t.Helper()
	return AckCredential([]byte(fmt.Sprintf(`{"instance":%q,"gen":%d%s}`, instance, gen, extra)))
}

func TestCredentialCapabilityAndInstance(t *testing.T) {
	freshProcess(t)
	a, b := CurrentStatus(), CurrentStatus()
	if a.Instance == "" || a.Instance != b.Instance || len(a.Instance) != 16 {
		t.Fatalf("instance must be 16 hex chars and stable within a process: %q %q", a.Instance, b.Instance)
	}
	for _, c := range a.Instance {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("instance not lowercase hex: %q", a.Instance)
		}
	}
	// rev. 2.2 adds session_exchange after credential_ack, rev. 2.3 draft
	// session_end after it (order is part of the contract).
	if len(a.Capabilities) != 3 || a.Capabilities[0] != CapCredentialAck || a.Capabilities[1] != CapSessionExchange || a.Capabilities[2] != CapSessionEnd {
		t.Fatalf("capabilities: %v", a.Capabilities)
	}
	if a.Credential == nil || a.Credential.Held || a.Credential.Gen != 0 || a.CredentialSeq != 0 {
		t.Fatalf("fresh process credential: %s", JSON(a))
	}
	old := a.Instance
	simulateProcessRestart()
	if CurrentStatus().Instance == old {
		t.Fatal("a new process must draw a new instance")
	}
	if cr := TakeCredential(); cr.OK || cr.ErrorCode != ESTATE || cr.Instance == "" {
		t.Fatalf("take with nothing held: %+v", cr)
	}
}

func TestAckValidationAndSemantics(t *testing.T) {
	freshProcess(t)
	m := fixture.New(t)
	m.RotateRefresh.Store(true)
	pass := gatePassword(t)
	st := mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), "")) // gen 1 (rotation)
	inst := st.Instance
	if r := Refresh([]byte(`{"credential":` + refreshCred(fixture.RefreshToken2) + `}`)); !r.OK || r.Credential.Gen != 2 {
		t.Fatalf("refresh: %s", JSON(r))
	}
	// Malformed.
	for _, bad := range []string{``, `{}`, `{"instance":"x"}`, `{"gen":1}`, `{"instance":"x","gen":"1"}`, `{"instance":"x","gen":1,"bogus":1}`, `[]`} {
		if a := AckCredential([]byte(bad)); a.OK || a.ErrorCode != ECONFIG {
			t.Errorf("ack %q: %+v", bad, a)
		}
	}
	// Wrong instance / unknown gen.
	if a := ack(t, "0123456789abcdef", 2, ""); a.OK || a.Detail != DetailInstanceMismatch || a.AckedGen != 0 {
		t.Errorf("wrong instance: %+v", a)
	}
	for _, g := range []int64{0, -1, 3, 99} {
		if a := ack(t, inst, g, ""); a.OK || a.ErrorCode != ESTATE || a.Detail != DetailGenUnknown {
			t.Errorf("gen %d: %+v", g, a)
		}
	}
	// Older gen: recorded, newest stays unacked.
	if a := ack(t, inst, 1, ""); !a.OK || a.AckedGen != 1 || !a.Unacked || a.Gen != 2 {
		t.Errorf("ack older gen: %+v", a)
	}
	if s := CurrentStatus(); !s.Credential.Unacked || s.Credential.AckedGen != 1 {
		t.Errorf("status after older ack: %s", JSON(s))
	}
	if cr := TakeCredential(); cr.Acked || cr.Gen != 2 {
		t.Errorf("take must still be unacked: %+v", cr.Gen)
	}
	// drop needs the newest gen.
	if a := ack(t, inst, 1, `,"drop":true`); a.OK || a.Detail != DetailGenNotNewest || !a.Held {
		t.Errorf("drop with older gen: %+v", a)
	}
	// Newest gen.
	if a := ack(t, inst, 2, ""); !a.OK || a.AckedGen != 2 || a.Unacked {
		t.Errorf("ack newest: %+v", a)
	}
	if cr := TakeCredential(); !cr.Acked || !cr.OK {
		t.Errorf("take after ack: acked=%v", cr.Acked)
	}
	// Idempotent / late duplicate.
	if a := ack(t, inst, 2, ""); !a.OK || a.AckedGen != 2 {
		t.Errorf("repeat ack: %+v", a)
	}
	if a := ack(t, inst, 1, ""); !a.OK || a.AckedGen != 2 {
		t.Errorf("late ack of an older gen must not lower acked_gen: %+v", a)
	}
	// Ack replies never carry a secret.
	a := ack(t, inst, 2, "")
	assertNoSecrets(t, JSON(a), pass, fixture.RefreshToken, fixture.RefreshToken2, m.Rotated()[0], m.Rotated()[1])
	// The session keeps running after a drop; TAKE then has nothing.
	if a := ack(t, inst, 2, `,"drop":true`); !a.OK || a.Held {
		t.Errorf("drop: %+v", a)
	}
	if s := CurrentStatus(); s.State != StateRunning || s.Credential.Held || s.Credential.Gen != 2 {
		t.Errorf("after drop: %s", JSON(s))
	}
}

func TestStopKeepsUnackedTokenAndSameTokenStartDoesNotBump(t *testing.T) {
	freshProcess(t)
	m := fixture.New(t)
	pass := gatePassword(t)
	// No rotation: the app's own token becomes newest after a successful
	// Start, acked by construction.
	st := mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	if st.Credential.Gen != 1 || st.Credential.Unacked || st.Credential.AckedGen != 1 {
		t.Fatalf("own start token: %s", JSON(st))
	}
	Stop()
	// Same token again: no new generation (M4.1 bumped on every Start).
	st = mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	if st.Credential.Gen != 1 || st.CredentialSeq != 1 {
		t.Fatalf("same-token Start must not bump gen: %s", JSON(st))
	}
	// Now FxA rotates on the next refresh: force one via a short access token.
	m.RotateRefresh.Store(true)
	m.AccessTTL.Store(30) // < the engine's 2 min refresh lead: every pass fetch refreshes
	Stop()
	st = mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	rot := m.Rotated()
	if len(rot) != 1 || st.Credential.Gen != 2 || !st.Credential.Unacked {
		t.Fatalf("rotation at start: %d %s", len(rot), JSON(st))
	}
	sp := Stop()
	if !sp.Credential.Held || !sp.Credential.Unacked || sp.Credential.Gen != 2 {
		t.Fatalf("Stop must keep the unacked rotation: %s", JSON(sp))
	}
	// Repeated Stop does not drop it either.
	Stop()
	cr := TakeCredential()
	if !cr.OK || cr.RefreshToken != rot[0] || cr.Gen != 2 || cr.Acked {
		t.Fatalf("take after stop: gen %d rotated=%v", cr.Gen, cr.RefreshToken == rot[0])
	}
	if a := ack(t, cr.Instance, cr.Gen, ""); !a.OK || a.Unacked {
		t.Fatalf("ack: %+v", a)
	}
	// After ACK the token is still held (last acknowledged one).
	if s := CurrentStatus(); !s.Credential.Held || s.Credential.Unacked {
		t.Fatalf("acked token must stay held: %s", JSON(s))
	}
}

func TestFailedStartKeepsRotationButNotStartToken(t *testing.T) {
	freshProcess(t)
	m := fixture.New(t)
	m.RotateRefresh.Store(true)
	m.RevokeOnRotate.Store(true)
	m.GuardianStatus.Store(500) // FxA rotates, then Guardian fails
	pass := gatePassword(t)
	st := Start([]byte(gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), "")))
	if st.OK || st.ErrorCode != EUPSTREAM {
		Stop()
		t.Fatalf("want E_UPSTREAM: %s", JSON(st))
	}
	rot := m.Rotated()
	if len(rot) == 0 {
		t.Fatal("fixture should have rotated")
	}
	// FxA revoked the start token: the rotated one is the only valid token
	// and must survive the failed Start.
	cr := TakeCredential()
	if !cr.OK || cr.RefreshToken != rot[len(rot)-1] || cr.Acked {
		t.Fatalf("failed Start must keep FxA's rotation unacked: ok=%v acked=%v", cr.OK, cr.Acked)
	}
	if cr.RefreshToken == fixture.RefreshToken {
		t.Fatal("the start token itself must never become newest on a failed Start")
	}
	assertNoSecrets(t, JSON(st), pass, cr.RefreshToken)
	// Restart with it works.
	m.GuardianStatus.Store(0)
	mustStart(t, gateCfg(m, 0, pass, refreshCred(cr.RefreshToken), ""))
	Stop()

	// A failed Start without any FxA output leaves held state untouched.
	m.RotateRefresh.Store(false)
	before := TakeCredential()
	s := Start([]byte(gateCfg(m, 0, pass, refreshCred("fixture-unknown-refresh-token-0042"), "")))
	if s.OK || s.ErrorCode != EAUTH {
		Stop()
		t.Fatalf("unknown token: %s", JSON(s))
	}
	if after := TakeCredential(); after.Gen != before.Gen || after.RefreshToken != before.RefreshToken {
		t.Fatalf("failed Start changed the held token: gen %d -> %d", before.Gen, after.Gen)
	}
}

func TestLateCredentialAfterStopIsIgnored(t *testing.T) {
	freshProcess(t)
	m := fixture.New(t)
	pass := gatePassword(t)

	// (a) Running session: a credential its engine reports after Stop is
	// dropped (callback bound to the session; the bridge notifier is closed).
	st := mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	mu.Lock()
	attempt := cur.attempt
	mu.Unlock()
	late := onEngineCredential(attempt)
	gate := refreshGate(attempt, false)
	if err := gate(fixture.RefreshToken); err != nil {
		t.Fatalf("gate of the live session: %v", err)
	}
	Stop()
	late(bridge.Credential{RefreshToken: "fixture-late-refresh-token-0001"})
	if cr := TakeCredential(); cr.RefreshToken != fixture.RefreshToken || cr.Gen != st.Credential.Gen {
		t.Fatalf("late callback after Stop was retained: gen %d -> %d", st.Credential.Gen, cr.Gen)
	}
	if err := gate(fixture.RefreshToken); err == nil {
		t.Fatal("a stopped session's engine must not be allowed to refresh (rotate) any more")
	}

	// (b) FxA answers (with a rotation) only after Stop cancelled the Start.
	m.RotateRefresh.Store(true)
	m.OAuthDelay.Store(1500)
	before := TakeCredential()
	done := make(chan Status, 1)
	go func() { done <- Start([]byte(gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken2), ""))) }()
	deadline := time.Now().Add(5 * time.Second)
	for m.OAuthCalls.Load() == 0 || CurrentStatus().State != StateStarting {
		if time.Now().After(deadline) {
			t.Fatal("refresh never started")
		}
		time.Sleep(5 * time.Millisecond)
	}
	Stop()
	var s Status
	select {
	case s = <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("Start did not return")
	}
	// Let the late FxA answer land, wherever it goes.
	time.Sleep(2 * time.Second)
	if s.OK {
		t.Fatalf("Start must fail after Stop: %s", JSON(s))
	}
	if after := TakeCredential(); after.Gen != before.Gen || after.RefreshToken != before.RefreshToken {
		t.Fatalf("credential from a cancelled Start was retained: gen %d -> %d (rotations %d)", before.Gen, after.Gen, len(m.Rotated()))
	}
	t.Logf("cancelled Start: %s; FxA rotations issued: %d (residual risk R2 when >0)", s.ErrorCode, len(m.Rotated()))
	m.OAuthDelay.Store(0)
}

func TestRotationDeferredUntilAck(t *testing.T) {
	freshProcess(t)
	m := fixture.New(t)
	m.RotateRefresh.Store(true)
	m.AccessTTL.Store(30) // every pass fetch needs a fresh access token
	pass := gatePassword(t)
	st := mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), `,"credential_ack":true`))
	if len(m.Rotated()) != 1 || !st.Credential.Unacked || st.Credential.Gen != 1 {
		t.Fatalf("start spends the app's own (acked) token, FxA rotates: %s", JSON(st))
	}
	c, rep := gateTunnel(t, st.Listen, pass, fixture.EchoHost, 443)
	if rep != 0 {
		t.Fatalf("rep %#x", rep)
	}
	defer c.Close()

	// The next renewal would spend the unacked rotation: deferred, FxA not asked.
	oauth := m.OAuthCalls.Load()
	r := Refresh([]byte(`{"renew":true}`))
	if r.OK || r.ErrorCode != ESTATE || r.LastError == nil || r.LastError.Detail != bridge.DetailCredentialUnacked {
		t.Fatalf("renew with an unacked token must be deferred: %s", JSON(r))
	}
	if m.OAuthCalls.Load() != oauth || len(m.Rotated()) != 1 {
		t.Fatalf("a deferred refresh must not reach FxA (calls %d -> %d)", oauth, m.OAuthCalls.Load())
	}
	if s := CurrentStatus(); !s.Credential.RotationDeferred || s.State != StateRunning {
		t.Fatalf("status must show the deferral and keep running: %s", JSON(s))
	}
	echoRoundTrip(t, c, "tunnel kept while deferred")

	// App takes, persists, ACKs; the renewal goes through and rotates once.
	cr := TakeCredential()
	if a := ack(t, cr.Instance, cr.Gen, ""); !a.OK {
		t.Fatalf("ack: %+v", a)
	}
	if s := CurrentStatus(); s.Credential.RotationDeferred {
		t.Fatalf("ACK must clear rotation_deferred: %s", JSON(s))
	}
	r = Refresh([]byte(`{"renew":true}`))
	if !r.OK || r.LastError != nil {
		t.Fatalf("renew after ack: %s", JSON(r))
	}
	if len(m.Rotated()) != 2 || r.Credential.Gen != 2 || !r.Credential.Unacked || r.Credential.AckedGen != 1 {
		t.Fatalf("one rotation after ack: rotations %d %s", len(m.Rotated()), JSON(r))
	}
	// And it is deferred again until gen 2 is acked: at most one FxA
	// output is ever outstanding.
	if r := Refresh([]byte(`{"renew":true}`)); r.OK || r.LastError == nil || r.LastError.Detail != bridge.DetailCredentialUnacked {
		t.Fatalf("second renew before ack must be deferred: %s", JSON(r))
	}
	if len(m.Rotated()) != 2 {
		t.Fatal("no rotation while gen 2 is unacked")
	}
	echoRoundTrip(t, c, "tunnel still fine")
}

func TestRotationNotDeferredWithoutOptIn(t *testing.T) {
	freshProcess(t)
	m := fixture.New(t)
	m.RotateRefresh.Store(true)
	m.AccessTTL.Store(30)
	pass := gatePassword(t)
	mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	for i := 0; i < 2; i++ {
		if r := Refresh([]byte(`{"renew":true}`)); !r.OK {
			t.Fatalf("renew %d (2.0 behaviour, no credential_ack): %s", i, JSON(r))
		}
	}
	if n := len(m.Rotated()); n != 3 || CurrentStatus().Credential.Gen != 3 {
		t.Fatalf("without credential_ack every refresh may rotate: %d rotations, %s", n, JSON(CurrentStatus()))
	}
}

func TestCredentialAckConfigField(t *testing.T) {
	m := fixture.New(t)
	for _, bad := range []string{`,"credential_ack":"yes"`, `,"credential_ack":1`} {
		if st := Start([]byte(gateCfg(m, 0, gatePassword(t), refreshCred(fixture.RefreshToken), bad))); st.OK || st.ErrorCode != ECONFIG {
			Stop()
			t.Errorf("%s: %s", bad, JSON(st))
		}
	}
}

func TestCountryValidation(t *testing.T) {
	m := fixture.New(t)
	for _, bad := range []string{"1!", "D1", "de ", " d", "d", "DEU", "ü", "é"} {
		st := Start([]byte(gateCfg(m, 0, gatePassword(t), refreshCred(fixture.RefreshToken), fmt.Sprintf(`,"country":%q`, bad))))
		if st.OK || st.ErrorCode != ECONFIG {
			Stop()
			t.Errorf("country %q must be E_CONFIG: %s", bad, JSON(st))
		}
	}
	for _, good := range []string{"de", "DE", "Us"} {
		cfg := gateCfg(m, 0, gatePassword(t), refreshCred(fixture.RefreshToken), fmt.Sprintf(`,"country":%q`, good))
		if _, err := parse([]byte(cfg)); err != nil {
			t.Errorf("country %q: %v", good, err)
		}
	}
}

func TestRedactKeepsUTF8Valid(t *testing.T) {
	for _, s := range []string{strings.Repeat("é", 200), "x" + strings.Repeat("€", 150), strings.Repeat("a", 299) + "€€"} {
		out := redact(s)
		if !utf8.ValidString(out) {
			t.Errorf("redact split a UTF-8 sequence: %q", out[len(out)-8:])
		}
		if len(out) > 300+len("…") {
			t.Errorf("redact too long: %d", len(out))
		}
	}
}
