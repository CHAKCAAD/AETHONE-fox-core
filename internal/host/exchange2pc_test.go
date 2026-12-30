// SPDX-License-Identifier: GPL-3.0-only
//
// CORE-API-2 rev. 2.3 draft (M4.6.1, capability "session_end", local branch
// only): FxA-reported account email, idempotent exchange per session token,
// and the two-phase sign-in (exchange with destroy_session:false → TAKE →
// vault → ACK → FoxEndSession). Offline fixture only (TestMain: DenyAll).
package host

import (
	"fmt"
	"sync"
	"testing"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/fixture"
)

const keepSession = `,"destroy_session":false`

func endReq(tok string) []byte { return []byte(fmt.Sprintf(`{"session_token":%q}`, tok)) }

func TestSessionEndCapabilityAdvertised(t *testing.T) {
	freshProcess(t)
	if !contains(CurrentStatus().Capabilities, CapSessionEnd) {
		t.Fatal("session_end not advertised")
	}
}

func TestExchangeReportsFxAAccountEmail(t *testing.T) {
	fixture.New(t)
	freshProcess(t)
	r := ExchangeSession(exReq(0, keepSession))
	noSecret(t, r)
	if !r.OK || r.AccountEmail != "fixture@example.invalid" {
		t.Fatalf("account_email must be the one FxA's status reply names: %+v", r)
	}
}

func TestExchangeIsIdempotentPerSession(t *testing.T) {
	m := fixture.New(t)
	freshProcess(t)
	r1 := ExchangeSession(exReq(0, keepSession))
	checks := m.SessionStatusCalls.Load()
	r2 := ExchangeSession(exReq(0, keepSession))
	noSecret(t, r2)
	if !r1.OK || !r2.OK || !r2.AlreadyExchanged || r2.Gen != r1.Gen || r2.Instance != r1.Instance || r2.AccountEmail != r1.AccountEmail {
		t.Fatalf("repeat: r1=%+v r2=%+v", r1, r2)
	}
	if m.SessionExchanges.Load() != 1 || m.SessionStatusCalls.Load() != checks {
		t.Fatalf("a repeated exchange must not reach FxA: grants=%d status=%d->%d", m.SessionExchanges.Load(), checks, m.SessionStatusCalls.Load())
	}
}

func TestTwoPhaseSignInEndsSessionAfterAck(t *testing.T) {
	m := fixture.New(t)
	freshProcess(t)
	r := ExchangeSession(exReq(0, keepSession))
	if !r.OK || r.SessionDestroyed || m.SessionDestroyCalls.Load() != 0 {
		t.Fatalf("phase 1 must keep the session: %+v", r)
	}
	tk := TakeCredential()
	if !tk.OK || tk.Gen != r.Gen || tk.Instance != r.Instance {
		t.Fatalf("take must name the exchange's (instance, gen): %+v", tk.Gen)
	}
	if a := ack(t, tk.Instance, tk.Gen, ""); !a.OK {
		t.Fatalf("ack: %+v", a)
	}
	e := EndSession(endReq(fixture.SessionToken))
	noSecret(t, e)
	if !e.OK || !e.SessionDestroyed || m.SessionDestroyCalls.Load() != 1 {
		t.Fatalf("phase 2: %+v", e)
	}
	// The ended session is gone at FxA: no idempotent shortcut any more.
	if r2 := ExchangeSession(exReq(0, keepSession)); r2.OK || r2.Detail != DetailSessionInvalid {
		t.Fatalf("exchange after end: %+v", r2)
	}
	// The held, acked refresh token is untouched by the end.
	if st := CurrentStatus(); st.Credential == nil || !st.Credential.Held || st.Credential.Unacked {
		t.Fatalf("credential after end: %s", JSON(st))
	}
}

// The M4.5/M4.6 crash window, sign-in variant: :fox dies after the grant and
// before the app's ACK. Rev. 2.2 (destroy at once) loses the sign-in; the
// two-phase flow re-exchanges the still-live session in the new process.
func TestTwoPhaseSurvivesProcessDeathBeforeAck(t *testing.T) {
	m := fixture.New(t)
	freshProcess(t)
	r := ExchangeSession(exReq(0, keepSession))
	if !r.OK {
		t.Fatalf("exchange: %+v", r)
	}
	simulateProcessRestart() // :fox killed before TAKE/ACK
	if tk := TakeCredential(); tk.OK || tk.ErrorCode != ESTATE {
		t.Fatalf("new process must hold nothing: ok=%v", tk.OK)
	}
	r2 := ExchangeSession(exReq(0, keepSession))
	if !r2.OK || r2.AlreadyExchanged || r2.Instance == r.Instance || r2.Gen != 1 {
		t.Fatalf("re-exchange in the new process: %+v", r2)
	}
	tk := TakeCredential()
	if !tk.OK || ack(t, tk.Instance, tk.Gen, "").OK != true {
		t.Fatal("take/ack after re-exchange")
	}
	if e := EndSession(endReq(fixture.SessionToken)); !e.OK {
		t.Fatalf("end: %+v", e)
	}
	if m.SessionExchanges.Load() != 2 || m.SessionDestroyCalls.Load() != 1 {
		t.Fatalf("grants=%d destroys=%d", m.SessionExchanges.Load(), m.SessionDestroyCalls.Load())
	}
}

// Contrast (documents the rev. 2.2 window): with the default destroy, the
// same death costs the person a new sign-in.
func TestRev22DestroyAtOnceLosesSignInOnProcessDeath(t *testing.T) {
	fixture.New(t)
	freshProcess(t)
	if r := ExchangeSession(exReq(0, "")); !r.OK || !r.SessionDestroyed {
		t.Fatalf("exchange: %+v", r)
	}
	simulateProcessRestart()
	if r2 := ExchangeSession(exReq(0, "")); r2.OK || r2.Detail != DetailSessionInvalid {
		t.Fatalf("rev 2.2 after death: %+v", r2)
	}
}

func TestEndSessionValidationBusyAndRedaction(t *testing.T) {
	m := fixture.New(t)
	freshProcess(t)
	fastPoll(t)
	for _, raw := range []string{`{"session_token":"ABC"}`, `{}`, `not json`, `{"session_token":"` + fixture.SessionToken + `","x":1}`} {
		if e := EndSession([]byte(raw)); e.OK || e.ErrorCode != ECONFIG {
			t.Fatalf("%s: %+v", raw, e)
		}
	}
	// busy while an exchange waits
	m.SessionUnverifiedChecks.Store(1 << 20)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); ExchangeSession(exReq(60000, keepSession)) }()
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return exchanging })
	if e := EndSession(endReq(fixture.SessionToken)); e.OK || e.ErrorCode != ESTATE || e.Detail != DetailBusy {
		t.Fatalf("end while exchanging: %+v", e)
	}
	Stop()
	wg.Wait()
	// FxA refuses: reported, token redacted
	m.SessionInvalid.Store(true)
	e := EndSession(endReq(fixture.SessionToken))
	noSecret(t, e)
	if e.OK || e.ErrorCode != EAUTH {
		t.Fatalf("end of an invalid session: %+v", e)
	}
}
