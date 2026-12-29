// SPDX-License-Identifier: GPL-3.0-only
//
// CORE-API-2 §10 (rev. 2.2, session_exchange) against the offline fixture.
// No request leaves the process (TestMain installs fixture.DenyAll; the
// fixture answers the control plane in memory).
package host

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/fixture"
)

func exReq(wait int, extra string) []byte {
	return []byte(fmt.Sprintf(`{"session_token":%q,"wait_ms":%d,"dns":[]%s}`, fixture.SessionToken, wait, extra))
}

func fastPoll(t *testing.T) {
	t.Helper()
	old := exchangePoll
	exchangePoll = 20 * time.Millisecond
	t.Cleanup(func() { exchangePoll = old })
}

func noSecret(t *testing.T, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	for _, s := range []string{fixture.SessionToken, fixture.SessionRefresh, "fixture-access-session"} {
		if strings.Contains(string(b), s) {
			t.Fatalf("reply leaks a secret: %s", b)
		}
	}
}

func TestExchangeCapabilityAdvertised(t *testing.T) {
	freshProcess(t)
	if !contains(CurrentStatus().Capabilities, CapSessionExchange) {
		t.Fatal("session_exchange not advertised")
	}
}

func TestExchangeVerifiedSessionThenTakeAck(t *testing.T) {
	m := fixture.New(t)
	freshProcess(t)
	fastPoll(t)
	r := ExchangeSession(exReq(0, ""))
	noSecret(t, r)
	if !r.OK || !r.Verified || !r.SessionDestroyed || r.Gen != 1 || !r.Unacked || !r.Held || r.Checks != 1 {
		t.Fatalf("exchange: %+v", r)
	}
	if m.SessionExchanges.Load() != 1 || m.SessionDestroyCalls.Load() != 1 {
		t.Fatalf("fixture: exchanges=%d destroys=%d", m.SessionExchanges.Load(), m.SessionDestroyCalls.Load())
	}
	// Unchanged §9 contract: TAKE → (vault) → ACK.
	tk := TakeCredential()
	if !tk.OK || tk.RefreshToken != fixture.SessionRefresh || tk.Gen != 1 || tk.Acked {
		t.Fatalf("take: ok=%v gen=%d acked=%v", tk.OK, tk.Gen, tk.Acked)
	}
	if a := ack(t, tk.Instance, tk.Gen, ""); !a.OK || a.Unacked {
		t.Fatalf("ack: %+v", a)
	}
	// No VPN session was started.
	if st := CurrentStatus(); st.State != StateStopped || st.Listen != "" {
		t.Fatalf("exchange must not start a session: %s", JSON(st))
	}
	// The ended session cannot be exchanged again.
	r2 := ExchangeSession(exReq(0, ""))
	if r2.OK || r2.ErrorCode != EAUTH || r2.Detail != DetailSessionInvalid || r2.Gen != 1 {
		t.Fatalf("second exchange of an ended session: %+v", r2)
	}
}

func TestExchangeWaitsForConfirmation(t *testing.T) {
	m := fixture.New(t)
	freshProcess(t)
	fastPoll(t)
	m.SessionUnverifiedChecks.Store(3)
	r := ExchangeSession(exReq(5000, ""))
	if !r.OK || r.Checks != 4 || m.SessionExchanges.Load() != 1 {
		t.Fatalf("exchange after 3 unconfirmed checks: %+v exchanges=%d", r, m.SessionExchanges.Load())
	}
}

func TestExchangeUnconfirmedWithinWaitIsRetryable(t *testing.T) {
	m := fixture.New(t)
	freshProcess(t)
	fastPoll(t)
	m.SessionUnverifiedChecks.Store(1000)
	r := ExchangeSession(exReq(0, "")) // check once
	if r.OK || r.ErrorCode != EAUTH || r.Detail != DetailSessionUnverified || r.Held || r.Checks != 1 {
		t.Fatalf("unconfirmed check-once: %+v", r)
	}
	if m.SessionExchanges.Load() != 0 || m.SessionDestroyCalls.Load() != 0 {
		t.Fatal("an unconfirmed session must be neither exchanged nor destroyed")
	}
	r = ExchangeSession(exReq(100, ""))
	if r.OK || r.Detail != DetailSessionUnverified || r.Checks < 2 {
		t.Fatalf("unconfirmed with wait: %+v", r)
	}
	// The person enters the code; the app asks again: success.
	m.SessionUnverifiedChecks.Store(0)
	if r = ExchangeSession(exReq(0, "")); !r.OK || r.Gen != 1 {
		t.Fatalf("after confirmation: %+v", r)
	}
}

func TestExchangeRetriesGrantLag(t *testing.T) {
	m := fixture.New(t)
	freshProcess(t)
	fastPoll(t)
	m.GrantUnverifiedLag.Store(2)
	if r := ExchangeSession(exReq(0, "")); !r.OK || r.Gen != 1 {
		t.Fatalf("grant lag: %+v", r)
	}
	m2 := fixture.New(t)
	freshProcess(t)
	m2.GrantUnverifiedLag.Store(100)
	r := ExchangeSession(exReq(0, ""))
	if r.OK || r.Detail != DetailSessionUnverified || !r.Verified || r.Held || m2.SessionDestroyCalls.Load() != 0 {
		t.Fatalf("grant never confirmed: %+v", r)
	}
}

func TestExchangeInvalidSession(t *testing.T) {
	m := fixture.New(t)
	freshProcess(t)
	m.SessionInvalid.Store(true)
	r := ExchangeSession(exReq(5000, ""))
	if r.OK || r.ErrorCode != EAUTH || r.Detail != DetailSessionInvalid || r.Checks != 1 || r.Held {
		t.Fatalf("invalid session must fail at once: %+v", r)
	}
	noSecret(t, r)
}

func TestExchangeKeepSessionOption(t *testing.T) {
	m := fixture.New(t)
	freshProcess(t)
	r := ExchangeSession(exReq(0, `,"destroy_session":false`))
	if !r.OK || r.SessionDestroyed || m.SessionDestroyCalls.Load() != 0 {
		t.Fatalf("destroy_session:false: %+v", r)
	}
}

func TestExchangeConfigValidation(t *testing.T) {
	freshProcess(t)
	for _, raw := range []string{
		`{"session_token":"ABCDEF"}`,
		`{"session_token":"` + strings.ToUpper(fixture.SessionToken) + `"}`,
		`{"session_token":"` + fixture.SessionToken + `","wait_ms":900001}`,
		`{"session_token":"` + fixture.SessionToken + `","wait_ms":-1}`,
		`{"session_token":"` + fixture.SessionToken + `","refresh_token":"x"}`,
		`{"session_token":"` + fixture.SessionToken + `","dns":["ftp://x"]}`,
		`not json`,
	} {
		r := ExchangeSession([]byte(raw))
		if r.OK || r.ErrorCode != ECONFIG {
			t.Fatalf("%s: %+v", raw, r)
		}
		noSecret(t, r)
	}
}

func TestExchangeRefusedWhileRunningAndStartRefusedWhileExchanging(t *testing.T) {
	m := fixture.New(t)
	freshProcess(t)
	fastPoll(t)
	pass := gatePassword(t)
	mustStart(t, gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))
	if r := ExchangeSession(exReq(0, "")); r.OK || r.ErrorCode != ESTATE || r.Detail != DetailBusy {
		t.Fatalf("exchange while running: %+v", r)
	}
	Stop()

	m.SessionUnverifiedChecks.Store(1 << 20)
	var wg sync.WaitGroup
	var r ExchangeReply
	wg.Add(1)
	go func() { defer wg.Done(); r = ExchangeSession(exReq(60000, "")) }()
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return exchanging })
	if st := Start([]byte(gateCfg(m, 0, pass, refreshCred(fixture.RefreshToken), ""))); st.OK || st.ErrorCode != ESTATE {
		t.Fatalf("start while exchanging: %s", JSON(st))
	}
	if r2 := ExchangeSession(exReq(0, "")); r2.OK || r2.Detail != DetailBusy {
		t.Fatalf("second exchange: %+v", r2)
	}
	t0 := time.Now()
	Stop() // cancels the exchange
	wg.Wait()
	if r.OK || r.ErrorCode != ESTATE || r.Detail != DetailCancelled || time.Since(t0) > 2*time.Second {
		t.Fatalf("stop must cancel the exchange promptly: %+v after %v", r, time.Since(t0))
	}
	if m.SessionExchanges.Load() != 0 {
		t.Fatal("a cancelled exchange must not reach the grant")
	}
}

func TestExchangeTokenRedactedInErrors(t *testing.T) {
	m := fixture.New(t)
	freshProcess(t)
	m.OAuthStatus.Store(500)
	r := ExchangeSession(exReq(0, ""))
	if r.OK || r.ErrorCode != EUPSTREAM {
		t.Fatalf("5xx grant: %+v", r)
	}
	noSecret(t, r)
	noSecret(t, CurrentStatus())
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}
