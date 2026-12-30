// SPDX-License-Identifier: GPL-3.0-only
//
// Session exchange (docs/CORE-API-2.md §10, revision 2.2, capability
// "session_exchange"; AETHONE M4.6).
//
// AETHONE's browser sign-in hands the core an FxA session token captured
// from Mozilla's sign-in page. Revision 2.0 could only consume it inside
// FoxStart (guardian.credential.session_token), which ties the sign-in to a
// VPN start, exchanges at once (failing while the sign-in still waits for an
// email/authenticator code) and leaves the session alive at FxA.
//
// ExchangeSession decouples it: no listener, no engine, no VPN. It waits
// (bounded) until FxA reports the session confirmed, exchanges it once for
// an OAuth refresh token, makes that token the core's newest credential
// (unacked: the app TAKEs, commits to its vault and ACKs exactly as in §9),
// then ends the session at FxA. The TAKE/ACK contract is unchanged.
//
// Independent AETHONE design (clean-room with respect to the Arman app's
// Dart/Go sign-in flow, which was studied for behaviour only); it calls
// only functions the vendored engine already exports via aethonebridge.
package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	bridge "github.com/armanlife/arman-vpn-client/core/aethonebridge"
)

// CapSessionExchange is the capability string of CORE-API-2 §10.
const CapSessionExchange = "session_exchange"

// CapSessionEnd (rev. 2.3 draft, M4.6.1, local branch only — NOT released):
// FoxExchangeSession reports `account_email` and is idempotent per session
// token, and FoxEndSession ends the session as a separate step, so the app
// can keep the session alive until its vault commit + ACK (two-phase
// sign-in: a :fox death before the ACK no longer costs a new sign-in).
const CapSessionEnd = "session_end"

func init() { Capabilities = append(Capabilities, CapSessionExchange, CapSessionEnd) }

// Exchange details (CORE-API-2 §10.5).
const (
	DetailSessionUnverified = "session_unverified" // not confirmed within wait_ms: ask again later
	DetailSessionInvalid    = "session_invalid"    // FxA refused the session (ended, superseded, wrong)
	DetailCancelled         = "cancelled"          // FoxStop (or process shutdown) cancelled it
	DetailBusy              = "busy"               // a Start, a session or another exchange is in progress
)

const (
	maxExchangeWait   = 15 * time.Minute
	exchangeRetryMax  = 5 // fxa-credentials grant answered "unverified" right after the status said verified
	exchangeEndBudget = 10 * time.Second
)

// Seams replaced by tests.
var (
	exchangePoll      = 3 * time.Second
	sessionConfirmed  = bridge.SessionConfirmedAccount
	exchangeSession   = bridge.ExchangeSession
	endSession        = bridge.EndSession
	configureControlP = bridge.ConfigureControlPlane
)

var sessionTokenRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ExchangeRequest is FoxExchangeSession's input. Unknown fields → E_CONFIG.
type ExchangeRequest struct {
	SessionToken      string   `json:"session_token"`
	WaitMS            int      `json:"wait_ms,omitempty"`         // 0 = check once; ≤ 900000
	DestroySession    *bool    `json:"destroy_session,omitempty"` // default true
	DNS               []string `json:"dns,omitempty"`             // as guardian.dns
	DNSSystemFallback bool     `json:"dns_system_fallback,omitempty"`
}

// ExchangeReply never contains a secret.
type ExchangeReply struct {
	OK               bool   `json:"ok"`
	Error            string `json:"error,omitempty"`
	ErrorCode        string `json:"error_code,omitempty"`
	Detail           string `json:"detail,omitempty"`
	Instance         string `json:"instance"`
	Gen              int64  `json:"gen"`
	AckedGen         int64  `json:"acked_gen"`
	Unacked          bool   `json:"unacked"`
	Held             bool   `json:"held"`
	Verified         bool   `json:"verified"`
	SessionDestroyed bool   `json:"session_destroyed"`
	Checks           int    `json:"checks"`
	// rev. 2.3 draft: the email FxA itself reported for the session's
	// account (not the page's claim). Personal data, not a secret.
	AccountEmail string `json:"account_email,omitempty"`
	// rev. 2.3 draft: this instance already exchanged this session; no
	// request was sent, the reply names the gen it produced then.
	AlreadyExchanged bool `json:"already_exchanged,omitempty"`
}

func sessionFP(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

var (
	exchanging     bool
	exchangeCancel context.CancelFunc
)

func exchangeReply(code, detail string, err error, verified, destroyed bool, checks int, secrets []string) ExchangeReply {
	credMu.Lock()
	i := credInfoLocked()
	r := ExchangeReply{OK: err == nil, Instance: cs.instance, Gen: cs.gen, AckedGen: cs.ackedGen,
		Unacked: i.Unacked, Held: i.Held, Verified: verified, SessionDestroyed: destroyed, Checks: checks}
	sec := append(append([]string(nil), cs.secrets...), secrets...)
	credMu.Unlock()
	if err != nil {
		r.ErrorCode, r.Detail, r.Error = code, detail, redact(err.Error(), sec...)
	}
	return r
}

// classifyExchange maps an FxA/transport failure of the status or grant call.
func classifyExchange(err error) (code, detail string) {
	switch n := bridge.FxAErrno(err); {
	case n == bridge.ErrnoUnverifiedAccount || n == bridge.ErrnoUnverifiedSession:
		return EAUTH, DetailSessionUnverified
	case n != 0 && bridge.FxAHTTPStatus(err) >= 400 && bridge.FxAHTTPStatus(err) < 500 && bridge.FxAHTTPStatus(err) != 429:
		// Any other FxA client error on a session-authenticated call: the
		// session is not usable (110 invalid token, ...). Never retried.
		// 5xx and 429 are transient and fall through to the engine's classes.
		return EAUTH, DetailSessionInvalid
	}
	code = bridge.Classify(err)
	if code == EAUTH {
		detail = DetailSessionInvalid
	}
	return code, detail
}

// ExchangeSession runs the decoupled sign-in exchange (CORE-API-2 §10). It
// blocks for at most wait_ms (+ one grant). Refused while a Start, a
// session or another exchange is in progress; FoxStop cancels it.
func ExchangeSession(raw []byte) ExchangeReply {
	var req ExchangeRequest
	if err := decodeStrict(raw, &req); err != nil {
		return exchangeReply(ECONFIG, "", fmt.Errorf("exchange: %w", err), false, false, 0, nil)
	}
	secrets := []string{req.SessionToken}
	switch {
	case !sessionTokenRE.MatchString(req.SessionToken):
		return exchangeReply(ECONFIG, "", errors.New("exchange: session_token must be 64 lowercase hex characters"), false, false, 0, secrets)
	case req.WaitMS < 0 || time.Duration(req.WaitMS)*time.Millisecond > maxExchangeWait:
		return exchangeReply(ECONFIG, "", errors.New("exchange: wait_ms out of range (0..900000)"), false, false, 0, secrets)
	}
	if req.DNS != nil {
		if err := bridge.ValidateDNS(req.DNS); err != nil {
			return exchangeReply(ECONFIG, "", fmt.Errorf("exchange: dns: %w", err), false, false, 0, secrets)
		}
	}
	destroy := req.DestroySession == nil || *req.DestroySession

	mu.Lock()
	if cur != nil || starting || exchanging {
		mu.Unlock()
		return exchangeReply(ESTATE, DetailBusy, errors.New("exchange: a start, a session or another exchange is in progress"), false, false, 0, secrets)
	}
	fp := sessionFP(req.SessionToken)
	credMu.Lock()
	again := cs.exchangedFP == fp && cs.exchangedGen > 0 && cs.gen >= cs.exchangedGen && cs.token != ""
	email := cs.exchangedEmail
	credMu.Unlock()
	if again {
		mu.Unlock()
		r := exchangeReply("", "", nil, true, false, 0, secrets)
		r.AccountEmail, r.AlreadyExchanged = email, true
		return r
	}
	wait := time.Duration(req.WaitMS) * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), wait+exchangeEndBudget+time.Minute)
	exchanging, exchangeCancel = true, cancel
	mu.Unlock()
	credMu.Lock()
	cs.addSecretsLocked(req.SessionToken)
	credMu.Unlock()
	defer func() {
		cancel()
		mu.Lock()
		exchanging, exchangeCancel = false, nil
		mu.Unlock()
	}()

	if err := configureControlP(req.DNS, req.DNSSystemFallback); err != nil {
		return exchangeReply(ECONFIG, "", fmt.Errorf("exchange: dns: %w", err), false, false, 0, secrets)
	}

	cancelled := func(err error) (ExchangeReply, bool) {
		if ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
			return exchangeReply(ESTATE, DetailCancelled, errors.New("exchange: cancelled"), false, false, 0, secrets), true
		}
		return ExchangeReply{}, false
	}

	// 1. Wait (bounded) until FxA reports the session confirmed.
	deadline := time.Now().Add(wait)
	checks := 0
	accountEmail := ""
	for {
		checks++
		ok, em, err := sessionConfirmed(ctx, req.SessionToken)
		if err == nil {
			accountEmail = em
		}
		if r, c := cancelled(err); c {
			r.Checks = checks
			return r
		}
		if err == nil && ok {
			break
		}
		if err != nil {
			code, detail := classifyExchange(err)
			if detail == DetailSessionInvalid || code == EREGION || code == ECONFIG {
				return exchangeReply(code, detail, fmt.Errorf("exchange: session status: %w", err), false, false, checks, secrets)
			}
			// unverified errno or a transient failure: keep waiting.
		}
		if !time.Now().Add(exchangePoll).Before(deadline.Add(time.Millisecond)) {
			if err != nil && bridge.FxAErrno(err) == 0 {
				code, detail := classifyExchange(err)
				return exchangeReply(code, detail, fmt.Errorf("exchange: session status: %w", err), false, false, checks, secrets)
			}
			return exchangeReply(EAUTH, DetailSessionUnverified, errors.New("exchange: the sign-in is not confirmed yet"), false, false, checks, secrets)
		}
		select {
		case <-ctx.Done():
			r, _ := cancelled(ctx.Err())
			if r.ErrorCode == "" {
				r = exchangeReply(EAUTH, DetailSessionUnverified, errors.New("exchange: the sign-in is not confirmed yet"), false, false, checks, secrets)
			}
			r.Checks = checks
			return r
		case <-time.After(exchangePoll):
		}
	}

	// 2. Exchange once (retrying only FxA's short "unverified" lag).
	var cred bridge.Credential
	var err error
	for try := 0; ; try++ {
		cred, err = exchangeSession(ctx, req.SessionToken)
		if r, c := cancelled(err); c {
			r.Verified, r.Checks = true, checks
			return r
		}
		_, detail := classifyExchange(err)
		if err == nil || detail != DetailSessionUnverified || try+1 >= exchangeRetryMax {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(exchangePoll):
		}
	}
	if err != nil {
		code, detail := classifyExchange(err)
		return exchangeReply(code, detail, fmt.Errorf("exchange: token grant: %w", err), true, false, checks, secrets)
	}
	if cred.RefreshToken == "" {
		return exchangeReply(EUPSTREAM, "", errors.New("exchange: FxA answered without a refresh token"), true, false, checks, secrets)
	}

	// 3. The refresh token becomes the newest credential, unacked (§9):
	//    the app TAKEs, commits, ACKs. Never written to disk here.
	credMu.Lock()
	cs.addSecretsLocked(cred.Secrets()...)
	cs.setNewestLocked(cred.RefreshToken)
	cs.exchangedFP, cs.exchangedGen, cs.exchangedEmail = fp, cs.gen, accountEmail
	credMu.Unlock()

	// 4. End the session at FxA (best effort; the refresh token stays valid).
	destroyed := false
	if destroy {
		ectx, ecancel := context.WithTimeout(context.Background(), exchangeEndBudget)
		destroyed = endSession(ectx, req.SessionToken) == nil
		ecancel()
	}
	if destroyed {
		credMu.Lock()
		if cs.exchangedFP == fp {
			cs.exchangedFP = "" // the session is gone: a repeat must ask FxA (session_invalid)
		}
		credMu.Unlock()
	}
	r := exchangeReply("", "", nil, true, destroyed, checks, secrets)
	r.AccountEmail = accountEmail
	return r
}

// EndSessionRequest is FoxEndSession's input (rev. 2.3 draft). Unknown fields → E_CONFIG.
type EndSessionRequest struct {
	SessionToken string `json:"session_token"`
}

// EndSessionReply never contains a secret.
type EndSessionReply struct {
	OK               bool   `json:"ok"`
	Error            string `json:"error,omitempty"`
	ErrorCode        string `json:"error_code,omitempty"`
	Detail           string `json:"detail,omitempty"`
	Instance         string `json:"instance"`
	SessionDestroyed bool   `json:"session_destroyed"`
}

// EndSession ends an FxA session token at FxA (POST /v1/session/destroy,
// bounded to 10 s). Second phase of the two-phase sign-in (rev. 2.3 draft):
// the app calls it after its vault commit and ACK of the exchanged token
// (or to abandon a sign-in). Refused with E_STATE/busy while an exchange
// runs (Stop cancels that first). Starts nothing; the held credential is
// untouched. A failure is reported, never retried here.
func EndSession(raw []byte) EndSessionReply {
	var req EndSessionRequest
	credMu.Lock()
	inst := cs.instance
	credMu.Unlock()
	fail := func(code, detail string, err error, secrets ...string) EndSessionReply {
		credMu.Lock()
		sec := append(append([]string(nil), cs.secrets...), secrets...)
		credMu.Unlock()
		return EndSessionReply{OK: false, ErrorCode: code, Detail: detail, Error: redact(err.Error(), sec...), Instance: inst}
	}
	if err := decodeStrict(raw, &req); err != nil {
		return fail(ECONFIG, "", fmt.Errorf("end session: %w", err))
	}
	if !sessionTokenRE.MatchString(req.SessionToken) {
		return fail(ECONFIG, "", errors.New("end session: session_token must be 64 lowercase hex characters"), req.SessionToken)
	}
	mu.Lock()
	busy := exchanging
	mu.Unlock()
	if busy {
		return fail(ESTATE, DetailBusy, errors.New("end session: an exchange is in progress"), req.SessionToken)
	}
	credMu.Lock()
	cs.addSecretsLocked(req.SessionToken)
	credMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), exchangeEndBudget)
	defer cancel()
	if err := endSession(ctx, req.SessionToken); err != nil {
		code, detail := classifyExchange(err)
		return fail(code, detail, fmt.Errorf("end session: %w", err), req.SessionToken)
	}
	credMu.Lock()
	if cs.exchangedFP == sessionFP(req.SessionToken) {
		cs.exchangedFP = ""
	}
	credMu.Unlock()
	return EndSessionReply{OK: true, Instance: inst, SessionDestroyed: true}
}

// cancelExchange is called by Stop with mu held.
func cancelExchangeLocked() {
	if exchanging && exchangeCancel != nil {
		exchangeCancel()
	}
}
