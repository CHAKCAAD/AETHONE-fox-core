// SPDX-License-Identifier: GPL-3.0-only
//
// Durable credential contract (docs/CORE-API-2.md §9, capability
// "credential_ack"): per-process instance id, monotonic generation of the
// held FxA refresh token, TAKE/ACK, and the refresh gate that keeps the
// engine from spending a refresh token the app has not acknowledged.
//
// Everything here lives in memory only and dies with the process.
package host

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	bridge "github.com/armanlife/arman-vpn-client/core/aethonebridge"
)

// CapCredentialAck is the capability string of CORE-API-2 §9.
const CapCredentialAck = "credential_ack"

// Capabilities is reported in every Status reply.
var Capabilities = []string{CapCredentialAck}

// ACK error details (CORE-API-2 §9.10).
const (
	DetailInstanceMismatch = "instance_mismatch"
	DetailGenUnknown       = "gen_unknown"
	DetailGenNotNewest     = "gen_not_newest"
)

// Bounds of the in-memory bookkeeping.
const (
	maxAckedTokens = 8
	maxHistory     = 8
	maxSecrets     = 16
)

// errSessionEnded refuses an FxA refresh from an engine whose session the
// host already ended (a closed engine must never rotate the token).
var errSessionEnded = errors.New("session ended")

type genToken struct {
	gen   int64
	token string
}

// credState is the process-wide credential bookkeeping (credMu).
type credState struct {
	instance   string
	gen        int64  // generation of newest; 0 = never held one
	token      string // newest refresh token ("" = nothing held)
	ackedGen   int64  // highest generation the app acknowledged
	ackedToken string // token of ackedGen when known
	acked      []string
	hist       []genToken
	pendingApp []string // app-supplied tokens of a Start/Refresh in progress
	secrets    []string // for redaction only
	attempt    int64    // session/attempt whose engine may report credentials (0 = none)
	deferred   bool     // a refresh was postponed for want of an ACK
	nextID     int64
	// rev. 2.3 draft (M4.6.1): the session token this instance exchanged
	// last (sha256 hex, never the token), the gen its refresh token got and
	// the account email FxA reported. Lets a repeated FoxExchangeSession of
	// the same session answer without a second grant (idempotent retry after
	// a lost reply or an app restart while :fox lived). Dies with the process.
	exchangedFP    string
	exchangedGen   int64
	exchangedEmail string
}

var (
	credMu sync.Mutex
	cs     = newCredState()
)

func newInstanceID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand never fails on Linux/Android (getrandom); keep a
		// non-empty, obviously-degraded value rather than panicking in a
		// library loaded into the app.
		return "0000000000000000"
	}
	return hex.EncodeToString(b)
}

func newCredState() *credState { return &credState{instance: newInstanceID()} }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func pushBounded(list []string, s string, max int) []string {
	if s == "" || contains(list, s) {
		return list
	}
	list = append(list, s)
	if len(list) > max {
		list = list[len(list)-max:]
	}
	return list
}

func remove(list []string, s string) []string {
	out := list[:0]
	for _, x := range list {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}

// addSecretsLocked remembers secrets for redaction.
func (c *credState) addSecretsLocked(ss ...string) {
	for _, s := range ss {
		c.secrets = pushBounded(c.secrets, s, maxSecrets)
	}
}

// setNewestLocked makes rt the newest token (new generation if it differs).
func (c *credState) setNewestLocked(rt string) {
	if rt == "" || rt == c.token {
		return
	}
	c.gen++
	c.token = rt
	c.hist = append(c.hist, genToken{c.gen, rt})
	if len(c.hist) > maxHistory {
		c.hist = c.hist[len(c.hist)-maxHistory:]
	}
	if contains(c.acked, rt) {
		c.ackedGen, c.ackedToken = c.gen, rt
	}
}

// markAckedLocked records rt as stored by the app.
func (c *credState) markAckedLocked(rt string) {
	c.acked = pushBounded(c.acked, rt, maxAckedTokens)
	if rt == c.token && c.ackedGen < c.gen {
		c.ackedGen, c.ackedToken = c.gen, rt
	}
}

// beginAttempt opens a Start attempt: only its engine may report
// credentials from now on, and the app's own token counts as acked (the app
// passed it in, so it has it).
func beginAttempt(supplied bridge.Credential) (attempt int64, genAt int64) {
	credMu.Lock()
	defer credMu.Unlock()
	cs.nextID++
	cs.attempt = cs.nextID
	cs.deferred = false
	cs.addSecretsLocked(supplied.Secrets()...)
	if supplied.RefreshToken != "" {
		cs.acked = pushBounded(cs.acked, supplied.RefreshToken, maxAckedTokens)
		cs.pendingApp = pushBounded(cs.pendingApp, supplied.RefreshToken, maxAckedTokens)
	}
	return cs.attempt, cs.gen
}

// beginAppCredential stages an app-supplied credential of a Refresh call.
func beginAppCredential(supplied bridge.Credential) (genAt int64) {
	credMu.Lock()
	defer credMu.Unlock()
	cs.addSecretsLocked(supplied.Secrets()...)
	if supplied.RefreshToken != "" {
		cs.acked = pushBounded(cs.acked, supplied.RefreshToken, maxAckedTokens)
		cs.pendingApp = pushBounded(cs.pendingApp, supplied.RefreshToken, maxAckedTokens)
	}
	return cs.gen
}

// endAppCredential closes a staged app credential. On success the app's
// token becomes newest unless FxA already handed out a newer one during the
// call (rotation); on failure it is never stored (FxA outputs of the failed
// call stay: FxA may already have revoked the token they replaced).
func endAppCredential(supplied bridge.Credential, genAt int64, ok bool) {
	credMu.Lock()
	defer credMu.Unlock()
	rt := supplied.RefreshToken
	if rt == "" {
		return
	}
	cs.pendingApp = remove(cs.pendingApp, rt)
	if ok && cs.gen == genAt {
		cs.setNewestLocked(rt)
		cs.markAckedLocked(rt)
	}
}

// endAttempt ends the attempt's right to report credentials (failed or
// cancelled Start, Stop).
func endAttempt(attempt int64) {
	credMu.Lock()
	defer credMu.Unlock()
	if attempt == 0 || cs.attempt == attempt {
		cs.attempt = 0
		cs.deferred = false
	}
}

// onEngineCredential is the engine's OnCredential for one attempt/session.
func onEngineCredential(attempt int64) func(bridge.Credential) {
	return func(c bridge.Credential) {
		credMu.Lock()
		defer credMu.Unlock()
		if attempt != cs.attempt {
			return // stale: the session it belongs to has ended
		}
		cs.addSecretsLocked(c.Secrets()...)
		if c.RefreshToken == "" || contains(cs.pendingApp, c.RefreshToken) {
			// The app's own token echoed by a plain refresh: adopted (or
			// not) when its Start/Refresh call ends.
			return
		}
		cs.setNewestLocked(c.RefreshToken)
	}
}

// refreshGate is the engine's BeforeRefresh for one attempt/session.
func refreshGate(attempt int64, ackRequired bool) func(string) error {
	return func(rt string) error {
		credMu.Lock()
		defer credMu.Unlock()
		if attempt != cs.attempt {
			return errSessionEnded
		}
		if !ackRequired || contains(cs.acked, rt) {
			cs.deferred = false
			return nil
		}
		cs.deferred = true
		return bridge.ErrRotationDeferred
	}
}

// CredentialInfo is Status.credential (CORE-API-2 §9.4).
type CredentialInfo struct {
	Held             bool  `json:"held"`
	Gen              int64 `json:"gen"`
	AckedGen         int64 `json:"acked_gen"`
	Unacked          bool  `json:"unacked"`
	RotationDeferred bool  `json:"rotation_deferred"`
}

func credInfoLocked() *CredentialInfo {
	return &CredentialInfo{
		Held:             cs.token != "",
		Gen:              cs.gen,
		AckedGen:         cs.ackedGen,
		Unacked:          cs.token != "" && cs.gen > cs.ackedGen,
		RotationDeferred: cs.deferred,
	}
}

// CredentialReply is TakeCredential's answer.
type CredentialReply struct {
	OK           bool   `json:"ok"`
	Error        string `json:"error,omitempty"`
	ErrorCode    string `json:"error_code,omitempty"`
	Instance     string `json:"instance"`
	Gen          int64  `json:"gen"`
	Seq          int64  `json:"seq"` // == Gen (revision 2.0 readers)
	Acked        bool   `json:"acked"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

// TakeCredential returns the newest refresh token the core holds with its
// (instance, gen). It is the only call whose reply contains a secret; the
// app must store it in its vault, then ACK, and must not log the reply.
// Works while stopped: Stop and a failed Start keep the token.
func TakeCredential() CredentialReply {
	credMu.Lock()
	defer credMu.Unlock()
	r := CredentialReply{Instance: cs.instance, Gen: cs.gen, Seq: cs.gen}
	if cs.token == "" {
		r.ErrorCode, r.Error = ESTATE, "no credential held"
		return r
	}
	r.OK, r.RefreshToken, r.Acked = true, cs.token, cs.ackedGen >= cs.gen
	return r
}

// AckRequest is FoxAckCredential's input.
type AckRequest struct {
	Instance *string `json:"instance"`
	Gen      *int64  `json:"gen"`
	Drop     bool    `json:"drop,omitempty"`
}

// AckReply is FoxAckCredential's answer (never a secret).
type AckReply struct {
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
	Detail    string `json:"detail,omitempty"`
	Instance  string `json:"instance"`
	Gen       int64  `json:"gen"`
	AckedGen  int64  `json:"acked_gen"`
	Unacked   bool   `json:"unacked"`
	Held      bool   `json:"held"`
}

func ackReplyLocked(code, detail string, err error) AckReply {
	i := credInfoLocked()
	r := AckReply{OK: err == nil, Instance: cs.instance, Gen: cs.gen, AckedGen: cs.ackedGen, Unacked: i.Unacked, Held: i.Held}
	if err != nil {
		r.ErrorCode, r.Detail, r.Error = code, detail, err.Error()
	}
	return r
}

// AckCredential records that the app durably stored the token of (instance,
// gen) (CORE-API-2 §9.6). Never blocks on the network.
func AckCredential(raw []byte) AckReply {
	var req AckRequest
	err := decodeStrict(raw, &req)
	if err == nil && (req.Instance == nil || req.Gen == nil) {
		err = errors.New("instance and gen are required")
	}
	credMu.Lock()
	defer credMu.Unlock()
	if err != nil {
		return ackReplyLocked(ECONFIG, "", fmt.Errorf("ack: %w", err))
	}
	if *req.Instance != cs.instance {
		return ackReplyLocked(ESTATE, DetailInstanceMismatch, errors.New("ack: instance is not this process (its tokens died with it)"))
	}
	g := *req.Gen
	if g < 1 || g > cs.gen {
		return ackReplyLocked(ESTATE, DetailGenUnknown, fmt.Errorf("ack: gen %d unknown (current %d)", g, cs.gen))
	}
	if req.Drop && (g != cs.gen) {
		return ackReplyLocked(ESTATE, DetailGenNotNewest, fmt.Errorf("ack: drop needs the newest gen %d", cs.gen))
	}
	if g > cs.ackedGen {
		cs.ackedGen = g
		cs.ackedToken = ""
		for _, h := range cs.hist {
			if h.gen == g {
				cs.ackedToken = h.token
				cs.acked = pushBounded(cs.acked, h.token, maxAckedTokens)
			}
		}
		cs.deferred = false
	}
	if req.Drop {
		cs.token, cs.ackedToken, cs.acked, cs.hist = "", "", nil, nil
		cs.deferred = false
	}
	return ackReplyLocked("", "", nil)
}

// heldSecrets returns the secrets to redact.
func heldSecrets() []string {
	credMu.Lock()
	defer credMu.Unlock()
	return append([]string(nil), cs.secrets...)
}
