// SPDX-License-Identifier: GPL-3.0-only
//
// Package host is the process-wide engine the exported C/JNI functions
// drive. It owns at most one SOCKS5 listener and, in guardian mode, one
// connection to Mozilla's proxy. All inputs and outputs are JSON.
//
// core_api 2 (docs/CORE-API-2.md is the normative contract). It is a
// superset of core_api 1: every api-1 start config is a valid api-2 config
// and means mode "direct"; every api-1 reply field keeps its meaning.
//
//	Start(config)        -> Status   (blocks until running or failed)
//	Stop()               -> Status   (idempotent; cancels a Start in progress)
//	CurrentStatus()      -> Status   (never blocks on the network)
//	Refresh(request)     -> Status   (guardian: new credential / renew / network change)
//	TakeCredential()     -> Credential reply (the ONLY call that returns a secret)
//	AckCredential(req)   -> Ack reply (revision 2.1, capability credential_ack)
//	ExchangeSession(req) -> Exchange reply (revision 2.2, capability session_exchange)
//
// Secrets (SOCKS credentials, FxA tokens, ProxyPass) are never echoed in a
// Status, never logged, and never written to disk by the core.
package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/socks5"
	bridge "github.com/armanlife/arman-vpn-client/core/aethonebridge"
)

// Version is stamped at build time with -ldflags "-X .../internal/host.Version=...".
var Version = "0.0.0-dev"

// APILevel is the host<->core ABI version (manifest field core_api).
const APILevel = 2

// Engine name reported to the app and carried in the manifest.
const Engine = "fox"

// Modes.
const (
	ModeDirect   = "direct"
	ModeGuardian = "guardian"
)

// States.
const (
	StateStopped  = "stopped"
	StateStarting = "starting"
	StateRunning  = "running"
)

// Error codes (bridge codes plus E_STATE for call-order mistakes).
const (
	ECONFIG   = bridge.ECONFIG
	EAUTH     = bridge.EAUTH
	EQUOTA    = bridge.EQUOTA
	EREGION   = bridge.EREGION
	EUPSTREAM = bridge.EUPSTREAM
	ESTATE    = "E_STATE"
)

// Limits of the start config.
const (
	defaultStartTimeout   = 60 * time.Second
	maxStartTimeout       = 180 * time.Second
	defaultConnectTimeout = 12 * time.Second
	maxSecretLen          = 4096
)

// CredentialConfig is the in-memory FxA credential (exactly one of
// refresh_token or session_token).
type CredentialConfig struct {
	RefreshToken    string `json:"refresh_token,omitempty"`
	SessionToken    string `json:"session_token,omitempty"`
	AccessToken     string `json:"access_token,omitempty"`
	AccessExpiresAt int64  `json:"access_expires_at,omitempty"` // unix seconds
}

// GuardianConfig configures mode "guardian".
type GuardianConfig struct {
	Credential        *CredentialConfig `json:"credential"`
	Endpoint          string            `json:"endpoint,omitempty"`
	Server            string            `json:"server,omitempty"`
	Country           string            `json:"country,omitempty"`
	Transports        []string          `json:"transports,omitempty"`
	DNS               []string          `json:"dns,omitempty"`
	DNSSystemFallback bool              `json:"dns_system_fallback,omitempty"`
	DoubledPathRetry  bool              `json:"doubled_path_retry,omitempty"`
	CredentialAck     bool              `json:"credential_ack,omitempty"` // §9.7 rotation deferral
	StartTimeoutMS    int               `json:"start_timeout_ms,omitempty"`
	ConnectTimeoutMS  int               `json:"connect_timeout_ms,omitempty"`
}

// Config of a session.
type Config struct {
	ListenHost    string          `json:"listen_host"`
	ListenPort    int             `json:"listen_port"`
	SocksUsername string          `json:"socks_username"`
	SocksPassword string          `json:"socks_password"`
	Mode          string          `json:"mode,omitempty"`
	Guardian      *GuardianConfig `json:"guardian,omitempty"`
}

// Upstream describes where CONNECTs go.
type Upstream struct {
	Kind      string `json:"kind"`      // direct | mozilla
	Transport string `json:"transport"` // direct | h2 | h1
	Server    string `json:"server,omitempty"`
	Country   string `json:"country,omitempty"`
	Accepting bool   `json:"accepting"`
}

// Quota as Guardian last reported it.
type Quota struct {
	Known          bool   `json:"known"`
	Unlimited      bool   `json:"unlimited"`
	LimitBytes     *int64 `json:"limit_bytes,omitempty"`
	RemainingBytes *int64 `json:"remaining_bytes,omitempty"`
	ResetAt        string `json:"reset_at,omitempty"` // RFC 3339
}

// Pass is the ProxyPass lifetime (never the pass itself).
type Pass struct {
	ExpiresAt  string `json:"expires_at"`
	ExpiresInS int64  `json:"expires_in_s"`
}

// ErrorInfo is a classified, redacted error.
type ErrorInfo struct {
	Code    string `json:"code"`
	Detail  string `json:"detail,omitempty"` // upstream failure code, e.g. no_network
	Message string `json:"message"`
	At      string `json:"at"`
}

// Status is returned by every call.
type Status struct {
	OK            bool            `json:"ok"`
	Error         string          `json:"error,omitempty"`
	ErrorCode     string          `json:"error_code,omitempty"`
	State         string          `json:"state"`
	Engine        string          `json:"engine"`
	Version       string          `json:"version"`
	API           int             `json:"api"`
	Mode          string          `json:"mode,omitempty"`
	Listen        string          `json:"listen,omitempty"`
	TCPOnly       bool            `json:"tcp_only"`
	UDP           bool            `json:"udp"`
	AllowedPorts  []int           `json:"allowed_tcp_ports,omitempty"`
	Upstream      *Upstream       `json:"upstream,omitempty"`
	Quota         *Quota          `json:"quota,omitempty"`
	Pass          *Pass           `json:"pass,omitempty"`
	LastError     *ErrorInfo      `json:"last_error,omitempty"`
	Instance      string          `json:"instance"`
	Capabilities  []string        `json:"capabilities"`
	CredentialSeq int64           `json:"credential_seq"` // == credential.gen
	Credential    *CredentialInfo `json:"credential"`
	Stats         *socks5.Stats   `json:"stats,omitempty"`
}

// RefreshRequest is Refresh's input.
type RefreshRequest struct {
	Credential     *CredentialConfig `json:"credential,omitempty"`
	Renew          bool              `json:"renew,omitempty"`
	NetworkChanged bool              `json:"network_changed,omitempty"`
}

// guardianPorts are the TCP ports Mozilla's proxy carries.
var guardianPorts = []int{80, 443, 8080, 8443}

type session struct {
	mode    string
	server  *socks5.Server
	engine  *bridge.Engine
	secrets []string
	startAt time.Time
	attempt int64 // credential attempt id (credential.go); 0 in direct mode
}

var (
	mu           sync.Mutex
	cur          *session
	starting     bool
	startCancel  context.CancelFunc
	startGen     int64
	lastErr      *ErrorInfo
	lastMode     string
	engineStart  = bridge.Start // replaced by tests
	logSinkSetup sync.Once
)

func init() {
	logSinkSetup.Do(func() { bridge.SetLogOutput(io.Discard) })
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// redact removes every secret from s and bounds its length.
func redact(s string, secrets ...string) string {
	for _, x := range secrets {
		if len(x) >= 4 {
			s = strings.ReplaceAll(s, x, "[redacted]")
		}
	}
	if len(s) > 300 {
		cut := 300
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut-- // never split a UTF-8 sequence
		}
		s = s[:cut] + "…"
	}
	return s
}

func allSecrets(extra ...string) []string {
	out := heldSecrets()
	if cur != nil {
		out = append(out, cur.secrets...)
	}
	return append(out, extra...)
}

func errInfo(code string, err error, secrets []string) *ErrorInfo {
	e := &ErrorInfo{Code: code, Message: redact(err.Error(), secrets...), At: now()}
	if code != ECONFIG && code != ESTATE {
		if d := bridge.FailureCode(err); d != "" && d != "other" {
			e.Detail = d
		}
	}
	return e
}

// status builds a reply; mu must be held.
func status(ok bool, code string, err error, secrets []string) Status {
	st := Status{OK: ok, State: StateStopped, Engine: Engine, Version: Version, API: APILevel, TCPOnly: true, UDP: false, Mode: lastMode}
	if err != nil {
		st.Error = redact(err.Error(), append(secrets, allSecrets()...)...)
		st.ErrorCode = code
	}
	if starting {
		st.State = StateStarting
	}
	st.LastError = lastErr
	st.Capabilities = append([]string(nil), Capabilities...)
	credMu.Lock()
	st.Instance = cs.instance
	st.CredentialSeq = cs.gen
	st.Credential = credInfoLocked()
	credMu.Unlock()
	if cur == nil {
		return st
	}
	st.State = StateRunning
	st.Mode = cur.mode
	st.Listen = cur.server.Addr().String()
	s := cur.server.Stats()
	st.Stats = &s
	if cur.mode == ModeDirect {
		st.Upstream = &Upstream{Kind: "direct", Transport: "direct", Accepting: true}
		return st
	}
	st.AllowedPorts = append([]int(nil), guardianPorts...)
	es := cur.engine.Status()
	st.Upstream = &Upstream{Kind: "mozilla", Transport: es.Transport, Server: es.Server, Country: es.Country, Accepting: es.Accepting}
	st.Quota = quotaJSON(bridge.Quota(es.Quota))
	if !es.PassExpiresAt.IsZero() {
		st.Pass = &Pass{ExpiresAt: es.PassExpiresAt.UTC().Format(time.RFC3339), ExpiresInS: int64(time.Until(es.PassExpiresAt) / time.Second)}
	}
	if es.LastErrorCode != "" {
		st.LastError = &ErrorInfo{Code: es.LastErrorCode, Detail: es.LastError, Message: "pass renewal failed: " + es.LastError, At: now()}
	}
	return st
}

func quotaJSON(q bridge.Quota) *Quota {
	out := &Quota{Known: q.Known, Unlimited: q.Unlimited}
	if q.Known && !q.Unlimited {
		l, r := q.Limit, q.Remaining
		out.LimitBytes, out.RemainingBytes = &l, &r
		if !q.ResetAt.IsZero() {
			out.ResetAt = q.ResetAt.UTC().Format(time.RFC3339)
		}
	}
	return out
}

func validSecret(s string) bool {
	if len(s) < 16 || len(s) > maxSecretLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func (c *CredentialConfig) validate() error {
	if c == nil {
		return errors.New("guardian.credential is required")
	}
	if (c.RefreshToken == "") == (c.SessionToken == "") {
		return errors.New("guardian.credential needs exactly one of refresh_token or session_token")
	}
	for _, s := range []string{c.RefreshToken, c.SessionToken, c.AccessToken} {
		if s != "" && !validSecret(s) {
			return errors.New("guardian.credential holds a malformed token (16..4096 printable ASCII bytes)")
		}
	}
	if c.AccessToken != "" && c.RefreshToken == "" {
		return errors.New("guardian.credential.access_token is only allowed with refresh_token")
	}
	if (c.AccessToken == "") != (c.AccessExpiresAt == 0) {
		return errors.New("guardian.credential.access_token and access_expires_at go together")
	}
	return nil
}

func (c *CredentialConfig) bridge() bridge.Credential {
	b := bridge.Credential{RefreshToken: c.RefreshToken, SessionToken: c.SessionToken, AccessToken: c.AccessToken}
	if c.AccessExpiresAt > 0 {
		b.AccessExpiresAt = time.Unix(c.AccessExpiresAt, 0)
	}
	return b
}

func (c *CredentialConfig) secrets() []string {
	if c == nil {
		return nil
	}
	return bridge.Credential{RefreshToken: c.RefreshToken, SessionToken: c.SessionToken, AccessToken: c.AccessToken}.Secrets()
}

func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func parse(raw []byte) (Config, error) {
	var c Config
	if err := decodeStrict(raw, &c); err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	if c.ListenHost != "127.0.0.1" {
		return c, errors.New("config: listen_host must be 127.0.0.1")
	}
	if c.ListenPort < 0 || c.ListenPort > 65535 {
		return c, errors.New("config: listen_port out of range")
	}
	// RFC 1929 bounds only. The username is an identifier, not a secret: the
	// per-session entropy lives in socks_password (>= 16 bytes, AETHONE's
	// loopback gate sends a 256-bit hex secret). A fixed, shared username lets
	// the core join AETHONE's loopback gate (user "aethone", 7 bytes, also
	// hard-coded in the Lantern sidecar) instead of a second credential scheme.
	if len(c.SocksUsername) < 1 || len(c.SocksUsername) > 255 {
		return c, errors.New("config: socks_username must be 1..255 bytes (RFC 1929)")
	}
	if len(c.SocksPassword) < 16 || len(c.SocksPassword) > 255 {
		return c, errors.New("config: socks_password must be a per-session random value of 16..255 bytes")
	}
	switch c.Mode {
	case "", ModeDirect:
		c.Mode = ModeDirect
		if c.Guardian != nil {
			return c, errors.New("config: guardian settings given but mode is \"direct\"")
		}
		return c, nil
	case ModeGuardian:
	default:
		return c, errors.New("config: mode must be \"direct\" or \"guardian\"")
	}
	g := c.Guardian
	if g == nil {
		return c, errors.New("config: mode \"guardian\" needs a guardian object")
	}
	if err := g.Credential.validate(); err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	if g.Endpoint != "" && !strings.HasPrefix(g.Endpoint, "https://") {
		return c, errors.New("config: guardian.endpoint must be https://")
	}
	if g.Server != "" {
		h, p, err := net.SplitHostPort(g.Server)
		if err != nil || h == "" || p == "" {
			return c, errors.New("config: guardian.server must be host:port")
		}
	}
	if g.Country != "" && !validCountry(g.Country) {
		return c, errors.New("config: guardian.country must be a 2-letter code")
	}
	if err := bridge.ValidateTransports(g.Transports); err != nil {
		return c, fmt.Errorf("config: guardian.transports: %w", err)
	}
	if g.DNS != nil {
		if err := bridge.ValidateDNS(g.DNS); err != nil {
			return c, fmt.Errorf("config: guardian.dns: %w", err)
		}
	}
	if g.StartTimeoutMS < 0 || time.Duration(g.StartTimeoutMS)*time.Millisecond > maxStartTimeout {
		return c, errors.New("config: guardian.start_timeout_ms out of range (0..180000)")
	}
	if g.ConnectTimeoutMS < 0 || g.ConnectTimeoutMS > 60000 {
		return c, errors.New("config: guardian.connect_timeout_ms out of range (0..60000)")
	}
	return c, nil
}

// validCountry: exactly two ASCII letters (ISO 3166-1 alpha-2 shape).
func validCountry(c string) bool {
	if len(c) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		ch := c[i] | 0x20
		if ch < 'a' || ch > 'z' {
			return false
		}
	}
	return true
}

func socksReply(err error) byte {
	switch bridge.FailureCode(err) {
	case "refused", "location_refused", "sign_in", "quota", "not_entitled", "region":
		return socks5.RepNotAllowed
	case "no_network":
		return socks5.RepNetworkUnreachable
	case "unreachable":
		return socks5.RepHostUnreachable
	}
	return socks5.RepGeneralFailure
}

// Start parses the config and starts the listener (and, in guardian mode,
// the connection to Mozilla first). Starting while running is an error.
func Start(raw []byte) Status {
	mu.Lock()
	if cur != nil || starting {
		defer mu.Unlock()
		return status(false, ESTATE, errors.New("already running"), nil)
	}
	if exchanging {
		defer mu.Unlock()
		return status(false, ESTATE, errors.New("a session exchange is in progress (FoxStop cancels it)"), nil)
	}
	c, err := parse(raw)
	if err != nil {
		var sec []string
		if c.Guardian != nil {
			sec = c.Guardian.Credential.secrets()
		}
		sec = append(sec, c.SocksUsername, c.SocksPassword)
		lastErr = errInfo(ECONFIG, err, sec)
		defer mu.Unlock()
		return status(false, ECONFIG, err, sec)
	}
	lastMode, lastErr = c.Mode, nil
	sc := socks5.Config{Host: c.ListenHost, Port: c.ListenPort, Username: c.SocksUsername, Password: c.SocksPassword}
	if c.Mode == ModeDirect {
		defer mu.Unlock()
		s, err := socks5.Listen(sc)
		if err != nil {
			lastErr = errInfo(ECONFIG, err, nil)
			return status(false, ECONFIG, err, nil)
		}
		cur = &session{mode: ModeDirect, server: s, startAt: time.Now(), secrets: []string{c.SocksUsername, c.SocksPassword}}
		return status(true, "", nil, nil)
	}

	g := c.Guardian
	secrets := append(g.Credential.secrets(), c.SocksUsername, c.SocksPassword)
	// The start credential is staged, not stored: it becomes the held token
	// only once this Start succeeded (CORE-API-2 §9.3). FxA outputs during the
	// attempt (exchange, rotation) are stored at once, even if Start fails.
	supplied := g.Credential.bridge()
	attempt, genAt := beginAttempt(supplied)
	timeout := defaultStartTimeout
	if g.StartTimeoutMS > 0 {
		timeout = time.Duration(g.StartTimeoutMS) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	starting, startCancel = true, cancel
	startGen++
	gen := startGen
	mu.Unlock()

	opts := bridge.Options{
		GuardianEndpoint:  g.Endpoint,
		Server:            g.Server,
		Country:           strings.ToUpper(g.Country),
		Transports:        g.Transports,
		DNS:               g.DNS,
		DNSSystemFallback: g.DNSSystemFallback,
		DoubledPathRetry:  g.DoubledPathRetry,
		ConnectTimeout:    time.Duration(g.ConnectTimeoutMS) * time.Millisecond,
		OnCredential:      onEngineCredential(attempt),
		BeforeRefresh:     refreshGate(attempt, g.CredentialAck),
	}
	if opts.ConnectTimeout == 0 {
		opts.ConnectTimeout = defaultConnectTimeout
	}
	engine, err := engineStart(ctx, opts, supplied)
	cancel()

	mu.Lock()
	defer mu.Unlock()
	aborted := !starting || startGen != gen
	starting, startCancel = false, nil
	if err == nil && aborted {
		_ = engine.Close()
		err = errors.New("stopped while starting")
	}
	if err != nil {
		code := bridge.Classify(err)
		if aborted {
			code = ESTATE
		}
		endAttempt(attempt)
		endAppCredential(supplied, genAt, false)
		lastErr = errInfo(code, err, allSecrets(secrets...))
		st := status(false, code, err, secrets)
		if q, ok := bridge.QuotaOf(err); ok {
			st.Quota = quotaJSON(q)
		}
		return st
	}
	sc.PortAllowed = func(p uint16) bool {
		return bridge.PortAllowed(strconv.Itoa(int(p)))
	}
	sc.ReplyFor = socksReply
	sc.Dial = func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		return engine.OpenTunnel(ctx, addr)
	}
	s, err := socks5.Listen(sc)
	if err != nil {
		endAttempt(attempt)
		_ = engine.Close()
		endAppCredential(supplied, genAt, false)
		lastErr = errInfo(ECONFIG, err, secrets)
		return status(false, ECONFIG, err, secrets)
	}
	endAppCredential(supplied, genAt, true)
	cur = &session{mode: ModeGuardian, server: s, engine: engine, secrets: secrets, startAt: time.Now(), attempt: attempt}
	return status(true, "", nil, nil)
}

// Stop closes the listener, the upstream and all connections, and cancels a
// Start in progress. Idempotent. It keeps the held refresh token (acked or
// not) so an unacknowledged FxA rotation survives it (CORE-API-2 §9.3); no
// credential reported by the stopped engine afterwards is accepted.
func Stop() Status {
	mu.Lock()
	defer mu.Unlock()
	cancelExchangeLocked() // rev. 2.2: Stop also cancels a session exchange
	if starting && startCancel != nil {
		startCancel()
		starting, startCancel = false, nil
		endAttempt(0) // the cancelled attempt; it also ends itself
	}
	if cur != nil {
		endAttempt(cur.attempt)
		_ = cur.server.Close()
		if cur.engine != nil {
			_ = cur.engine.Close()
		}
		cur = nil
	}
	return status(true, "", nil, nil)
}

// CurrentStatus reports the engine state.
func CurrentStatus() Status {
	mu.Lock()
	defer mu.Unlock()
	return status(true, "", nil, nil)
}

// Refresh acts on a running guardian session: a new credential (swapped in
// without dropping open tunnels), an immediate pass renewal, or a network
// change (new upstream session with the current pass).
func Refresh(raw []byte) Status {
	var req RefreshRequest
	if err := decodeStrict(raw, &req); err != nil {
		mu.Lock()
		defer mu.Unlock()
		return status(false, ECONFIG, fmt.Errorf("refresh: %w", err), nil)
	}
	secrets := req.Credential.secrets()
	if req.Credential != nil {
		if err := req.Credential.validate(); err != nil {
			mu.Lock()
			defer mu.Unlock()
			return status(false, ECONFIG, fmt.Errorf("refresh: %w", err), secrets)
		}
	}
	if req.Credential == nil && !req.Renew && !req.NetworkChanged {
		mu.Lock()
		defer mu.Unlock()
		return status(false, ECONFIG, errors.New("refresh: nothing to do (credential, renew or network_changed)"), nil)
	}
	mu.Lock()
	if cur == nil || cur.mode != ModeGuardian {
		defer mu.Unlock()
		return status(false, ESTATE, errors.New("refresh needs a running guardian session"), secrets)
	}
	engine := cur.engine
	mu.Unlock()

	var err error
	if req.NetworkChanged {
		err = engine.NetworkChanged()
	}
	if err == nil && req.Credential != nil {
		// Stored only once FxA and Guardian accepted it (a pass was fetched
		// with it); a refused one leaves the engine on its previous credential.
		supplied := req.Credential.bridge()
		genAt := beginAppCredential(supplied)
		ctx, cancel := context.WithTimeout(context.Background(), defaultStartTimeout)
		var adopted bool
		adopted, err = engine.UpdateCredential(ctx, supplied)
		cancel()
		endAppCredential(supplied, genAt, adopted)
	} else if err == nil && req.Renew {
		err = engine.RenewNow()
	}

	mu.Lock()
	defer mu.Unlock()
	if err != nil {
		code := bridge.Classify(err)
		lastErr = errInfo(code, err, allSecrets(secrets...))
		return status(false, code, err, secrets)
	}
	lastErr = nil
	if cur != nil && cur.mode == ModeGuardian {
		cur.secrets = append(cur.secrets, secrets...)
	}
	return status(true, "", nil, nil)
}

// JSON renders a reply (never fails for these structs).
func JSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
