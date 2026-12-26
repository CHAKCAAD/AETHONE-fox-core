// SPDX-License-Identifier: GPL-3.0-only
//
// Package aethonebridge is AETHONE-original glue (not upstream) that lives
// inside the vendored Arman module only because Go's internal-package rule
// allows nothing else to import core/internal/*. It drives the vendored,
// unmodified upstream engine (fxa, guardian, serverlist, proxy Controller
// with its HTTP/2 and HTTP/1.1 CONNECT sessions, renewal and quota loops) for
// one Firefox Account credential held in memory, and exposes a small API to
// the AETHONE core host:
//
//	Start -> *Engine; Engine.OpenTunnel(authority) -> net.Conn through Mozilla
//
// Out of scope by design: WARP, TUN, the desktop program and dashboard,
// shared relays (no relay key is stamped and SetRegionRecovery is never
// called), HTTP/3, UDP, the on-disk account store and multi-account rotation.
package aethonebridge

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/controlplane"
	"github.com/armanlife/arman-vpn-client/core/internal/fxa"
	"github.com/armanlife/arman-vpn-client/core/internal/guardian"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/resolver"
	"github.com/armanlife/arman-vpn-client/core/internal/serverlist"
)

// Error codes reported to the app.
const (
	ECONFIG   = "E_CONFIG"
	EAUTH     = "E_AUTH"
	EQUOTA    = "E_QUOTA"
	EREGION   = "E_REGION"
	EUPSTREAM = "E_UPSTREAM"
	ESTATE    = "E_STATE"
)

// ErrRotationDeferred is what a refresh gate (Options.BeforeRefresh) returns
// to postpone an FxA refresh_token grant: the refresh token about to be spent
// is not yet acknowledged as stored by the app (CORE-API-2 §9.7). Classified
// E_STATE with detail "credential_unacked"; the engine retries on its normal
// renewal schedule.
var ErrRotationDeferred = errors.New("FxA refresh deferred: the app has not acknowledged the refresh token yet")

// DetailCredentialUnacked is FailureCode's value for ErrRotationDeferred.
const DetailCredentialUnacked = "credential_unacked"

// Transport names in the API (upstream's constants).
const (
	TransportH2 = proxy.TransportH2
	TransportH1 = proxy.TransportH1
)

// DefaultDNS is upstream's "Automatic" control-plane resolver list
// (core/internal/config/config.go DefaultDNSServers): DNS over HTTPS to IP
// literals, so a filtering network cannot hijack Mozilla's names.
var DefaultDNS = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/dns-query",
	"https://9.9.9.9/dns-query",
}

// DefaultGuardian is the production Guardian endpoint.
const DefaultGuardian = guardian.DefaultEndpoint

// Credential is a Firefox Account credential held in memory only. Exactly
// one of RefreshToken or SessionToken is needed; AccessToken (with its
// expiry) is an optional head start for RefreshToken.
type Credential struct {
	RefreshToken    string
	SessionToken    string
	AccessToken     string
	AccessExpiresAt time.Time
}

// Secrets returns every non-empty secret string, for redaction.
func (c Credential) Secrets() []string {
	var out []string
	for _, s := range []string{c.RefreshToken, c.SessionToken, c.AccessToken} {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Options of one engine.
type Options struct {
	GuardianEndpoint  string        // "" = DefaultGuardian
	Server            string        // "host:port" of one Mozilla proxy; "" = from Mozilla's server list
	Country           string        // ISO code or "" for Mozilla's recommended location
	Transports        []string      // subset/order of h2, h1; empty = h2 then h1
	DNS               []string      // control-plane resolvers; nil = DefaultDNS, empty = system resolver
	DNSSystemFallback bool          // also ask the system resolver when DoH fails
	DoubledPathRetry  bool          // upstream 451 doubled-slash retry (off unless asked)
	ConnectTimeout    time.Duration // upstream dial+TLS budget per session; 0 = 12 s
	// OnCredential is told, from any goroutine, about every credential the
	// engine obtained or refreshed. It must keep it in memory only.
	OnCredential func(Credential)
	// BeforeRefresh, when set, is asked (from any goroutine) before every
	// FxA refresh_token grant with the refresh token about to be spent. An
	// error (normally ErrRotationDeferred) postpones that refresh.
	BeforeRefresh func(refreshToken string) error
}

// notifier delivers OnCredential until its engine is closed (or its Start
// failed): a late FxA answer must never reach the host after the session it
// belongs to has ended (CORE-API-2 §9.3).
type notifier struct {
	mu     sync.Mutex
	fn     func(Credential)
	closed bool
}

func (n *notifier) call(c Credential) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.fn == nil {
		return
	}
	n.fn(c)
}

// close stops delivery; it waits for a delivery in progress to finish.
func (n *notifier) close() {
	n.mu.Lock()
	n.closed = true
	n.mu.Unlock()
}

// Engine is one running connection to Mozilla's proxy.
type Engine struct {
	ctl     *proxy.Controller
	server  proxy.Candidate
	opts    Options
	mu      sync.Mutex
	closed  bool
	started time.Time
	notes   *notifier
}

// Quota is the account's usage as Guardian last reported it.
type Quota struct {
	Known     bool
	Unlimited bool
	Limit     int64
	Remaining int64
	ResetAt   time.Time
}

// Status is a secret-free snapshot of the engine.
type Status struct {
	Transport     string // h2 | h1
	Server        string
	Country       string
	PassExpiresAt time.Time
	Accepting     bool
	Quota         Quota
	LastErrorCode string // E_* of the last renewal failure, "" when fine
	LastError     string // upstream's stable failure code (e.g. quota, sign_in)
}

var globalsMu sync.Mutex

// SetLogOutput routes the upstream log (logx). The host sends it to
// io.Discard by default: upstream already hides account names, but the core
// must never risk writing anything secret.
func SetLogOutput(w io.Writer) {
	if w == nil {
		w = io.Discard
	}
	logx.SetOutput(w)
}

// SetControlPlaneTransport replaces the HTTP transport of every FxA,
// Guardian and Remote Settings request (nil restores upstream's). Tests only.
func SetControlPlaneTransport(rt http.RoundTripper) { controlplane.SetTransport(rt) }

// SetUpstreamRoots replaces the system roots for the TLS connection to
// Mozilla's proxy (nil restores them). Tests only.
func SetUpstreamRoots(pool *x509.CertPool) { proxy.SetUpstreamRoots(pool) }

// PortAllowed reports whether Mozilla's proxy carries TCP to port
// (measured upstream: 80, 443, 8080, 8443).
func PortAllowed(port string) bool { return proxy.PortAllowed(port) }

// AllowedPortsText lists the carried ports for messages.
const AllowedPortsText = proxy.UpstreamPortsText

// ValidateTransports checks a transport list.
func ValidateTransports(ts []string) error {
	seen := map[string]bool{}
	for _, t := range ts {
		if t != TransportH2 && t != TransportH1 {
			return fmt.Errorf("transport %q not supported (h2, h1)", t)
		}
		if seen[t] {
			return fmt.Errorf("transport %q listed twice", t)
		}
		seen[t] = true
	}
	return nil
}

// ValidateDNS checks resolver specifications.
func ValidateDNS(specs []string) error { return resolver.Validate(specs) }

func applyGlobals(o Options) error {
	globalsMu.Lock()
	defer globalsMu.Unlock()
	guardian.SetDoubledPathRetry(o.DoubledPathRetry)
	dns := o.DNS
	if dns == nil {
		dns = DefaultDNS
	}
	if len(dns) == 0 {
		resolver.Set(nil)
		return nil
	}
	r, err := resolver.New(dns, o.DNSSystemFallback)
	if err != nil {
		return err
	}
	resolver.Set(r)
	return nil
}

// Exchange turns cred into an OAuth token: a session token is exchanged at
// FxA (fxa-credentials grant, Firefox's OAuth client); a refresh token is
// used as is (refreshed later on demand).
func Exchange(ctx context.Context, cred Credential) (*fxa.TokenResponse, time.Time, error) {
	now := time.Now()
	switch {
	case cred.SessionToken != "":
		tok, err := fxa.OAuthToken(fxa.WithRequestTimeout(ctx, proxy.APIRequestTimeout), cred.SessionToken)
		if err != nil {
			return nil, now, err
		}
		return tok, now, nil
	case cred.RefreshToken != "":
		tok := &fxa.TokenResponse{RefreshToken: cred.RefreshToken, TokenType: "bearer"}
		if cred.AccessToken != "" && cred.AccessExpiresAt.After(now) {
			tok.AccessToken = cred.AccessToken
			tok.ExpiresIn = int(time.Until(cred.AccessExpiresAt) / time.Second)
		}
		return tok, now, nil
	}
	return nil, now, errors.New("no credential")
}

func (o Options) notify(tok *fxa.TokenResponse, at time.Time) {
	if o.OnCredential == nil || tok == nil {
		return
	}
	o.OnCredential(Credential{
		RefreshToken:    tok.RefreshToken,
		AccessToken:     tok.AccessToken,
		AccessExpiresAt: at.Add(time.Duration(tok.ExpiresIn) * time.Second),
	})
}

func (o Options) memoryAuth(ctx context.Context, cred Credential) (*proxy.MemoryAuth, error) {
	tok, at, err := Exchange(ctx, cred)
	if err != nil {
		return nil, err
	}
	if cred.SessionToken != "" {
		o.notify(tok, at)
	}
	return proxy.NewMemoryAuth(tok, at, o.notify, o.BeforeRefresh), nil
}

// candidates lists the servers to try, best first.
func candidates(ctx context.Context, o Options) ([]proxy.Candidate, []proxy.Candidate, error) {
	if o.Server != "" {
		return []proxy.Candidate{{Addr: o.Server}}, nil, nil
	}
	countries, err := serverlist.Fetch(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("fetching Mozilla's server list: %w", err)
	}
	location := proxy.LocationCandidates(countries, strings.ToUpper(strings.TrimSpace(o.Country)))
	if len(location) == 0 {
		return nil, nil, &noServerError{country: o.Country}
	}
	return location, location, nil
}

type noServerError struct{ country string }

func (e *noServerError) Error() string {
	if e.country == "" {
		return "Mozilla's server list has no recommended server"
	}
	return "Mozilla's server list has no server for " + strings.ToUpper(e.country)
}

// Start signs in with cred, obtains a ProxyPass, and opens an upstream
// session to the first server that accepts it. ctx bounds the whole start.
func Start(ctx context.Context, o Options, cred Credential) (e *Engine, err error) {
	notes := &notifier{fn: o.OnCredential}
	o.OnCredential = notes.call
	defer func() {
		if err != nil {
			notes.close()
		}
	}()
	if err := ValidateTransports(o.Transports); err != nil {
		return nil, &ConfigError{err}
	}
	if err := applyGlobals(o); err != nil {
		return nil, &ConfigError{err}
	}
	if o.GuardianEndpoint == "" {
		o.GuardianEndpoint = DefaultGuardian
	}
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = 12 * time.Second
	}
	auth, err := o.memoryAuth(ctx, cred)
	if err != nil {
		return nil, err
	}
	fresh, pass, err := proxy.AcquireMemoryPass(ctx, o.GuardianEndpoint, auth)
	if fresh != nil && fresh != auth {
		o.notify(fresh.Token, fresh.ObtainedAt)
	}
	if err != nil {
		return nil, err
	}
	servers, location, err := candidates(ctx, o)
	if err != nil {
		return nil, err
	}
	transports := o.Transports
	if len(transports) == 0 {
		transports = []string{TransportH2, TransportH1}
	}
	var lastErr error
	for i, server := range servers {
		if i >= 4 {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		target, err := proxy.NormalizeURL(server.Addr)
		if err != nil {
			lastErr = &ConfigError{err}
			continue
		}
		cfg := proxy.ControllerConfig{
			Guardian:       o.GuardianEndpoint,
			ProxyURL:       target,
			Timeout:        o.ConnectTimeout,
			Auth:           fresh,
			Pass:           pass,
			Transports:     transports,
			Sessions:       1,
			ChosenLocation: o.Country != "",
			Server:         server,
			Location:       location,
		}
		if location != nil {
			cfg.Failover = proxy.NewServerFailover("") // "" = never saved to disk
		}
		ctl, err := newControllerCtx(ctx, cfg)
		if err != nil {
			lastErr = err
			continue
		}
		e := &Engine{ctl: ctl, server: server, opts: o, started: time.Now(), notes: notes}
		go ctl.RunRenewalLoop()
		go ctl.RunQuotaMonitorLoop()
		return e, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no server to try")
	}
	return nil, fmt.Errorf("opening an upstream session to Mozilla: %w", lastErr)
}

// newControllerCtx is proxy.NewController bounded by ctx: upstream dials
// its first session with context.Background() and its own timeout, so a
// Stop during start would otherwise wait for that timeout. A controller that
// arrives after ctx ended is closed.
func newControllerCtx(ctx context.Context, cfg proxy.ControllerConfig) (*proxy.Controller, error) {
	type result struct {
		c   *proxy.Controller
		err error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := proxy.NewController(cfg)
		ch <- result{c, err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// OpenTunnel opens a CONNECT tunnel through Mozilla to authority (host:port,
// host may be a name: Mozilla resolves it).
func (e *Engine) OpenTunnel(ctx context.Context, authority string) (net.Conn, error) {
	type result struct {
		c   net.Conn
		err error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := e.ctl.OpenTunnel(authority)
		ch <- result{c, err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// UpdateCredential fetches a pass with cred and, only if that succeeded,
// makes cred the credential the engine renews with (open tunnels are kept).
// A refused credential leaves the previous one in charge. adopted reports
// whether cred was adopted (err may still be a session-swap failure then).
func (e *Engine) UpdateCredential(ctx context.Context, cred Credential) (adopted bool, err error) {
	auth, err := e.opts.memoryAuth(ctx, cred)
	if err != nil {
		return false, err
	}
	return e.ctl.ReplaceAuth(auth)
}

// RenewNow fetches a new pass now and applies it in place.
func (e *Engine) RenewNow() error {
	e.ctl.RetryNow()
	return e.ctl.SwitchAccountNow()
}

// NetworkChanged reopens the upstream session on the new network with the
// current pass; open tunnels on the old network are left to fail.
func (e *Engine) NetworkChanged() error {
	e.ctl.ResetTransport()
	e.ctl.RetryNow()
	return e.ctl.Reconnect()
}

// Status reports the engine without any secret.
func (e *Engine) Status() Status {
	rs := e.ctl.CurrentStatus("status")
	st := Status{
		Transport:     e.ctl.Transport(),
		Server:        e.server.Addr,
		Country:       e.server.CountryCode,
		PassExpiresAt: e.ctl.PassExpiresAt(),
		Accepting:     rs.Accepting,
		LastError:     rs.LastError,
	}
	if err := e.ctl.LastRenewalError(); err != nil {
		if d := FailureCode(err); d == DetailCredentialUnacked || d == "region" {
			st.LastError = d
		}
	}
	if rs.QuotaUnlimited {
		st.Quota = Quota{Known: true, Unlimited: true}
	} else if rs.QuotaLimitBytes != nil && rs.QuotaRemainingBytes != nil {
		st.Quota = Quota{Known: true, Limit: *rs.QuotaLimitBytes, Remaining: *rs.QuotaRemainingBytes}
		if t, err := time.Parse(time.RFC3339, rs.QuotaResetAt); err == nil {
			st.Quota.ResetAt = t
		}
	}
	if err := e.ctl.LastRenewalError(); err != nil {
		st.LastErrorCode = Classify(err)
	}
	return st
}

// Close closes the session and every tunnel.
func (e *Engine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	e.mu.Unlock()
	if e.notes != nil {
		e.notes.close() // no credential callback after Close
	}
	return e.ctl.Close()
}

// ConfigError marks a configuration problem.
type ConfigError struct{ Err error }

func (e *ConfigError) Error() string { return "config: " + e.Err.Error() }
func (e *ConfigError) Unwrap() error { return e.Err }

// QuotaOf returns the quota carried by err (a spent quota), if any.
func QuotaOf(err error) (Quota, bool) {
	u := proxy.QuotaFromError(err)
	if u == nil {
		return Quota{}, false
	}
	if u.Unlimited {
		return Quota{Known: true, Unlimited: true}, true
	}
	return Quota{Known: true, Limit: u.Limit, Remaining: u.Remaining, ResetAt: u.Reset}, true
}

// Classify maps an engine error to an app error code.
func Classify(err error) string {
	if err == nil {
		return ""
	}
	var cfg *ConfigError
	switch {
	case errors.As(err, &cfg):
		return ECONFIG
	case errors.Is(err, ErrRotationDeferred):
		return ESTATE
	case fxa.HTTPStatus(err) == http.StatusUnavailableForLegalReasons:
		// FxA 451 (unavailable_in_region): upstream has no fxa sentinel for
		// it; the contract (CORE-API-2 §6) says E_REGION like Guardian 451.
		return EREGION
	case errors.Is(err, guardian.ErrRegionUnavailable):
		return EREGION
	case errors.Is(err, guardian.ErrQuotaExceeded):
		return EQUOTA
	case errors.Is(err, fxa.ErrReauthRequired),
		errors.Is(err, guardian.ErrNotEntitled),
		errors.Is(err, guardian.ErrTokenInvalid):
		return EAUTH
	}
	switch proxy.FailureCode(err) {
	case proxy.FailureSignIn, proxy.FailureNotEntitled:
		return EAUTH
	case proxy.FailureQuota:
		return EQUOTA
	case proxy.FailureRegion:
		return EREGION
	}
	return EUPSTREAM
}

// FailureCode is upstream's finer failure code (no_network, refused, ...),
// plus "region" for an FxA 451 and "credential_unacked" for a deferred
// refresh (both unknown upstream).
func FailureCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrRotationDeferred):
		return DetailCredentialUnacked
	case fxa.HTTPStatus(err) == http.StatusUnavailableForLegalReasons:
		return proxy.FailureRegion
	}
	return proxy.FailureCode(err)
}
