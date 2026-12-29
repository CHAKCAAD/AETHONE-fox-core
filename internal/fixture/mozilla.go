// SPDX-License-Identifier: GPL-3.0-only
//
// Package fixture is a local, offline stand-in for the Mozilla services the
// guardian engine talks to, for tests only (never linked into libfoxcore):
//
//   - FxA OAuth token endpoint (refresh_token and fxa-credentials grants),
//   - Guardian /api/v1/fpn/token (ProxyPass JWT + X-Quota-* headers),
//   - a Fastly-like CONNECT proxy over TLS that speaks HTTP/2 and HTTP/1.1
//     and maps made-up destination names to loopback echo servers.
//
// Every token here is a made-up local value. Control-plane requests never
// leave the process (an http.RoundTripper answers them); the proxy listens
// on 127.0.0.1 only.
package fixture

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bridge "github.com/armanlife/arman-vpn-client/core/aethonebridge"
)

// Fixed local values.
const (
	GuardianURL   = "https://guardian.fixture.invalid"
	OAuthURL      = "https://api.accounts.firefox.com/v1/oauth/token"
	RefreshToken  = "fixture-refresh-token-0001"
	RefreshToken2 = "fixture-refresh-token-0002"
	// SessionToken is hex because FxA derives Hawk keys from its bytes.
	SessionToken     = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	SessionRefresh   = "fixture-refresh-from-session-0001"
	EchoHost         = "echo.fixture.invalid"   // unresolvable: proves remote resolution
	ClosedPortTarget = "closed.fixture.invalid" // proxy answers 502
)

// Mozilla is one fixture instance.
type Mozilla struct {
	ProxyAddr string // 127.0.0.1:port of the CONNECT proxy
	Roots     *x509.CertPool

	// Knobs (set before or during a test).
	GuardianStatus  atomic.Int32 // 0 = 200
	QuotaLimit      atomic.Int64
	QuotaRemaining  atomic.Int64
	PassTTL         atomic.Int64 // seconds, default 3600
	AcceptRefresh   sync.Map     // refresh token -> true
	RejectAllOAuth  atomic.Bool
	DoubledPathOK   atomic.Bool // answer 200 on //api/v1/fpn/token
	ProxyDown       atomic.Bool // refuse CONNECTs with 503
	ExpectAuthority atomic.Value
	// Runtime-harness knobs (docs/RUNTIME-HARNESS.md).
	RotateRefresh  atomic.Bool  // refresh_token grant answers with a NEW refresh token (FxA rotation)
	RevokeOnRotate atomic.Bool  // with RotateRefresh: the old refresh token stops working
	OAuthStatus    atomic.Int32 // 0 = normal; otherwise every OAuth request answers this HTTP status
	ProxyStatus    atomic.Int32 // 0 = normal; otherwise every CONNECT answers this HTTP status
	// M4.2 credential-contract knobs.
	AccessTTL  atomic.Int64 // expires_in (s) of every access token FxA hands out; default 3600
	OAuthDelay atomic.Int64 // ms every OAuth request waits before it is answered, ignoring cancellation (an answer that arrives late)

	// M4.6 session-exchange knobs (CORE-API-2 §10): the session is
	// "unconfirmed" for this many /recovery_email/status checks, then verified.
	SessionUnverifiedChecks atomic.Int32
	// The fxa-credentials grant answers errno 138 this many more times after
	// the status already said verified (FxA replication lag).
	GrantUnverifiedLag atomic.Int32
	SessionInvalid     atomic.Bool  // every session-authenticated call answers 401 errno 110
	StatusDelay        atomic.Int64 // ms each status check waits (honours cancellation)

	// Counters / records.
	SessionStatusCalls  atomic.Int32
	SessionDestroyCalls atomic.Int32
	OAuthCalls          atomic.Int32
	SessionExchanges    atomic.Int32
	GuardianCalls       atomic.Int32
	DoubledPathCalls    atomic.Int32
	Connects            atomic.Int32
	mu                  sync.Mutex
	passes              []string
	authorities         []string
	protos              []int
	lastUA              string
	echo                net.Listener
	srv                 *httptest.Server
	passSeq             atomic.Int64
	rotSeq              atomic.Int64
	rotated             []string
}

// New starts the fixture and installs it as the control-plane transport and
// the upstream TLS roots. Cleanup restores both.
func New(t testing.TB) *Mozilla {
	t.Helper()
	m := &Mozilla{}
	m.PassTTL.Store(3600)
	m.AccessTTL.Store(3600)
	m.QuotaLimit.Store(50 << 30)
	m.QuotaRemaining.Store(40 << 30)
	m.AcceptRefresh.Store(RefreshToken, true)
	m.AcceptRefresh.Store(RefreshToken2, true)
	m.AcceptRefresh.Store(SessionRefresh, true)

	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.echo = echo
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()

	srv := httptest.NewUnstartedServer(http.HandlerFunc(m.serveConnect))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	m.srv = srv
	m.ProxyAddr = srv.Listener.Addr().String()
	m.Roots = x509.NewCertPool()
	m.Roots.AddCert(srv.Certificate())

	bridge.SetControlPlaneTransport(roundTripper(m.controlPlane))
	bridge.SetUpstreamRoots(m.Roots)
	t.Cleanup(func() {
		// Never restore the real control-plane transport in a test binary:
		// an engine goroutine that outlives its test must not reach Mozilla.
		bridge.SetControlPlaneTransport(DenyAll)
		bridge.SetUpstreamRoots(nil)
		srv.Close()
		_ = echo.Close()
	})
	return m
}

type roundTripper func(*http.Request) (*http.Response, error)

// DenyAll is a control-plane transport that answers every request with an
// error and never opens a connection. Test binaries install it (TestMain,
// fixture cleanup) so no code path can reach a real Mozilla host
// (FxA, Guardian, Remote Settings) — not even with a made-up token.
var DenyAll http.RoundTripper = roundTripper(func(r *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("fixture: control-plane request outside a fixture refused: %s %s", r.Method, r.URL.Redacted())
})

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func resp(r *http.Request, code int, body string, h http.Header) *http.Response {
	if h == nil {
		h = http.Header{}
	}
	h.Set("Content-Type", "application/json")
	return &http.Response{StatusCode: code, Status: strconv.Itoa(code) + " " + http.StatusText(code), Header: h,
		Body: io.NopCloser(strings.NewReader(body)), Request: r, ProtoMajor: 1, ProtoMinor: 1}
}

// JWT returns an unsigned local ProxyPass with the given lifetime.
func JWT(seq int64, ttl time.Duration) string {
	now := time.Now()
	claims := fmt.Sprintf(`{"iat":%d,"exp":%d,"jti":"fixture-%d"}`, now.Unix(), now.Add(ttl).Unix(), seq)
	return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".fixture-signature"
}

func (m *Mozilla) quotaHeaders() http.Header {
	h := http.Header{}
	h.Set("X-Quota-Limit", strconv.FormatInt(m.QuotaLimit.Load(), 10))
	h.Set("X-Quota-Remaining", strconv.FormatInt(m.QuotaRemaining.Load(), 10))
	h.Set("X-Quota-Reset", time.Now().Add(240*time.Hour).UTC().Format(time.RFC3339))
	return h
}

// sessionHawk reports whether r carries a Hawk header (the fixture cannot
// verify the MAC; it checks the scheme only, like the grant below).
func sessionHawk(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Authorization"), "Hawk ")
}

func (m *Mozilla) controlPlane(r *http.Request) (*http.Response, error) {
	switch {
	case r.URL.String() == "https://api.accounts.firefox.com/v1/recovery_email/status" && r.Method == http.MethodGet:
		m.SessionStatusCalls.Add(1)
		if d := m.StatusDelay.Load(); d > 0 {
			select {
			case <-time.After(time.Duration(d) * time.Millisecond):
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}
		if !sessionHawk(r) || m.SessionInvalid.Load() || m.SessionDestroyCalls.Load() > 0 {
			return resp(r, 401, `{"code":401,"errno":110,"message":"Invalid authentication token"}`, nil), nil
		}
		if m.SessionUnverifiedChecks.Add(-1) >= 0 {
			return resp(r, 200, `{"email":"fixture@example.invalid","verified":false,"sessionVerified":false,"emailVerified":true}`, nil), nil
		}
		m.SessionUnverifiedChecks.Store(0)
		return resp(r, 200, `{"email":"fixture@example.invalid","verified":true,"sessionVerified":true,"emailVerified":true}`, nil), nil
	case r.URL.String() == "https://api.accounts.firefox.com/v1/session/destroy" && r.Method == http.MethodPost:
		if !sessionHawk(r) || m.SessionInvalid.Load() {
			return resp(r, 401, `{"code":401,"errno":110,"message":"Invalid authentication token"}`, nil), nil
		}
		m.SessionDestroyCalls.Add(1)
		return resp(r, 200, `{}`, nil), nil
	case r.URL.String() == OAuthURL && r.Method == http.MethodPost:
		m.OAuthCalls.Add(1)
		if d := m.OAuthDelay.Load(); d > 0 {
			time.Sleep(time.Duration(d) * time.Millisecond)
		}
		ttl := strconv.FormatInt(m.AccessTTL.Load(), 10)
		var p map[string]any
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			return resp(r, 400, `{"errno":107,"message":"bad json"}`, nil), nil
		}
		if code := int(m.OAuthStatus.Load()); code != 0 {
			return resp(r, code, `{"code":`+strconv.Itoa(code)+`,"errno":999,"message":"fixture forced status"}`, nil), nil
		}
		if m.RejectAllOAuth.Load() {
			return resp(r, 400, `{"code":400,"errno":110,"message":"Invalid authentication token"}`, nil), nil
		}
		switch p["grant_type"] {
		case "refresh_token":
			rt, _ := p["refresh_token"].(string)
			if _, ok := m.AcceptRefresh.Load(rt); !ok {
				return resp(r, 400, `{"code":400,"errno":110,"message":"Invalid authentication token"}`, nil), nil
			}
			if m.RotateRefresh.Load() {
				nrt := fmt.Sprintf("fixture-rotated-refresh-%04d", m.rotSeq.Add(1))
				m.AcceptRefresh.Store(nrt, true)
				if m.RevokeOnRotate.Load() {
					m.AcceptRefresh.Delete(rt)
				}
				m.mu.Lock()
				m.rotated = append(m.rotated, nrt)
				m.mu.Unlock()
				return resp(r, 200, `{"access_token":"fixture-access-`+rt+`","refresh_token":"`+nrt+`","expires_in":`+ttl+`,"scope":"profile","token_type":"bearer"}`, nil), nil
			}
			return resp(r, 200, `{"access_token":"fixture-access-`+rt+`","expires_in":`+ttl+`,"scope":"profile","token_type":"bearer"}`, nil), nil
		case "fxa-credentials":
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Hawk ") {
				return resp(r, 401, `{"errno":110,"message":"missing hawk"}`, nil), nil
			}
			if m.SessionInvalid.Load() || m.SessionDestroyCalls.Load() > 0 {
				return resp(r, 401, `{"code":401,"errno":110,"message":"Invalid authentication token"}`, nil), nil
			}
			if m.SessionUnverifiedChecks.Load() > 0 || m.GrantUnverifiedLag.Add(-1) >= 0 {
				return resp(r, 400, `{"code":400,"errno":138,"message":"Unconfirmed session"}`, nil), nil
			}
			m.GrantUnverifiedLag.Store(0)
			m.SessionExchanges.Add(1)
			return resp(r, 200, `{"access_token":"fixture-access-session","refresh_token":"`+SessionRefresh+`","expires_in":`+ttl+`,"scope":"profile","token_type":"bearer"}`, nil), nil
		}
		return resp(r, 400, `{"errno":107}`, nil), nil
	case r.URL.Host == strings.TrimPrefix(GuardianURL, "https://") && (r.URL.Path == "/api/v1/fpn/token" || r.URL.Path == "//api/v1/fpn/token"):
		doubled := r.URL.Path == "//api/v1/fpn/token"
		if doubled {
			m.DoubledPathCalls.Add(1)
		} else {
			m.GuardianCalls.Add(1)
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer fixture-access-") {
			return resp(r, 401, `{"error":"unauthorized"}`, nil), nil
		}
		if code := int(m.GuardianStatus.Load()); code != 0 && code != 200 && !(doubled && m.DoubledPathOK.Load()) {
			h := http.Header{}
			if code == 429 {
				h = m.quotaHeaders()
				h.Set("X-Quota-Remaining", "0")
			}
			return resp(r, code, `{"error":"fixture refusal"}`, h), nil
		}
		if r.Method == http.MethodHead {
			return resp(r, 200, "", m.quotaHeaders()), nil
		}
		seq := m.passSeq.Add(1)
		return resp(r, 200, `{"token":"`+JWT(seq, time.Duration(m.PassTTL.Load())*time.Second)+`"}`, m.quotaHeaders()), nil
	}
	return nil, fmt.Errorf("fixture: unexpected control-plane request %s %s", r.Method, r.URL.Redacted())
}

// Rotated returns the refresh tokens the fixture handed out by rotation, in order.
func (m *Mozilla) Rotated() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.rotated...)
}

// Passes returns the Proxy-Authorization passes the proxy saw, in order.
func (m *Mozilla) Passes() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.passes...)
}

// Authorities returns the CONNECT targets the proxy saw.
func (m *Mozilla) Authorities() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.authorities...)
}

// Protos returns the HTTP major versions of the CONNECTs.
func (m *Mozilla) Protos() []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]int(nil), m.protos...)
}

// LastUserAgent of a CONNECT.
func (m *Mozilla) LastUserAgent() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastUA
}

type flushWriter struct{ http.ResponseWriter }

func (w flushWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.ResponseWriter.(http.Flusher).Flush()
	return n, err
}

func (m *Mozilla) serveConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "fixture proxy speaks CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	pass := strings.TrimPrefix(r.Header.Get("Proxy-Authorization"), "Bearer ")
	m.mu.Lock()
	m.passes = append(m.passes, pass)
	m.authorities = append(m.authorities, r.Host)
	m.protos = append(m.protos, r.ProtoMajor)
	m.lastUA = r.Header.Get("User-Agent")
	m.mu.Unlock()
	m.Connects.Add(1)
	if m.ProxyDown.Load() {
		http.Error(w, "fixture down", http.StatusServiceUnavailable)
		return
	}
	if code := int(m.ProxyStatus.Load()); code != 0 {
		if code == http.StatusProxyAuthRequired {
			w.Header().Set("X-Fastly-Proxy-Auth-Failed", "1")
		}
		http.Error(w, "fixture forced status", code)
		return
	}
	if !strings.HasPrefix(pass, "e30.") {
		w.Header().Set("X-Fastly-Proxy-Auth-Failed", "1")
		http.Error(w, "Bad Request (JWT)", http.StatusBadRequest)
		return
	}
	host, port, _ := net.SplitHostPort(r.Host)
	if host != EchoHost || (port != "443" && port != "80" && port != "8080" && port != "8443") {
		http.Error(w, "fixture: no such destination", http.StatusBadGateway)
		return
	}
	up, err := net.Dial("tcp4", m.echo.Addr().String())
	if err != nil {
		http.Error(w, "fixture origin down", http.StatusBadGateway)
		return
	}
	defer up.Close()
	if r.ProtoMajor == 2 {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		go func() { _, _ = io.Copy(up, r.Body); _ = up.(*net.TCPConn).CloseWrite() }()
		_, _ = io.Copy(flushWriter{w}, up)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", 500)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, bufio.NewReader(brw))
		_ = up.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(conn, up)
	wg.Wait()
}

// TLSConfig is the proxy's server TLS config (for ALPN tweaks in tests).
func (m *Mozilla) TLSConfig() *tls.Config { return m.srv.TLS }
