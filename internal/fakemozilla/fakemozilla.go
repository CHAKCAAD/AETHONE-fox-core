// SPDX-License-Identifier: GPL-3.0-only
//
// Package fakemozilla is a TEST-ONLY, loopback-only stand-in for the Mozilla
// services the guardian engine talks to, run as a real network server (unlike
// internal/fixture, which answers in-process): AETHONE's emulator rows push
// the cmd/fakemozilla binary onto the emulator and point a harness build of
// the core (build tag foxharness, internal/harness) at it.
//
// It serves, on 127.0.0.1 only and with a certificate signed by a CA that is
// generated per run (GenerateCA) and trusted ONLY by the harness build:
//
//   - the control plane (one HTTPS listener): FxA OAuth token endpoints
//     (/v1/oauth/token, /v1/token: refresh_token, fxa-credentials, and
//     authorization_code with PKCE) and Guardian (/api/v1/fpn/token,
//     /api/v1/fpn/status, /api/v1/fpn/activate). The harness transport sends
//     EVERY control-plane request here and names the host the core meant in
//     X-Harness-Original-Host, which is recorded;
//   - a Fastly-like CONNECT proxy (TLS, HTTP/2 and HTTP/1.1) that never dials
//     out: every accepted CONNECT is answered by the server itself (an HTTP
//     request gets a FAKEMOZILLA-OK reply naming what it received; anything
//     else is echoed);
//   - a plain-HTTP control endpoint (loopback) for knobs, the state/records,
//     and a mock sign-in.
//
// Every token here is a made-up local value (prefix FMOCK-). Records keep
// token FINGERPRINTS (sha256, 12 hex), never token values, except the reply
// of the mock sign-in, which hands the caller its synthetic refresh token.
package fakemozilla

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ServerName is the DNS name in the leaf certificate (besides 127.0.0.1 / ::1).
const ServerName = "fakemozilla.harness.test"

// OriginalHostHeader carries the host the core addressed (set by the harness transport).
const OriginalHostHeader = "X-Harness-Original-Host"

// Fingerprint is how records name a token: sha256(token)[:12 hex].
func Fingerprint(tok string) string {
	if tok == "" {
		return ""
	}
	s := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(s[:6])
}

// ---------------------------------------------------------------- certs ----

// GenerateCA writes ca.pem, leaf.pem and leaf.key (ECDSA P-256) into dir: a
// throwaway CA valid for 48 h and a leaf for 127.0.0.1, ::1 and ServerName.
// Nothing here is a signing key of AETHONE: it exists for one test run.
func GenerateCA(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: "AETHONE fakemozilla TEST CA (per run, not trusted outside the harness)"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano() + 1),
		Subject:      pkix.Name{CommonName: ServerName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{ServerName},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return err
	}
	write := func(name, typ string, der []byte, mode os.FileMode) error {
		return os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
	}
	if err := write("ca.pem", "CERTIFICATE", caDER, 0o644); err != nil {
		return err
	}
	if err := write("leaf.pem", "CERTIFICATE", leafDER, 0o644); err != nil {
		return err
	}
	// the CA key is never written: nothing can sign another certificate later
	return write("leaf.key", "EC PRIVATE KEY", leafKeyDER, 0o600)
}

// ---------------------------------------------------------------- server ---

// Config of one instance. Every address must be a loopback IP literal.
type Config struct {
	CPAddr    string // control plane (HTTPS)
	ProxyAddr string // CONNECT proxy (TLS, h2 + http/1.1)
	CtlAddr   string // plain-HTTP control endpoint
	CertPEM   []byte
	KeyPEM    []byte
}

// Record is one control-plane request as the mock saw it (no token values).
type Record struct {
	At           string   `json:"at"`
	Method       string   `json:"method"`
	OriginalHost string   `json:"original_host"`
	Path         string   `json:"path"`
	Proto        string   `json:"proto"`
	UserAgent    string   `json:"user_agent"`
	HeaderNames  []string `json:"header_names"`
	GrantType    string   `json:"grant_type,omitempty"`
	ClientID     string   `json:"client_id,omitempty"`
	Scope        string   `json:"scope,omitempty"`
	AccessType   string   `json:"access_type,omitempty"`
	TokenFP      string   `json:"token_fp,omitempty"` // fingerprint of the presented token
	Status       int      `json:"status"`
	Note         string   `json:"note,omitempty"`
}

// Connect is one CONNECT the proxy accepted or refused.
type Connect struct {
	At        string `json:"at"`
	Authority string `json:"authority"`
	Proto     int    `json:"proto"`
	PassOK    bool   `json:"pass_ok"`
	Status    int    `json:"status"`
	FirstLine string `json:"first_line,omitempty"`
	Host      string `json:"host_header,omitempty"`
	BytesIn   int64  `json:"bytes_in"`
	UserAgent string `json:"user_agent,omitempty"`
}

// Server is one running fake.
type Server struct {
	// knobs
	Rotate         atomic.Bool
	RevokeOnRotate atomic.Bool
	AccessTTL      atomic.Int64 // s
	PassTTL        atomic.Int64 // s
	OAuthStatus    atomic.Int32
	GuardianStatus atomic.Int32
	ProxyStatus    atomic.Int32
	// M4.6.1 browser sign-in session endpoints (rev. 2.3 draft):
	// SessionUnverified = how many /recovery_email/status checks still
	// answer verified:false; SessionInvalid = every session call → 401/110.
	SessionUnverified atomic.Int64
	SessionInvalid    atomic.Bool
	// M4.6.2 fault knobs for AETHONE's Kotlin -> JNI -> core mock E2E
	// (test-only; the fake is never linked into libfoxcore.so):
	// StatusDelayMs = every /recovery_email/status answer waits this long
	// (late reply / timeout; the wait ends early when the client goes away);
	// StatusDrop = the next N status calls get their TCP connection closed
	// without an answer (lost connection); StatusMalformed = the next N
	// status calls get a truncated JSON body; GrantDelayMs = the
	// fxa-credentials grant waits this long; SessionEmailAlt = the status
	// reply names another account (other-user@fakemozilla.invalid).
	StatusDelayMs   atomic.Int64
	StatusDrop      atomic.Int64
	StatusMalformed atomic.Int64
	GrantDelayMs    atomic.Int64
	SessionEmailAlt atomic.Bool
	// StatusDelayOnceMs = only the NEXT status call waits this long (one-shot).
	StatusDelayOnceMs atomic.Int64

	mu         sync.Mutex
	accepted   map[string]bool // refresh token -> valid
	latest     string          // newest refresh token handed out (value kept in memory only)
	records    []Record
	connects   []Connect
	codes      map[string]string // authorization code -> code_challenge
	rotations  int
	signins    int
	passSeq    atomic.Int64
	tokSeq     atomic.Int64
	unexpected atomic.Int32
	ended      map[string]bool // Hawk id fingerprints of destroyed sessions

	cp, proxy, ctl net.Listener
	srvs           []*http.Server
}

func loopbackOnly(addr string) error {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(h)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("fakemozilla: %q is not a loopback IP literal", addr)
	}
	return nil
}

// Start listens on the three loopback addresses (port 0 = any) and serves.
func Start(c Config) (*Server, error) {
	for _, a := range []string{c.CPAddr, c.ProxyAddr, c.CtlAddr} {
		if err := loopbackOnly(a); err != nil {
			return nil, err
		}
	}
	cert, err := tls.X509KeyPair(c.CertPEM, c.KeyPEM)
	if err != nil {
		return nil, err
	}
	s := &Server{accepted: map[string]bool{}, codes: map[string]string{}}
	s.AccessTTL.Store(3600)
	s.PassTTL.Store(3600)
	tlsCfg := func() *tls.Config {
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	}
	listen := func(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }
	if s.cp, err = listen(c.CPAddr); err != nil {
		return nil, err
	}
	if s.proxy, err = listen(c.ProxyAddr); err != nil {
		s.cp.Close()
		return nil, err
	}
	if s.ctl, err = listen(c.CtlAddr); err != nil {
		s.cp.Close()
		s.proxy.Close()
		return nil, err
	}
	cpSrv := &http.Server{Handler: http.HandlerFunc(s.serveControlPlane), TLSConfig: tlsCfg(), ReadHeaderTimeout: 10 * time.Second}
	pxSrv := &http.Server{Handler: http.HandlerFunc(s.serveConnect), TLSConfig: tlsCfg(), ReadHeaderTimeout: 10 * time.Second}
	ctlSrv := &http.Server{Handler: http.HandlerFunc(s.serveCtl), ReadHeaderTimeout: 10 * time.Second}
	s.srvs = []*http.Server{cpSrv, pxSrv, ctlSrv}
	go func() { _ = cpSrv.ServeTLS(s.cp, "", "") }()
	go func() { _ = pxSrv.ServeTLS(s.proxy, "", "") }()
	go func() { _ = ctlSrv.Serve(s.ctl) }()
	return s, nil
}

// Addresses actually bound.
func (s *Server) CPAddr() string    { return s.cp.Addr().String() }
func (s *Server) ProxyAddr() string { return s.proxy.Addr().String() }
func (s *Server) CtlAddr() string   { return s.ctl.Addr().String() }

// Close stops every listener.
func (s *Server) Close() {
	for _, h := range s.srvs {
		_ = h.Close()
	}
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func (s *Server) newToken(kind string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("FMOCK-%s-%04d-%s", kind, s.tokSeq.Add(1), hex.EncodeToString(b[:]))
}

// SignIn issues a fresh refresh token as a completed sign-in would (the
// stand-in for the future Custom Tabs + PKCE flow, which the app does not
// implement yet). The returned value is synthetic.
func (s *Server) SignIn() string {
	t := s.newToken("refresh")
	s.mu.Lock()
	s.accepted[t] = true
	s.latest = t
	s.signins++
	s.mu.Unlock()
	return t
}

func headerNames(h http.Header) []string {
	out := make([]string, 0, len(h))
	for k := range h {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Server) record(r Record) {
	s.mu.Lock()
	if len(s.records) < 2000 {
		s.records = append(s.records, r)
	}
	s.mu.Unlock()
}

func writeJSON(w http.ResponseWriter, code int, v any, h http.Header) {
	for k, vs := range h {
		for _, x := range vs {
			w.Header().Add(k, x)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// jwt returns an unsigned local ProxyPass (header "e30" = "{}").
func jwt(seq int64, ttl time.Duration) string {
	n := time.Now()
	claims := fmt.Sprintf(`{"iat":%d,"nbf":%d,"exp":%d,"jti":"fakemozilla-%d"}`, n.Unix(), n.Unix()-5, n.Add(ttl).Unix(), seq)
	return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".fakemozilla-signature"
}

func (s *Server) quota() http.Header {
	h := http.Header{}
	h.Set("X-Quota-Limit", strconv.FormatInt(50<<30, 10))
	h.Set("X-Quota-Remaining", strconv.FormatInt(40<<30, 10))
	h.Set("X-Quota-Reset", time.Now().Add(240*time.Hour).UTC().Format(time.RFC3339))
	return h
}

func (s *Server) serveControlPlane(w http.ResponseWriter, r *http.Request) {
	rec := Record{At: now(), Method: r.Method, OriginalHost: r.Header.Get(OriginalHostHeader), Path: r.URL.Path, Proto: r.Proto,
		UserAgent: r.UserAgent(), HeaderNames: headerNames(r.Header)}
	defer func() { s.record(rec) }()
	switch {
	case r.Method == http.MethodPost && (r.URL.Path == "/v1/oauth/token" || r.URL.Path == "/v1/token"):
		s.oauth(w, r, &rec)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/recovery_email/status":
		s.sessionStatus(w, r, &rec)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/session/destroy":
		s.sessionDestroy(w, r, &rec)
	case r.URL.Path == "/api/v1/fpn/token" || r.URL.Path == "//api/v1/fpn/token":
		s.guardianToken(w, r, &rec)
	case r.URL.Path == "/api/v1/fpn/status" || r.URL.Path == "/api/v1/fpn/activate":
		if !s.bearerOK(r, &rec) {
			rec.Status = 401
			writeJSON(w, 401, map[string]string{"error": "unauthorized"}, nil)
			return
		}
		rec.Status = 200
		writeJSON(w, 200, map[string]any{"subscribed": true, "fakemozilla": true}, nil)
	default:
		s.unexpected.Add(1)
		rec.Status = 404
		rec.Note = "unexpected control-plane request (not served)"
		writeJSON(w, 404, map[string]string{"error": "fakemozilla: no such endpoint"}, nil)
	}
}

// hawkID returns the fingerprint of the Hawk id of a session-signed call
// ("" = not Hawk). The fake cannot check the MAC (it does not know the
// session's key); it keys session state on the id, never on a token value.
func hawkID(r *http.Request) string {
	a := r.Header.Get("Authorization")
	if !strings.HasPrefix(a, "Hawk ") {
		return ""
	}
	i := strings.Index(a, `id="`)
	if i < 0 {
		return ""
	}
	rest := a[i+4:]
	j := strings.IndexByte(rest, '"')
	if j <= 0 {
		return ""
	}
	return Fingerprint(rest[:j])
}

func (s *Server) sessionGone(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ended[id]
}

// takeOne decrements a count knob; true = this call is one of the N.
func takeOne(k *atomic.Int64) bool {
	for {
		v := k.Load()
		if v <= 0 {
			return false
		}
		if k.CompareAndSwap(v, v-1) {
			return true
		}
	}
}

// wait sleeps ms milliseconds unless the client goes away first.
func wait(r *http.Request, ms int64) bool {
	if ms <= 0 {
		return true
	}
	select {
	case <-time.After(time.Duration(ms) * time.Millisecond):
		return true
	case <-r.Context().Done():
		return false
	}
}

func (s *Server) sessionStatus(w http.ResponseWriter, r *http.Request, rec *Record) {
	id := hawkID(r)
	rec.TokenFP = id
	if takeOne(&s.StatusDrop) {
		rec.Status = 0
		rec.Note = "connection dropped (status_drop knob)"
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
				return
			}
		}
		panic(http.ErrAbortHandler) // HTTP/2: abort the stream
	}
	if d := s.StatusDelayOnceMs.Swap(0); d > 0 && !wait(r, d) {
		rec.Status = 0
		rec.Note = "client gone during status_delay_once_ms"
		return
	}
	if !wait(r, s.StatusDelayMs.Load()) {
		rec.Status = 0
		rec.Note = "client gone during status_delay_ms"
		return
	}
	if takeOne(&s.StatusMalformed) {
		rec.Status = 200
		rec.Note = "malformed body (status_malformed knob)"
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"email":"mock-user@fake`))
		return
	}
	if id == "" || s.SessionInvalid.Load() || s.sessionGone(id) {
		rec.Status = 401
		writeJSON(w, 401, map[string]any{"code": 401, "errno": 110, "message": "Invalid authentication token"}, nil)
		return
	}
	verified := s.SessionUnverified.Add(-1) < 0
	if verified {
		s.SessionUnverified.Store(0)
	}
	rec.Status = 200
	rec.Note = fmt.Sprintf("session status verified=%v", verified)
	email := "mock-user@fakemozilla.invalid"
	if s.SessionEmailAlt.Load() {
		email = "other-user@fakemozilla.invalid"
	}
	writeJSON(w, 200, map[string]any{"email": email, "verified": verified, "sessionVerified": verified, "emailVerified": true}, nil)
}

func (s *Server) sessionDestroy(w http.ResponseWriter, r *http.Request, rec *Record) {
	id := hawkID(r)
	rec.TokenFP = id
	if id == "" || s.SessionInvalid.Load() || s.sessionGone(id) {
		rec.Status = 401
		writeJSON(w, 401, map[string]any{"code": 401, "errno": 110, "message": "Invalid authentication token"}, nil)
		return
	}
	s.mu.Lock()
	if s.ended == nil {
		s.ended = map[string]bool{}
	}
	s.ended[id] = true
	s.mu.Unlock()
	rec.Status = 200
	rec.Note = "session destroyed"
	writeJSON(w, 200, map[string]any{}, nil)
}

func (s *Server) bearerOK(r *http.Request, rec *Record) bool {
	a := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	rec.TokenFP = Fingerprint(a)
	return strings.HasPrefix(a, "FMOCK-access-")
}

func (s *Server) oauth(w http.ResponseWriter, r *http.Request, rec *Record) {
	var p map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&p); err != nil {
		rec.Status = 400
		writeJSON(w, 400, map[string]any{"errno": 107, "message": "bad json"}, nil)
		return
	}
	str := func(k string) string { v, _ := p[k].(string); return v }
	rec.GrantType, rec.ClientID, rec.Scope, rec.AccessType = str("grant_type"), str("client_id"), str("scope"), str("access_type")
	if code := int(s.OAuthStatus.Load()); code != 0 {
		rec.Status = code
		writeJSON(w, code, map[string]any{"code": code, "errno": 999, "message": "fakemozilla forced status"}, nil)
		return
	}
	ttl := s.AccessTTL.Load()
	answer := func(refresh string) {
		rec.Status = 200
		body := map[string]any{"access_token": s.newToken("access"), "expires_in": ttl, "scope": "profile https://identity.mozilla.com/apps/vpn", "token_type": "bearer"}
		if refresh != "" {
			body["refresh_token"] = refresh
		}
		writeJSON(w, 200, body, nil)
	}
	switch rec.GrantType {
	case "refresh_token":
		rt := str("refresh_token")
		rec.TokenFP = Fingerprint(rt)
		s.mu.Lock()
		ok := s.accepted[rt]
		s.mu.Unlock()
		if !ok {
			rec.Status = 400
			writeJSON(w, 400, map[string]any{"code": 400, "errno": 110, "message": "Invalid authentication token"}, nil)
			return
		}
		if s.Rotate.Load() {
			nrt := s.newToken("refresh")
			s.mu.Lock()
			s.accepted[nrt] = true
			if s.RevokeOnRotate.Load() {
				delete(s.accepted, rt)
			}
			s.latest = nrt
			s.rotations++
			s.mu.Unlock()
			rec.Note = "rotated -> " + Fingerprint(nrt)
			answer(nrt)
			return
		}
		answer("")
	case "fxa-credentials":
		if !wait(r, s.GrantDelayMs.Load()) {
			rec.Status = 0
			rec.Note = "client gone during grant_delay_ms"
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Hawk ") {
			rec.Status = 401
			writeJSON(w, 401, map[string]any{"errno": 110, "message": "missing hawk"}, nil)
			return
		}
		if id := hawkID(r); s.SessionInvalid.Load() || s.sessionGone(id) {
			rec.Status = 401
			writeJSON(w, 401, map[string]any{"code": 401, "errno": 110, "message": "Invalid authentication token"}, nil)
			return
		}
		nrt := s.SignIn()
		rec.Note = "session exchange -> " + Fingerprint(nrt)
		answer(nrt)
	case "authorization_code":
		code, verifier := str("code"), str("code_verifier")
		s.mu.Lock()
		challenge, ok := s.codes[code]
		delete(s.codes, code)
		s.mu.Unlock()
		sum := sha256.Sum256([]byte(verifier))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			rec.Status = 400
			writeJSON(w, 400, map[string]any{"errno": 110, "message": "bad code or PKCE verifier"}, nil)
			return
		}
		nrt := s.SignIn()
		rec.Note = "pkce code exchange -> " + Fingerprint(nrt)
		answer(nrt)
	default:
		rec.Status = 400
		writeJSON(w, 400, map[string]any{"errno": 107}, nil)
	}
}

func (s *Server) guardianToken(w http.ResponseWriter, r *http.Request, rec *Record) {
	if !s.bearerOK(r, rec) {
		rec.Status = 401
		writeJSON(w, 401, map[string]string{"error": "unauthorized"}, nil)
		return
	}
	if code := int(s.GuardianStatus.Load()); code != 0 && code != 200 {
		h := http.Header{}
		if code == 429 {
			h = s.quota()
			h.Set("X-Quota-Remaining", "0")
		}
		rec.Status = code
		writeJSON(w, code, map[string]string{"error": "fakemozilla refusal"}, h)
		return
	}
	rec.Status = 200
	if r.Method == http.MethodHead {
		for k, v := range s.quota() {
			w.Header()[k] = v
		}
		w.WriteHeader(200)
		return
	}
	writeJSON(w, 200, map[string]string{"token": jwt(s.passSeq.Add(1), time.Duration(s.PassTTL.Load())*time.Second)}, s.quota())
}

// ---------------------------------------------------------------- proxy ----

var allowedPorts = map[string]bool{"80": true, "443": true, "8080": true, "8443": true}

type flushWriter struct{ http.ResponseWriter }

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.ResponseWriter.Write(p)
	f.ResponseWriter.(http.Flusher).Flush()
	return n, err
}

func (s *Server) addConnect(c Connect) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.connects) >= 5000 {
		return -1
	}
	s.connects = append(s.connects, c)
	return len(s.connects) - 1
}

func (s *Server) updateConnect(i int, fn func(*Connect)) {
	if i < 0 {
		return
	}
	s.mu.Lock()
	fn(&s.connects[i])
	s.mu.Unlock()
}

func (s *Server) serveConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "fakemozilla proxy speaks CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	pass := strings.TrimPrefix(r.Header.Get("Proxy-Authorization"), "Bearer ")
	c := Connect{At: now(), Authority: r.Host, Proto: r.ProtoMajor, PassOK: strings.HasPrefix(pass, "e30."), UserAgent: r.UserAgent()}
	fail := func(code int, msg string) {
		c.Status = code
		s.addConnect(c)
		if code == http.StatusProxyAuthRequired || code == http.StatusBadRequest {
			w.Header().Set("X-Fastly-Proxy-Auth-Failed", "1")
		}
		http.Error(w, msg, code)
	}
	if code := int(s.ProxyStatus.Load()); code != 0 {
		fail(code, "fakemozilla forced status")
		return
	}
	if !c.PassOK {
		fail(http.StatusBadRequest, "Bad Request (JWT)")
		return
	}
	_, port, err := net.SplitHostPort(r.Host)
	if err != nil || !allowedPorts[port] {
		fail(http.StatusBadGateway, "fakemozilla: port not carried")
		return
	}
	c.Status = 200
	idx := s.addConnect(c)
	var in io.Reader
	var out io.Writer
	var done func()
	if r.ProtoMajor == 2 {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		in, out, done = r.Body, flushWriter{w}, func() {}
	} else {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		in, out, done = brw.Reader, conn, func() { _ = conn.Close() }
	}
	defer done()
	s.terminate(idx, r.Host, in, out)
}

// terminate answers the tunnelled stream itself: an HTTP/1.x request gets one
// FAKEMOZILLA-OK response; anything else is echoed until EOF. Never dials out.
func (s *Server) terminate(idx int, authority string, in io.Reader, out io.Writer) {
	br := bufio.NewReader(in)
	peek, _ := br.Peek(4)
	method := string(peek)
	if method == "GET " || method == "POST" || method == "HEAD" || method == "PUT " {
		line, _ := br.ReadString('\n')
		host := ""
		var n int64 = int64(len(line))
		for {
			h, err := br.ReadString('\n')
			n += int64(len(h))
			if err != nil || h == "\r\n" || h == "\n" {
				break
			}
			if k, v, ok := strings.Cut(h, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "host") {
				host = strings.TrimSpace(v)
			}
		}
		line = strings.TrimSpace(line)
		s.updateConnect(idx, func(c *Connect) { c.FirstLine, c.Host, c.BytesIn = line, host, n })
		body := fmt.Sprintf("FAKEMOZILLA-OK authority=%s request=%q host=%s\n", authority, line, host)
		_, _ = io.WriteString(out, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
		return
	}
	n, _ := io.Copy(out, br)
	s.updateConnect(idx, func(c *Connect) { c.BytesIn = n; c.FirstLine = "(echo)" })
}

// ---------------------------------------------------------------- ctl ------

// State is what /state answers.
type State struct {
	Records      []Record         `json:"records"`
	Connects     []Connect        `json:"connects"`
	Rotations    int              `json:"rotations"`
	SignIns      int              `json:"sign_ins"`
	LatestFP     string           `json:"latest_refresh_fp"`
	AcceptedFPs  []string         `json:"accepted_refresh_fps"`
	Unexpected   int32            `json:"unexpected_requests"`
	PassesIssued int64            `json:"passes_issued"`
	Knobs        map[string]int64 `json:"knobs"`
}

// Snapshot of the state (no token values).
func (s *Server) Snapshot() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := State{Records: append([]Record(nil), s.records...), Connects: append([]Connect(nil), s.connects...), Rotations: s.rotations,
		SignIns: s.signins, LatestFP: Fingerprint(s.latest), Unexpected: s.unexpected.Load(), PassesIssued: s.passSeq.Load()}
	for t, ok := range s.accepted {
		if ok {
			st.AcceptedFPs = append(st.AcceptedFPs, Fingerprint(t))
		}
	}
	sort.Strings(st.AcceptedFPs)
	b := func(x bool) int64 {
		if x {
			return 1
		}
		return 0
	}
	st.Knobs = map[string]int64{"rotate": b(s.Rotate.Load()), "revoke": b(s.RevokeOnRotate.Load()), "access_ttl": s.AccessTTL.Load(),
		"pass_ttl": s.PassTTL.Load(), "oauth_status": int64(s.OAuthStatus.Load()), "guardian_status": int64(s.GuardianStatus.Load()), "proxy_status": int64(s.ProxyStatus.Load()),
		"session_unverified": s.SessionUnverified.Load(), "session_invalid": b(s.SessionInvalid.Load()),
		"status_delay_ms": s.StatusDelayMs.Load(), "status_drop": s.StatusDrop.Load(), "status_malformed": s.StatusMalformed.Load(),
		"grant_delay_ms": s.GrantDelayMs.Load(), "session_email_alt": b(s.SessionEmailAlt.Load()),
		"status_delay_once_ms": s.StatusDelayOnceMs.Load()}
	return st
}

// SetKnob sets one knob by name.
func (s *Server) SetKnob(name, value string) error {
	v, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return err
	}
	switch name {
	case "rotate":
		s.Rotate.Store(v != 0)
	case "revoke":
		s.RevokeOnRotate.Store(v != 0)
	case "access_ttl":
		s.AccessTTL.Store(v)
	case "pass_ttl":
		s.PassTTL.Store(v)
	case "oauth_status":
		s.OAuthStatus.Store(int32(v))
	case "guardian_status":
		s.GuardianStatus.Store(int32(v))
	case "proxy_status":
		s.ProxyStatus.Store(int32(v))
	case "session_unverified":
		s.SessionUnverified.Store(v)
	case "session_invalid":
		s.SessionInvalid.Store(v != 0)
	case "status_delay_ms":
		s.StatusDelayMs.Store(v)
	case "status_drop":
		s.StatusDrop.Store(v)
	case "status_malformed":
		s.StatusMalformed.Store(v)
	case "grant_delay_ms":
		s.GrantDelayMs.Store(v)
	case "session_email_alt":
		s.SessionEmailAlt.Store(v != 0)
	case "status_delay_once_ms":
		s.StatusDelayOnceMs.Store(v)
	default:
		return errors.New("unknown knob " + name)
	}
	return nil
}

func (s *Server) serveCtl(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/state":
		writeJSON(w, 200, s.Snapshot(), nil)
	case "/knob":
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		for k := range r.Form {
			if err := s.SetKnob(k, r.Form.Get(k)); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
		}
		writeJSON(w, 200, s.Snapshot().Knobs, nil)
	case "/signin":
		if r.Method != http.MethodPost {
			http.Error(w, "POST", 405)
			return
		}
		t := s.SignIn()
		writeJSON(w, 200, map[string]string{"refresh_token": t, "fp": Fingerprint(t)}, nil)
	case "/authorize":
		// PKCE stand-in: ?code_challenge=<S256> -> one-time code
		ch := r.URL.Query().Get("code_challenge")
		if ch == "" || r.URL.Query().Get("code_challenge_method") != "S256" {
			http.Error(w, "code_challenge + S256 required", 400)
			return
		}
		code := s.newToken("code")
		s.mu.Lock()
		s.codes[code] = ch
		s.mu.Unlock()
		writeJSON(w, 200, map[string]string{"code": code}, nil)
	case "/reset-records":
		s.mu.Lock()
		s.records, s.connects = nil, nil
		s.mu.Unlock()
		writeJSON(w, 200, map[string]bool{"ok": true}, nil)
	case "/health":
		writeJSON(w, 200, map[string]any{"ok": true, "cp": s.CPAddr(), "proxy": s.ProxyAddr()}, nil)
	default:
		http.NotFound(w, r)
	}
}
