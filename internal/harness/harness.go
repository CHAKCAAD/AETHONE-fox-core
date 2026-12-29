// SPDX-License-Identifier: GPL-3.0-only
//
// Package harness points a TEST build of the core at a loopback fake Mozilla
// (internal/fakemozilla). It is linked into libfoxcore.so ONLY by the
// build-tagged file cmd/libfoxcore/harness_foxharness.go (go build -tags
// foxharness); a release build never imports it (`go list -deps
// ./cmd/libfoxcore` without the tag must not list this package — checked by
// AETHONE's fox-harness CI job and by TestReleaseBuildDoesNotLinkHarness).
//
// What Install changes, process-wide:
//   - the control-plane transport (every FxA, Guardian and Remote Settings
//     request): EVERY request is sent to the one loopback address given,
//     over TLS verified against the given test CA only, whatever host it
//     names; the host it named travels in X-Harness-Original-Host. Nothing
//     else is ever dialled (fail closed: no fallback to the real transport);
//   - the roots for the upstream proxy TLS: ONLY the test CA, so a real
//     Mozilla proxy certificate would not verify either;
//   - the reported capabilities gain "test_harness", so the app can tell
//     (and a release app build refuses) this core.
package harness

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/host"
	bridge "github.com/armanlife/arman-vpn-client/core/aethonebridge"
)

// Capability reported by a harness core (never by a release core).
const Capability = "test_harness"

// ServerName the fake's certificate carries.
const ServerName = "fakemozilla.harness.test"

// OriginalHostHeader names the host the core addressed.
const OriginalHostHeader = "X-Harness-Original-Host"

// Installed reports what Install did (for diagnostics / tests).
var Installed struct {
	OK    bool
	CP    string
	Error string
}

type rt struct {
	cp   string
	base *http.Transport
}

func (t *rt) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.Header.Set(OriginalHostHeader, r.URL.Host)
	r2.URL.Scheme = "https"
	r2.URL.Host = t.cp
	r2.Host = ServerName
	return t.base.RoundTrip(r2)
}

func loopback(addr string) error {
	h, p, err := net.SplitHostPort(addr)
	if err != nil || p == "" || p == "0" {
		return fmt.Errorf("harness: control-plane address %q must be host:port", addr)
	}
	ip := net.ParseIP(h)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("harness: control-plane address %q is not a loopback IP literal", addr)
	}
	return nil
}

// denyAll answers every control-plane request with an error, never dialling.
type denyAll struct{ why string }

func (d denyAll) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("harness: control plane disabled (%s): %s %s refused", d.why, r.Method, r.URL.Redacted())
}

// Install configures the process for the fake. caPEM is the run's test CA
// (PEM); cp is the loopback host:port of the fake's control plane. On any
// error the control plane is set to deny everything and the upstream roots
// to an EMPTY pool, so a broken harness can never reach a real Mozilla host.
func Install(caPEM []byte, cp string) error {
	host.Capabilities = appendOnce(host.Capabilities, Capability)
	fail := func(err error) error {
		bridge.SetControlPlaneTransport(denyAll{err.Error()})
		bridge.SetUpstreamRoots(x509.NewCertPool())
		Installed.OK, Installed.CP, Installed.Error = false, cp, err.Error()
		return err
	}
	if err := loopback(cp); err != nil {
		return fail(err)
	}
	pool := x509.NewCertPool()
	if len(caPEM) == 0 || !pool.AppendCertsFromPEM(caPEM) {
		return fail(errors.New("harness: no usable test CA"))
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	base := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", cp) // the request's own address is never used
		},
		TLSClientConfig:     &tls.Config{RootCAs: pool, ServerName: ServerName, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        8,
		IdleConnTimeout:     30 * time.Second,
	}
	bridge.SetControlPlaneTransport(&rt{cp: cp, base: base})
	bridge.SetUpstreamRoots(pool)
	Installed.OK, Installed.CP, Installed.Error = true, cp, ""
	return nil
}

// InstallFromBuild is Install with the CA given base64-encoded (an -ldflags
// -X value cannot hold newlines). An empty CA fails closed.
func InstallFromBuild(caB64, cp string) error {
	pem, err := base64.StdEncoding.DecodeString(caB64)
	if err != nil {
		pem = nil
	}
	return Install(pem, cp)
}

func appendOnce(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(append([]string(nil), xs...), x)
}
