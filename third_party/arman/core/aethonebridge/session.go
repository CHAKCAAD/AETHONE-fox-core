// SPDX-License-Identifier: GPL-3.0-only
//
// AETHONE-original glue (M4.6, CORE-API-2 rev. 2.2, capability
// "session_exchange"): exposes the vendored engine's existing FxA session
// helpers to the host so a session token captured by AETHONE's browser
// sign-in can be confirmed, exchanged and ended WITHOUT starting a VPN
// session. No vendored file is changed; this file only calls functions the
// vendored fxa package already exports (SessionVerified, DestroySession,
// OAuthToken, Errno).
package aethonebridge

import (
	"context"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/fxa"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
)

// FxA errnos that mean "this session's sign-in is not confirmed yet".
const (
	ErrnoUnverifiedAccount = 104
	ErrnoUnverifiedSession = 138
)

// ConfigureControlPlane applies the control-plane resolver settings
// (nil = DefaultDNS, empty = system resolver) without starting an engine.
func ConfigureControlPlane(dns []string, systemFallback bool) error {
	return applyGlobals(Options{DNS: dns, DNSSystemFallback: systemFallback})
}

// SessionConfirmed asks FxA whether the session's sign-in is confirmed
// (email verified and any sign-in code entered).
func SessionConfirmed(ctx context.Context, sessionToken string) (bool, error) {
	return fxa.SessionVerified(fxa.WithRequestTimeout(ctx, proxy.APIRequestTimeout), sessionToken)
}

// SessionConfirmedAccount is SessionConfirmed plus the email FxA reports
// for the session's account (M4.6.1, rev. 2.3 draft). Same single request.
func SessionConfirmedAccount(ctx context.Context, sessionToken string) (bool, string, error) {
	return fxa.SessionAccount(fxa.WithRequestTimeout(ctx, proxy.APIRequestTimeout), sessionToken)
}

// ExchangeSession turns a confirmed session token into OAuth tokens
// (fxa-credentials grant). It is Exchange restricted to session tokens.
func ExchangeSession(ctx context.Context, sessionToken string) (Credential, error) {
	tok, at, err := Exchange(ctx, Credential{SessionToken: sessionToken})
	if err != nil {
		return Credential{}, err
	}
	return Credential{
		RefreshToken:    tok.RefreshToken,
		AccessToken:     tok.AccessToken,
		AccessExpiresAt: at.Add(time.Duration(tok.ExpiresIn) * time.Second),
	}, nil
}

// EndSession destroys the session token at FxA (the OAuth tokens it
// produced stay valid; a session left alive shows as an extra entry in the
// account's connected services).
func EndSession(ctx context.Context, sessionToken string) error {
	return fxa.DestroySession(fxa.WithRequestTimeout(ctx, proxy.APIRequestTimeout), sessionToken)
}

// FxAErrno is the FxA errno carried by err (0 = none).
func FxAErrno(err error) int { return fxa.Errno(err) }

// FxAHTTPStatus is the HTTP status of an FxA API error carried by err (0 = none).
func FxAHTTPStatus(err error) int { return fxa.HTTPStatus(err) }
