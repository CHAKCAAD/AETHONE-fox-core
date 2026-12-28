// SPDX-License-Identifier: GPL-3.0-only
//
// AETHONE addition (not upstream). The upstream program builds its runtime
// credentials only from its on-disk account store (accounts.go). The AETHONE
// Fox core receives the Firefox Account credential in memory from the app
// (which keeps it in the Android Keystore) and must never write it to disk.
// These helpers expose exactly that, reusing the unexported upstream logic
// (refreshRuntimeAuth, fetchProxyPassCtx, recoverGuardianRejection,
// acquireUsablePass/adoptPass) unchanged. The shape follows DicodePing's
// apps/fox-helper/internal/proxy/dicode.go (GPL-3.0), which solved the same
// problem for a stdio helper.
//
// M4.2: ReplaceAuth commits a credential only after a pass was fetched with
// it, and NewMemoryAuth takes a refresh gate (rotation deferral, with the
// one-hook patch in auth.go recorded in UPSTREAM.json).
package proxy

import (
	"context"
	"errors"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/fxa"
	"github.com/armanlife/arman-vpn-client/core/internal/guardian"
)

// MemoryAuth is an opaque in-memory credential for NewController.
type MemoryAuth = runtimeAuth

// NewMemoryAuth wraps an OAuth token held only in memory. onRefresh, when
// set, is told about every refreshed token (the refresh token included, which
// FxA may or may not rotate); it must not persist the token to disk.
//
// gate, when set, is asked before every refresh_token grant (access-token
// refresh in the renewal loop, the quota check, Guardian-401 recovery) with
// the refresh token about to be spent; an error postpones that refresh and is
// returned as the refresh's error. The AETHONE core uses it to never spend a
// refresh token the app has not acknowledged as stored (CORE-API-2 §9.7):
// FxA may rotate (and revoke) the token on every refresh. The gate is
// inherited by every refreshed auth (auth.go, one-line AETHONE patch).
func NewMemoryAuth(token *fxa.TokenResponse, obtainedAt time.Time, onRefresh func(*fxa.TokenResponse, time.Time), gate func(refreshToken string) error) *MemoryAuth {
	a := &runtimeAuth{Token: token, ObtainedAt: obtainedAt, gate: gate}
	if onRefresh != nil {
		a.persist = func(r *runtimeAuth) error {
			onRefresh(r.Token, r.ObtainedAt)
			return nil
		}
	}
	return a
}

// AcquireMemoryPass returns a usable ProxyPass for auth: it refreshes an
// expired access token, recovers a Guardian 401 (refresh) or 403 (activate)
// as the controller's renewal does, and reports a pass whose quota is spent
// as an error that wraps guardian.ErrQuotaExceeded (the pass is returned too,
// so its usage can be shown).
func AcquireMemoryPass(ctx context.Context, endpoint string, auth *MemoryAuth) (*MemoryAuth, *guardian.ProxyPassInfo, error) {
	fresh, err := FreshRuntimeAuth(ctx, auth)
	if err != nil {
		return auth, nil, err
	}
	pass, err := fetchProxyPassCtx(ctx, endpoint, fresh.Token.AccessToken)
	if err != nil && errors.Is(err, guardian.ErrTokenInvalid) {
		fresh, pass, err = recoverGuardianRejection(ctx, endpoint, fresh, err, nil)
	}
	if err == nil && isQuotaExhausted(pass) {
		return fresh, pass, &passQuotaError{usage: pass.Usage}
	}
	return fresh, pass, err
}

// QuotaFromError returns the quota state an exhausted-pass or Guardian error
// carries, or nil.
func QuotaFromError(err error) *guardian.ProxyUsage { return quotaUsageFromError(err) }

// ReplaceAuth fetches a pass with auth WITHOUT touching the credential the
// controller renews with, and only when that succeeded makes auth (or its
// refreshed form) the controller's credential and applies the pass to the
// current upstream session. A refused credential therefore leaves the
// previous one in charge of every later renewal. Open tunnels are kept: a
// pass the session accepts in place is updated in place, and a new session
// otherwise drains the old one (adoptPass/swapSession).
//
// adopted reports whether auth became the controller's credential; err may
// still be non-nil then (the pass was fine, the session swap was not).
func (c *Controller) ReplaceAuth(auth *MemoryAuth) (adopted bool, err error) {
	if auth == nil {
		return false, errors.New("nil credential")
	}
	c.renewMu.Lock()
	defer c.renewMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), PassRenewTimeout)
	defer cancel()
	ctx, closeTunnel := c.withRenewalTunnel(ctx)
	defer closeTunnel()
	fresh, pass, err := AcquireMemoryPass(ctx, c.guardian, auth)
	if err != nil {
		return false, err
	}
	c.mu.Lock()
	c.auth = fresh
	c.mu.Unlock()
	return true, c.adoptPass(pass)
}

// beforeRefresh asks the auth's gate (if any) whether its refresh token may
// be spent at FxA now. Called by refreshRuntimeAuth (auth.go).
func (a *runtimeAuth) beforeRefresh() error {
	if a == nil || a.gate == nil || a.Token == nil {
		return nil
	}
	return a.gate(a.Token.RefreshToken)
}

// PassExpiresAt is when the ProxyPass of the current session expires (zero
// when there is no session).
func (c *Controller) PassExpiresAt() time.Time { return c.currentExpiry() }

// LastRenewalError is the error of the last pass renewal, nil after a
// successful one.
func (c *Controller) LastRenewalError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastRenewalErr
}
