// SPDX-License-Identifier: GPL-3.0-only
//
// AETHONE-original addition (M4.6.1, CORE-API-2 rev. 2.3 draft): the same
// GET /recovery_email/status request SessionVerified sends, returning the
// account email FxA reports for the session token as well. AETHONE uses it
// to bind a browser sign-in to the account FxA itself names, instead of the
// email the sign-in page claimed. No new endpoint, no extra request: the
// exchange calls this INSTEAD of SessionVerified. No vendored file changed.
package fxa

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/armanlife/arman-vpn-client/core/internal/controlplane"
)

// SessionAccount reports whether the session's sign-in is confirmed and the
// email FxA reports for the account the session belongs to ("" when the
// response carries none).
func SessionAccount(ctx context.Context, sessionToken string) (bool, string, error) {
	hawkID, hawkKey, err := deriveHawkCredentials(sessionToken, "sessionToken")
	if err != nil {
		return false, "", fmt.Errorf("deriving hawk credentials: %w", err)
	}
	statusURL := fxaAuthServer + "/recovery_email/status"
	resp, err := fxaDo(ctx, func() (*http.Request, error) {
		authHeader, err := hawkHeader(http.MethodGet, statusURL, hawkID, hawkKey, "")
		if err != nil {
			return nil, fmt.Errorf("generating hawk header: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, statusURL, nil)
		if err != nil {
			return nil, fmt.Errorf("creating session status request: %w", err)
		}
		req.Header.Set("Authorization", authHeader)
		controlplane.ApplyFirefoxHeaders(req)
		return req, nil
	})
	if err != nil {
		return false, "", fmt.Errorf("session status request: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode != http.StatusOK {
		return false, "", newFxaAPIError(resp.StatusCode, data)
	}
	var status struct {
		Verified *bool  `json:"verified"`
		Email    string `json:"email"`
	}
	if err := json.Unmarshal(data, &status); err != nil || status.Verified == nil {
		return false, "", errors.New("unexpected session status response")
	}
	email := status.Email
	if len(email) > 320 {
		email = ""
	}
	return *status.Verified, email, nil
}
