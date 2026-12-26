// SPDX-License-Identifier: GPL-3.0-only
//
// AETHONE addition (not upstream). Lets the embedding core switch off the
// doubled-leading-slash retry that region_recovery.go applies to an HTTP 451
// answer. Upstream behaviour (on) is the default here, so the vendored
// upstream tests run unchanged; the AETHONE bridge turns it off unless the
// start configuration asks for it (owner decision F-5 in RESEARCH.md).
package guardian

import "sync/atomic"

var doubledPathRetryOff atomic.Bool

// SetDoubledPathRetry enables (true, upstream default) or disables the
// doubled-path retry after HTTP 451.
func SetDoubledPathRetry(on bool) { doubledPathRetryOff.Store(!on) }

// DoubledPathRetryEnabled reports the current setting.
func DoubledPathRetryEnabled() bool { return !doubledPathRetryOff.Load() }
