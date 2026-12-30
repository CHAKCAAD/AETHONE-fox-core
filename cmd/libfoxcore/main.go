// SPDX-License-Identifier: GPL-3.0-only
//
// libfoxcore — the AETHONE Fox core as a Go c-shared library.
//
// Built with `go build -buildmode=c-shared` per Android ABI (see
// scripts/build-android.sh). The C ABI below is wrapped by jni.c into JNI
// entry points for the Kotlin object com.chakcaad.aethone.fox.FoxNative,
// which AETHONE loads with System.load() inside its dedicated ":fox" process.
//
// Every string returned by an exported function is malloc'd by Go and must
// be released with FoxFree (jni.c does this).
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/host"
)

//export FoxVersion
func FoxVersion() *C.char { return C.CString(host.Version) }

//export FoxApiLevel
func FoxApiLevel() C.int { return C.int(host.APILevel) }

//export FoxStart
func FoxStart(cfg *C.char) *C.char {
	if cfg == nil {
		return C.CString(`{"ok":false,"error":"nil config","error_code":"E_CONFIG","state":"stopped"}`)
	}
	return C.CString(host.JSON(host.Start([]byte(C.GoString(cfg)))))
}

//export FoxStop
func FoxStop() *C.char { return C.CString(host.JSON(host.Stop())) }

//export FoxStatus
func FoxStatus() *C.char { return C.CString(host.JSON(host.CurrentStatus())) }

// FoxRefresh (core_api 2) acts on a running guardian session: a new
// credential, an immediate pass renewal, or a network change.
//
//export FoxRefresh
func FoxRefresh(req *C.char) *C.char {
	if req == nil {
		return C.CString(`{"ok":false,"error":"nil request","error_code":"E_CONFIG"}`)
	}
	return C.CString(host.JSON(host.Refresh([]byte(C.GoString(req)))))
}

// FoxTakeCredential (core_api 2) returns the newest FxA refresh token the
// core holds. It is the only export whose reply carries a secret.
//
//export FoxTakeCredential
func FoxTakeCredential() *C.char { return C.CString(host.JSON(host.TakeCredential())) }

// FoxAckCredential (core_api 2, revision 2.1, capability "credential_ack")
// records that the app durably stored the token TAKE returned for
// {"instance","gen"} (docs/CORE-API-2.md §9.6). Never returns a secret.
//
//export FoxAckCredential
func FoxAckCredential(req *C.char) *C.char {
	if req == nil {
		return C.CString(`{"ok":false,"error":"nil request","error_code":"E_CONFIG"}`)
	}
	return C.CString(host.JSON(host.AckCredential([]byte(C.GoString(req)))))
}

// FoxExchangeSession (core_api 2, revision 2.2, capability
// "session_exchange") confirms an FxA session token from AETHONE's browser
// sign-in, exchanges it for a refresh token held for TAKE/ACK and ends the
// session, without starting a VPN session (docs/CORE-API-2.md §10). Blocks
// up to wait_ms. Never returns a secret.
//
//export FoxExchangeSession
func FoxExchangeSession(req *C.char) *C.char {
	if req == nil {
		return C.CString(`{"ok":false,"error":"nil request","error_code":"E_CONFIG"}`)
	}
	return C.CString(host.JSON(host.ExchangeSession([]byte(C.GoString(req)))))
}

// FoxEndSession (rev. 2.3 draft, capability "session_end", M4.6.1 local
// branch, NOT released) ends an FxA session token at FxA: the second phase
// of the two-phase sign-in, after the app's vault commit + ACK. Bounded
// (10 s). Never returns a secret.
//
//export FoxEndSession
func FoxEndSession(req *C.char) *C.char {
	if req == nil {
		return C.CString(`{"ok":false,"error":"nil request","error_code":"E_CONFIG"}`)
	}
	return C.CString(host.JSON(host.EndSession([]byte(C.GoString(req)))))
}

//export FoxFree
func FoxFree(p *C.char) { C.free(unsafe.Pointer(p)) }

// main is required by -buildmode=c-shared and never runs.
func main() {}
