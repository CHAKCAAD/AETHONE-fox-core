// SPDX-License-Identifier: GPL-3.0-only

//go:build foxharness

// TEST-ONLY. Compiled into libfoxcore.so only with `go build -tags
// foxharness` (scripts/build-harness-android.sh), never by the release build
// (scripts/build-android.sh / release-core.yml, which pass no tags). It points
// the core's control plane and upstream trust at a loopback fake Mozilla
// (internal/harness, internal/fakemozilla). Both values are stamped at build
// time; an empty or non-loopback value fails closed (deny-all control plane,
// empty upstream roots).
package main

import "github.com/CHAKCAAD/AETHONE-fox-core/internal/harness"

var (
	// harnessCA is the run's test CA (PEM, base64) — -X main.harnessCA=...
	harnessCA string
	// harnessCP is the fake's control-plane address — -X main.harnessCP=127.0.0.1:18443
	harnessCP string
)

func init() { _ = harness.InstallFromBuild(harnessCA, harnessCP) }
