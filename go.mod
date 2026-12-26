module github.com/CHAKCAAD/AETHONE-fox-core

// Pinned to the same Go release line the upstream pin (Arman VPN v1.0.24,
// core/go.mod) uses.
go 1.27.2

// The Guardian engine is a vendored subset of Arman VPN core (GPL-3.0) at
// dbceb19e266d6e771a42dd1f144bc6d3a4e39dcc, kept as its own module under
// third_party/ so the upstream files stay byte-identical (UPSTREAM.json).
require github.com/armanlife/arman-vpn-client/core v0.0.0-00010101000000-000000000000

require (
	github.com/andybalholm/brotli v1.0.6 // indirect
	github.com/klauspost/compress v1.17.4 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.59.0 // indirect
	github.com/refraction-networking/utls v1.8.2 // indirect
	golang.org/x/crypto v0.57.0 // indirect
	golang.org/x/net v0.59.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/text v0.42.0 // indirect
)

replace github.com/armanlife/arman-vpn-client/core => ./third_party/arman/core
