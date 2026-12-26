// Vendored subset of github.com/armanlife/arman-vpn-client/core at
// dbceb19e266d6e771a42dd1f144bc6d3a4e39dcc (v1.0.24). This go.mod is NOT the
// upstream file: it lists only the requirements of the vendored packages
// (see ../../../UPSTREAM.json "adaptations").
module github.com/armanlife/arman-vpn-client/core

go 1.27.2

require (
	github.com/quic-go/quic-go v0.59.0
	github.com/refraction-networking/utls v1.8.2
	golang.org/x/crypto v0.57.0
	golang.org/x/net v0.59.0
	golang.org/x/sys v0.48.0
)

require (
	github.com/andybalholm/brotli v1.0.6 // indirect
	github.com/klauspost/compress v1.17.4 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/text v0.42.0 // indirect
)
