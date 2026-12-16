// SPDX-License-Identifier: GPL-3.0-only
//
// foxsign — key generation, manifest assembly, signing and verification for
// Fox core releases.
//
//	foxsign keygen   -out DIR                      # writes DIR/<key_id>.key.pem (0600) + DIR/<key_id>.pub.pem
//	foxsign manifest -key-id ID -serial N -version V -expires-days D \
//	                 -base-url https://…/download/vX -min-api 24 -min-app 8 \
//	                 -repo URL -commit SHA -upstream REF \
//	                 -artifact arm64-v8a=dist/arm64-v8a/libfoxcore.so [...] -out fox-manifest.json
//	foxsign sign     -key KEY.pem -in fox-manifest.json -out fox-manifest.json.sig
//	foxsign verify   -pub PUB.pem [-pub PUB2.pem] -in fox-manifest.json -sig fox-manifest.json.sig -abi arm64-v8a
//	foxsign pubinfo  -pub PUB.pem                  # key id + base64 SPKI DER (for pinning in the app)
//
// The private key is read from a file path only (in CI: a 0600 temp file
// written from a secret and removed afterwards). It is never printed.
package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/manifest"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "foxsign: "+f+"\n", a...)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		die("usage: foxsign keygen|manifest|sign|verify|pubinfo ...")
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "keygen":
		keygen(args)
	case "manifest":
		mkManifest(args)
	case "sign":
		sign(args)
	case "verify":
		verify(args)
	case "pubinfo":
		pubinfo(args)
	default:
		die("unknown command %q", cmd)
	}
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "output directory (must be outside any git repo)")
	_ = fs.Parse(args)
	if *out == "" {
		die("-out required")
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		die("%v", err)
	}
	priv, pub, id, err := manifest.GenerateKey()
	if err != nil {
		die("%v", err)
	}
	if err := os.WriteFile(filepath.Join(*out, id+".key.pem"), priv, 0o600); err != nil {
		die("%v", err)
	}
	if err := os.WriteFile(filepath.Join(*out, id+".pub.pem"), pub, 0o644); err != nil {
		die("%v", err)
	}
	fmt.Println(id)
}

func fileSHA(path string) (string, int64) {
	f, err := os.Open(path)
	if err != nil {
		die("%v", err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		die("%v", err)
	}
	return hex.EncodeToString(h.Sum(nil)), n
}

func mkManifest(args []string) {
	fs := flag.NewFlagSet("manifest", flag.ExitOnError)
	keyID := fs.String("key-id", "", "signing key id")
	serial := fs.Int64("serial", 0, "release serial (strictly increasing)")
	version := fs.String("version", "", "core version")
	coreAPI := fs.Int("core-api", 1, "host<->core ABI level")
	days := fs.Int("expires-days", 90, "validity in days")
	issued := fs.Int64("issued-at", 0, "unix seconds (default now; set for reproducible output)")
	baseURL := fs.String("base-url", "", "https base URL of the release assets")
	minAPI := fs.Int("min-api", 24, "min Android API")
	minApp := fs.Int("min-app", 0, "min AETHONE build number")
	align := fs.Int("page-align", 16384, "verified PT_LOAD alignment")
	repo := fs.String("repo", "https://github.com/CHAKCAAD/AETHONE-fox-core", "source repo")
	commit := fs.String("commit", "", "source commit")
	upstream := fs.String("upstream", "", "upstream pin")
	out := fs.String("out", "fox-manifest.json", "output")
	var arts, revKeys multi
	var revSerials, revArts multi
	fs.Var(&arts, "artifact", "abi=path (repeatable)")
	fs.Var(&revKeys, "revoke-key", "revoked key id (repeatable)")
	fs.Var(&revSerials, "revoke-serial", "revoked serial (repeatable)")
	fs.Var(&revArts, "revoke-artifact", "revoked artifact sha256 (repeatable)")
	_ = fs.Parse(args)
	if *issued == 0 {
		*issued = time.Now().Unix()
	}
	m := &manifest.Manifest{
		Schema: manifest.Schema, Engine: manifest.Engine, KeyID: *keyID, Serial: *serial, Version: *version,
		CoreAPI: *coreAPI, IssuedAt: *issued, ExpiresAt: *issued + int64(*days)*86400,
		Source:        manifest.Source{Repo: *repo, Commit: *commit, Upstream: *upstream},
		RevokedKeyIDs: append([]string{}, revKeys...),
	}
	if len(revArts) > 0 {
		m.RevokedArtifacts = append([]string{}, revArts...)
	}
	for _, s := range revSerials {
		var n int64
		if _, err := fmt.Sscan(s, &n); err != nil {
			die("revoke-serial %q", s)
		}
		m.RevokedSerials = append(m.RevokedSerials, n)
	}
	for _, a := range arts {
		abi, path, ok := strings.Cut(a, "=")
		if !ok {
			die("artifact must be abi=path")
		}
		sum, size := fileSHA(path)
		m.Artifacts = append(m.Artifacts, manifest.Artifact{
			ABI: abi, URL: strings.TrimRight(*baseURL, "/") + "/libfoxcore-" + *version + "-" + abi + ".so",
			SHA256: sum, Size: size, MinAPI: *minAPI, MinAppVersion: *minApp, PageAlign: *align,
		})
	}
	if err := m.Validate(); err != nil {
		die("invalid manifest: %v", err)
	}
	raw, err := manifest.Encode(m)
	if err != nil {
		die("%v", err)
	}
	if err := os.WriteFile(*out, raw, 0o644); err != nil {
		die("%v", err)
	}
}

func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "PKCS#8 PEM private key file")
	in := fs.String("in", "fox-manifest.json", "manifest bytes to sign")
	out := fs.String("out", "fox-manifest.json.sig", "envelope output")
	_ = fs.Parse(args)
	kb, err := os.ReadFile(*keyPath)
	if err != nil {
		die("%v", err)
	}
	k, err := manifest.ParsePrivate(kb)
	if err != nil {
		die("%v", err)
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		die("%v", err)
	}
	if len(raw) > manifest.MaxBytes {
		die("manifest too large")
	}
	id, _ := manifest.KeyID(&k.PublicKey)
	if !strings.Contains(string(raw), `"key_id":"`+id+`"`) {
		die("manifest key_id does not match signing key %s", id)
	}
	env, err := manifest.Sign(raw, k)
	if err != nil {
		die("%v", err)
	}
	if err := os.WriteFile(*out, env, 0o644); err != nil {
		die("%v", err)
	}
	fmt.Println(id)
}

func verify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	var pubs multi
	fs.Var(&pubs, "pub", "pinned public key PEM (repeatable)")
	in := fs.String("in", "fox-manifest.json", "manifest")
	sigPath := fs.String("sig", "fox-manifest.json.sig", "envelope")
	abi := fs.String("abi", "arm64-v8a", "device ABI")
	sdk := fs.Int("sdk", 36, "device API")
	app := fs.Int("app", 1_000_000, "app build")
	minSerial := fs.Int64("min-serial", 0, "anti-downgrade floor")
	_ = fs.Parse(args)
	pinned := map[string]*ecdsa.PublicKey{}
	for _, p := range pubs {
		b, err := os.ReadFile(p)
		if err != nil {
			die("%v", err)
		}
		k, err := manifest.ParsePublic(b)
		if err != nil {
			die("%v", err)
		}
		id, _ := manifest.KeyID(k)
		pinned[id] = k
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		die("%v", err)
	}
	env, err := os.ReadFile(*sigPath)
	if err != nil {
		die("%v", err)
	}
	m, a, err := manifest.Verify(raw, env, manifest.Policy{Pinned: pinned, MinAcceptSerial: *minSerial, Now: time.Now(),
		ABIs: []string{*abi}, SDKInt: *sdk, AppBuild: *app})
	if err != nil {
		die("VERIFY FAILED: %v", err)
	}
	fmt.Printf("OK serial=%d version=%s key=%s abi=%s sha256=%s size=%d\n", m.Serial, m.Version, m.KeyID, a.ABI, a.SHA256, a.Size)
}

func pubinfo(args []string) {
	fs := flag.NewFlagSet("pubinfo", flag.ExitOnError)
	p := fs.String("pub", "", "public key PEM")
	_ = fs.Parse(args)
	b, err := os.ReadFile(*p)
	if err != nil {
		die("%v", err)
	}
	k, err := manifest.ParsePublic(b)
	if err != nil {
		die("%v", err)
	}
	der, _ := x509.MarshalPKIXPublicKey(k)
	id, _ := manifest.KeyID(k)
	fmt.Printf("key_id=%s\nspki_b64=%s\n", id, base64.StdEncoding.EncodeToString(der))
}
