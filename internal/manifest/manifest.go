// SPDX-License-Identifier: GPL-3.0-only
//
// Package manifest defines the signed Fox core manifest (schema 1) and the
// ECDSA-P256 signing / verification shared by tools/foxsign and the tests.
//
// Wire format
//
//	fox-manifest.json      canonical JSON bytes (this package's Encode)
//	fox-manifest.json.sig  {"alg":"ECDSA_P256_SHA256","key_id":"…","sig":"<base64 ASN.1 DER>"}
//
// The signature covers EXACTLY the bytes of fox-manifest.json as published.
// Verifiers check the signature over the raw downloaded bytes and only then
// parse them; nothing is ever re-serialised before verification.
//
// Key id = "fox-" + first 16 hex chars of SHA-256(SubjectPublicKeyInfo DER).
package manifest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	Schema   = 1
	Engine   = "fox"
	Alg      = "ECDSA_P256_SHA256"
	MaxBytes = 64 * 1024
)

// Artifact is one per-ABI library.
type Artifact struct {
	ABI           string `json:"abi"`
	URL           string `json:"url"`
	SHA256        string `json:"sha256"`
	Size          int64  `json:"size"`
	MinAPI        int    `json:"min_api"`
	MinAppVersion int    `json:"min_app_version"`
	PageAlign     int    `json:"page_align"`
}

// Source records the corresponding source of the release (GPL-3.0 §6).
type Source struct {
	Repo     string `json:"repo"`
	Commit   string `json:"commit"`
	Upstream string `json:"upstream"`
}

// Manifest schema 1. Field order is the canonical serialisation order.
type Manifest struct {
	Schema         int        `json:"schema"`
	Engine         string     `json:"engine"`
	KeyID          string     `json:"key_id"`
	Serial         int64      `json:"serial"`
	Version        string     `json:"version"`
	CoreAPI        int        `json:"core_api"`
	IssuedAt       int64      `json:"issued_at"`
	ExpiresAt      int64      `json:"expires_at"`
	Source         Source     `json:"source"`
	RevokedKeyIDs  []string   `json:"revoked_key_ids"`
	RevokedSerials []int64    `json:"revoked_serials"`
	Artifacts      []Artifact `json:"artifacts"`
	// RevokedArtifacts lists sha256 values of earlier artifacts the owner
	// revokes (app: permanent reject, only because it is inside the signed
	// bytes). Optional: omitted when empty, so schema-1 manifests without it
	// keep their exact canonical bytes.
	RevokedArtifacts []string `json:"revoked_artifacts,omitempty"`
}

// Envelope is the detached signature file.
type Envelope struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	Sig   string `json:"sig"`
}

var (
	reHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reKeyID = regexp.MustCompile(`^fox-[0-9a-f]{16}$`)
	ABIs    = map[string]bool{"arm64-v8a": true, "armeabi-v7a": true, "x86_64": true}
)

// Encode produces the canonical bytes: struct field order, no insignificant
// whitespace, no HTML escaping, no trailing newline.
func Encode(m *Manifest) ([]byte, error) {
	if m.RevokedKeyIDs == nil {
		m.RevokedKeyIDs = []string{}
	}
	if m.RevokedSerials == nil {
		m.RevokedSerials = []int64{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Validate checks the structural rules a signer must never violate.
func (m *Manifest) Validate() error {
	if m.Schema != Schema || m.Engine != Engine {
		return errors.New("schema/engine")
	}
	if !reKeyID.MatchString(m.KeyID) {
		return errors.New("key_id format")
	}
	if m.Serial < 1 || m.Version == "" || m.CoreAPI < 1 {
		return errors.New("serial/version/core_api")
	}
	if m.ExpiresAt <= m.IssuedAt {
		return errors.New("expires_at must be after issued_at")
	}
	if len(m.Artifacts) == 0 {
		return errors.New("no artifacts")
	}
	if len(m.RevokedArtifacts) > 256 {
		return errors.New("too many revoked_artifacts")
	}
	revoked := map[string]bool{}
	for _, r := range m.RevokedArtifacts {
		if !reHex64.MatchString(r) {
			return fmt.Errorf("revoked_artifacts: %q is not a sha256", r)
		}
		revoked[r] = true
	}
	seen := map[string]bool{}
	for _, a := range m.Artifacts {
		if revoked[a.SHA256] {
			return fmt.Errorf("artifact %s: manifest revokes its own artifact", a.ABI)
		}
		if !ABIs[a.ABI] || seen[a.ABI] {
			return fmt.Errorf("abi %q unknown or duplicated", a.ABI)
		}
		seen[a.ABI] = true
		if !strings.HasPrefix(a.URL, "https://") {
			return fmt.Errorf("artifact %s: url must be https", a.ABI)
		}
		if !reHex64.MatchString(a.SHA256) || a.Size <= 0 || a.MinAPI < 21 || a.MinAppVersion < 0 {
			return fmt.Errorf("artifact %s: sha256/size/min_api/min_app_version", a.ABI)
		}
		if a.PageAlign < 16384 {
			return fmt.Errorf("artifact %s: page_align must be >= 16384", a.ABI)
		}
	}
	return nil
}

// KeyID derives the key id of a public key.
func KeyID(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(der)
	return "fox-" + hex.EncodeToString(h[:8]), nil
}

// GenerateKey creates a P-256 key pair: PKCS#8 PEM private, SPKI PEM public.
func GenerateKey() (privPEM, pubPEM []byte, keyID string, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return
	}
	p8, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return
	}
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return
	}
	keyID, err = KeyID(&k.PublicKey)
	privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	return
}

// ParsePrivate reads a PKCS#8 (or SEC1 "EC PRIVATE KEY") P-256 PEM.
func ParsePrivate(b []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM block")
	}
	var k *ecdsa.PrivateKey
	switch blk.Type {
	case "PRIVATE KEY":
		any, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		var ok bool
		if k, ok = any.(*ecdsa.PrivateKey); !ok {
			return nil, errors.New("not an ECDSA key")
		}
	case "EC PRIVATE KEY":
		var err error
		if k, err = x509.ParseECPrivateKey(blk.Bytes); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unexpected PEM type %q", blk.Type)
	}
	if k.Curve != elliptic.P256() {
		return nil, errors.New("key is not P-256")
	}
	return k, nil
}

// ParsePublic reads an SPKI PEM P-256 public key.
func ParsePublic(b []byte) (*ecdsa.PublicKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, errors.New("no PUBLIC KEY PEM block")
	}
	any, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	k, ok := any.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() {
		return nil, errors.New("not a P-256 public key")
	}
	return k, nil
}

// Sign signs exactly `raw` and returns the envelope bytes (one-line JSON).
func Sign(raw []byte, k *ecdsa.PrivateKey) ([]byte, error) {
	id, err := KeyID(&k.PublicKey)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(raw)
	sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		return nil, err
	}
	return json.Marshal(Envelope{Alg: Alg, KeyID: id, Sig: base64.StdEncoding.EncodeToString(sig)})
}

// Policy is the client-side verification context (mirrors the Kotlin verifier).
type Policy struct {
	Pinned           map[string]*ecdsa.PublicKey
	RevokedKeyIDs    map[string]bool
	MinAcceptSerial  int64 // highest serial accepted so far (anti-downgrade)
	Now              time.Time
	ABIs             []string // device preference order
	SDKInt, AppBuild int
	SupportedCoreAPI map[int]bool
}

// Verify verifies raw manifest bytes + envelope and selects the artifact.
func Verify(raw, env []byte, p Policy) (*Manifest, *Artifact, error) {
	if len(raw) == 0 || len(raw) > MaxBytes {
		return nil, nil, errors.New("manifest size")
	}
	var e Envelope
	if err := json.Unmarshal(env, &e); err != nil {
		return nil, nil, fmt.Errorf("envelope: %w", err)
	}
	if e.Alg != Alg {
		return nil, nil, errors.New("unsupported alg")
	}
	if p.RevokedKeyIDs[e.KeyID] {
		return nil, nil, errors.New("key revoked")
	}
	pub := p.Pinned[e.KeyID]
	if pub == nil {
		return nil, nil, errors.New("unknown key id")
	}
	sig, err := base64.StdEncoding.DecodeString(e.Sig)
	if err != nil {
		return nil, nil, errors.New("sig encoding")
	}
	h := sha256.Sum256(raw)
	if !ecdsa.VerifyASN1(pub, h[:], sig) {
		return nil, nil, errors.New("bad signature")
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, nil, fmt.Errorf("manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, nil, err
	}
	if m.KeyID != e.KeyID {
		return nil, nil, errors.New("key_id mismatch between manifest and signature")
	}
	for _, r := range m.RevokedKeyIDs {
		if r == e.KeyID {
			return nil, nil, errors.New("manifest revokes its own key")
		}
	}
	if p.Now.Unix() >= m.ExpiresAt {
		return nil, nil, errors.New("manifest expired")
	}
	if m.Serial < p.MinAcceptSerial {
		return nil, nil, errors.New("downgrade")
	}
	for _, s := range m.RevokedSerials {
		if s == m.Serial {
			return nil, nil, errors.New("serial revoked")
		}
	}
	if p.SupportedCoreAPI != nil && !p.SupportedCoreAPI[m.CoreAPI] {
		return nil, nil, errors.New("core_api unsupported")
	}
	for _, abi := range p.ABIs {
		for i := range m.Artifacts {
			a := &m.Artifacts[i]
			if a.ABI != abi {
				continue
			}
			if p.SDKInt < a.MinAPI {
				return nil, nil, errors.New("android too old")
			}
			if p.AppBuild < a.MinAppVersion {
				return nil, nil, errors.New("app too old")
			}
			return &m, a, nil
		}
	}
	return nil, nil, errors.New("no artifact for device ABI")
}
