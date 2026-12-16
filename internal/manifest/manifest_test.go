// SPDX-License-Identifier: GPL-3.0-only
package manifest

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var now = time.Unix(1_800_000_000, 0)

func key(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, _, id, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParsePrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	return k, id
}

func sample(id string) *Manifest {
	return &Manifest{
		Schema: 1, Engine: "fox", KeyID: id, Serial: 5, Version: "0.1.0-poc", CoreAPI: 1,
		IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 3600,
		Source: Source{Repo: "https://github.com/CHAKCAAD/AETHONE-fox-core", Commit: strings.Repeat("a", 40), Upstream: "armanlife/arman-vpn-client@dbceb19e266d6e771a42dd1f144bc6d3a4e39dcc"},
		Artifacts: []Artifact{
			{ABI: "arm64-v8a", URL: "https://example.invalid/a.so", SHA256: strings.Repeat("0", 64), Size: 10, MinAPI: 24, MinAppVersion: 8, PageAlign: 16384},
			{ABI: "x86_64", URL: "https://example.invalid/x.so", SHA256: strings.Repeat("1", 64), Size: 10, MinAPI: 29, MinAppVersion: 8, PageAlign: 16384},
		},
	}
}

func policy(k *ecdsa.PrivateKey, id string) Policy {
	return Policy{Pinned: map[string]*ecdsa.PublicKey{id: &k.PublicKey}, RevokedKeyIDs: map[string]bool{}, MinAcceptSerial: 5, Now: now,
		ABIs: []string{"arm64-v8a"}, SDKInt: 29, AppBuild: 8, SupportedCoreAPI: map[int]bool{1: true}}
}

func signed(t *testing.T, k *ecdsa.PrivateKey, m *Manifest) ([]byte, []byte) {
	t.Helper()
	raw, err := Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Sign(raw, k)
	if err != nil {
		t.Fatal(err)
	}
	return raw, env
}

func TestCanonicalEncodingIsStable(t *testing.T) {
	_, id := key(t)
	a, _ := Encode(sample(id))
	b, _ := Encode(sample(id))
	if !bytes.Equal(a, b) || bytes.HasSuffix(a, []byte("\n")) || bytes.Contains(a, []byte(" ")) {
		t.Fatalf("non canonical: %s", a)
	}
	if !bytes.HasPrefix(a, []byte(`{"schema":1,"engine":"fox","key_id":`)) {
		t.Fatalf("field order: %s", a)
	}
}

func TestGoodSignature(t *testing.T) {
	k, id := key(t)
	raw, env := signed(t, k, sample(id))
	m, a, err := Verify(raw, env, policy(k, id))
	if err != nil || m.Serial != 5 || a.ABI != "arm64-v8a" {
		t.Fatalf("%v %+v", err, a)
	}
}

func TestRejections(t *testing.T) {
	k, id := key(t)
	other, otherID := key(t)
	raw, env := signed(t, k, sample(id))

	cases := map[string]func() ([]byte, []byte, Policy){
		"tampered bytes": func() ([]byte, []byte, Policy) {
			r := bytes.Replace(raw, []byte(`"serial":5`), []byte(`"serial":6`), 1)
			return r, env, policy(k, id)
		},
		"whitespace re-serialisation": func() ([]byte, []byte, Policy) {
			var v any
			_ = json.Unmarshal(raw, &v)
			r, _ := json.MarshalIndent(v, "", " ")
			return r, env, policy(k, id)
		},
		"bad signature (other key, same id)": func() ([]byte, []byte, Policy) {
			_, e := signed(t, other, sample(id))
			var ev Envelope
			_ = json.Unmarshal(e, &ev)
			ev.KeyID = id
			e2, _ := json.Marshal(ev)
			return raw, e2, policy(k, id)
		},
		"wrong key id": func() ([]byte, []byte, Policy) {
			r, e := signed(t, other, sample(otherID))
			return r, e, policy(k, id)
		},
		"revoked key (pinned list)": func() ([]byte, []byte, Policy) {
			p := policy(k, id)
			p.RevokedKeyIDs[id] = true
			return raw, env, p
		},
		"expired": func() ([]byte, []byte, Policy) {
			p := policy(k, id)
			p.Now = now.Add(2 * time.Hour)
			return raw, env, p
		},
		"downgrade": func() ([]byte, []byte, Policy) {
			p := policy(k, id)
			p.MinAcceptSerial = 6
			return raw, env, p
		},
		"revoked serial": func() ([]byte, []byte, Policy) {
			m := sample(id)
			m.RevokedSerials = []int64{5}
			r, e := signed(t, k, m)
			return r, e, policy(k, id)
		},
		"abi mismatch": func() ([]byte, []byte, Policy) {
			p := policy(k, id)
			p.ABIs = []string{"armeabi-v7a"}
			return raw, env, p
		},
		"min_api": func() ([]byte, []byte, Policy) {
			p := policy(k, id)
			p.SDKInt = 23
			return raw, env, p
		},
		"min_app_version": func() ([]byte, []byte, Policy) {
			p := policy(k, id)
			p.AppBuild = 7
			return raw, env, p
		},
		"key_id mismatch inside manifest": func() ([]byte, []byte, Policy) {
			m := sample(otherID)
			r, _ := Encode(m)
			e, _ := Sign(r, k)
			return r, e, policy(k, id)
		},
	}
	for name, f := range cases {
		r, e, p := f()
		if _, _, err := Verify(r, e, p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidateRejectsHTTPAndLowAlign(t *testing.T) {
	_, id := key(t)
	m := sample(id)
	m.Artifacts[0].URL = "http://x/a.so"
	if m.Validate() == nil {
		t.Error("http url accepted")
	}
	m = sample(id)
	m.Artifacts[0].PageAlign = 4096
	if m.Validate() == nil {
		t.Error("4 KB alignment accepted")
	}
}

func TestRevokedArtifactsOptionalAndValidated(t *testing.T) {
	m := &Manifest{
		Schema: Schema, Engine: Engine, KeyID: "fox-0123456789abcdef", Serial: 2, Version: "v", CoreAPI: 1,
		IssuedAt: 1, ExpiresAt: 2,
		Artifacts: []Artifact{{ABI: "arm64-v8a", URL: "https://x/a.so", SHA256: strings.Repeat("a", 64), Size: 1, MinAPI: 24, PageAlign: 16384}},
	}
	raw, err := Encode(m)
	if err != nil || bytes.Contains(raw, []byte("revoked_artifacts")) {
		t.Fatalf("empty revoked_artifacts must be omitted: %v %s", err, raw)
	}
	m.RevokedArtifacts = []string{strings.Repeat("b", 64)}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, _ = Encode(m)
	if !bytes.HasSuffix(raw, []byte(`,"revoked_artifacts":["`+strings.Repeat("b", 64)+`"]}`)) {
		t.Fatalf("canonical position: %s", raw)
	}
	m.RevokedArtifacts = []string{"nothex"}
	if m.Validate() == nil {
		t.Fatal("non-hex revoked artifact accepted")
	}
	m.RevokedArtifacts = []string{strings.Repeat("a", 64)}
	if m.Validate() == nil {
		t.Fatal("self-revocation accepted")
	}
}
