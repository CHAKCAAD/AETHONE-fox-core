// SPDX-License-Identifier: GPL-3.0-only
//
// upstreamcheck verifies (default) or regenerates (-write) UPSTREAM.json, the
// per-file SHA-256 manifest of the code vendored from Arman VPN core under
// third_party/arman/core.
//
//	go run ./tools/upstreamcheck                       # verify, exit 1 on any mismatch
//	go run ./tools/upstreamcheck -write -arman ../arman # regenerate from a git checkout
//
// Verify checks that every file under third_party/arman/core is listed, that
// each local file still has its recorded sha256, and that every file marked
// "verbatim" has local sha256 == upstream sha256 (the bytes of
// `git show <commit>:core/<path>`). -write needs the upstream checkout to
// compute upstream hashes; it keeps the adaptation/addition notes.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const (
	commit    = "dbceb19e266d6e771a42dd1f144bc6d3a4e39dcc"
	vendorDir = "third_party/arman/core"
)

// File is one vendored file.
type File struct {
	Path           string `json:"path"` // relative to third_party/arman/core
	Status         string `json:"status"`
	UpstreamPath   string `json:"upstream_path,omitempty"`
	UpstreamSHA256 string `json:"upstream_sha256,omitempty"`
	LocalSHA256    string `json:"local_sha256"`
	Reason         string `json:"reason,omitempty"`
}

// Manifest is UPSTREAM.json.
type Manifest struct {
	Schema   int               `json:"schema"`
	Upstream json.RawMessage   `json:"upstream"`
	Layout   string            `json:"layout"`
	Statuses map[string]string `json:"statuses"`
	Excluded []Excluded        `json:"excluded"`
	Files    []File            `json:"files"`
	Notes    []string          `json:"notes,omitempty"`
}

// Excluded is an upstream file deliberately not vendored.
type Excluded struct {
	Pattern string `json:"pattern"`
	Reason  string `json:"reason"`
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func main() {
	write := flag.Bool("write", false, "regenerate UPSTREAM.json")
	arman := flag.String("arman", "", "arman-vpn-client git checkout (for -write)")
	flag.Parse()
	raw, err := os.ReadFile("UPSTREAM.json")
	if err != nil {
		fail(err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		fail(err)
	}
	if *write {
		regenerate(&m, *arman)
		out, _ := json.MarshalIndent(m, "", "  ")
		if err := os.WriteFile("UPSTREAM.json", append(out, '\n'), 0o644); err != nil {
			fail(err)
		}
		fmt.Printf("UPSTREAM.json: %d files\n", len(m.Files))
		return
	}
	errs := verify(m)
	for _, e := range errs {
		fmt.Println("FAIL:", e)
	}
	if len(errs) > 0 {
		os.Exit(1)
	}
	counts := map[string]int{}
	for _, f := range m.Files {
		counts[f.Status]++
	}
	fmt.Printf("PASS: %d vendored files (%v) match UPSTREAM.json\n", len(m.Files), counts)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(2)
}

func localFiles() []string {
	var out []string
	_ = filepath.WalkDir(vendorDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(vendorDir, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func verify(m Manifest) []string {
	var errs []string
	listed := map[string]File{}
	for _, f := range m.Files {
		listed[f.Path] = f
	}
	for _, p := range localFiles() {
		f, ok := listed[p]
		if !ok {
			errs = append(errs, "unlisted file "+p)
			continue
		}
		b, err := os.ReadFile(filepath.Join(vendorDir, p))
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		got := sum(b)
		if got != f.LocalSHA256 {
			errs = append(errs, fmt.Sprintf("%s: sha256 %s, manifest %s", p, got, f.LocalSHA256))
		}
		switch f.Status {
		case "verbatim":
			if f.UpstreamSHA256 != got {
				errs = append(errs, p+": marked verbatim but differs from upstream")
			}
		case "modified":
			if f.UpstreamSHA256 == "" || f.UpstreamSHA256 == got || f.Reason == "" {
				errs = append(errs, p+": modified file needs upstream hash and reason")
			}
		case "added":
			if f.Reason == "" {
				errs = append(errs, p+": added file needs a reason")
			}
		default:
			errs = append(errs, p+": unknown status "+f.Status)
		}
		delete(listed, p)
	}
	for p := range listed {
		errs = append(errs, "listed but missing "+p)
	}
	return errs
}

func regenerate(m *Manifest, arman string) {
	if arman == "" {
		fail(fmt.Errorf("-write needs -arman"))
	}
	old := map[string]File{}
	for _, f := range m.Files {
		old[f.Path] = f
	}
	m.Files = nil
	for _, p := range localFiles() {
		b, err := os.ReadFile(filepath.Join(vendorDir, p))
		if err != nil {
			fail(err)
		}
		f := File{Path: p, LocalSHA256: sum(b)}
		up := "core/" + p
		if p == "LICENSE" {
			up = "LICENSE"
		}
		ub, err := exec.Command("git", "-C", arman, "show", commit+":"+up).Output()
		switch {
		case err != nil:
			f.Status = "added"
			f.Reason = old[p].Reason
		case sum(ub) == f.LocalSHA256:
			f.Status, f.UpstreamPath, f.UpstreamSHA256 = "verbatim", up, sum(ub)
		default:
			f.Status, f.UpstreamPath, f.UpstreamSHA256 = "modified", up, sum(ub)
			f.Reason = old[p].Reason
		}
		if f.Reason == "" && f.Status != "verbatim" {
			f.Reason = "TODO: document"
		}
		if strings.HasSuffix(p, "go.sum") && f.Status == "added" && f.Reason == "TODO: document" {
			f.Reason = "module checksums of the vendored module's requirements (generated by go mod tidy)"
		}
		m.Files = append(m.Files, f)
	}
}
