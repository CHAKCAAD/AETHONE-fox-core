// SPDX-License-Identifier: GPL-3.0-only
package host

import (
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const goodCfg = `{"listen_host":"127.0.0.1","listen_port":0,"socks_username":"user-abcdef01","socks_password":"pass-0123456789abcdef"}`

func TestStartStopStatus(t *testing.T) {
	t.Cleanup(func() { Stop() })
	st := Start([]byte(goodCfg))
	if !st.OK || st.State != "running" || st.Listen == "" || !st.TCPOnly || st.API != APILevel || st.Engine != "fox" {
		t.Fatalf("start: %+v", st)
	}
	if again := Start([]byte(goodCfg)); again.OK {
		t.Fatal("second Start while running must fail")
	}
	c, err := net.DialTimeout("tcp4", st.Listen, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write([]byte{5, 1, 0})
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil || r[1] != 0xFF {
		t.Fatalf("listener must refuse no-auth: %v %v", r, err)
	}
	c.Close()
	if s := CurrentStatus(); s.State != "running" {
		t.Fatalf("status %+v", s)
	}
	if s := Stop(); !s.OK || s.State != "stopped" {
		t.Fatalf("stop %+v", s)
	}
	if s := Stop(); !s.OK {
		t.Fatal("Stop must be idempotent")
	}
}

func TestConfigValidation(t *testing.T) {
	t.Cleanup(func() { Stop() })
	bad := []string{
		`{}`,
		`not json`,
		`{"listen_host":"0.0.0.0","listen_port":0,"socks_username":"user-abcdef01","socks_password":"pass-0123456789abcdef"}`,
		`{"listen_host":"127.0.0.1","listen_port":0,"socks_username":"","socks_password":"pass-0123456789abcdef"}`,
		`{"listen_host":"127.0.0.1","listen_port":0,"socks_password":"pass-0123456789abcdef"}`,
		`{"listen_host":"127.0.0.1","listen_port":0,"socks_username":"user-abcdef01","socks_password":"short"}`,
		`{"listen_host":"127.0.0.1","listen_port":70000,"socks_username":"user-abcdef01","socks_password":"pass-0123456789abcdef"}`,
		`{"listen_host":"127.0.0.1","listen_port":0,"socks_username":"user-abcdef01","socks_password":"pass-0123456789abcdef","udp":true}`,
	}
	for _, b := range bad {
		if st := Start([]byte(b)); st.OK {
			Stop()
			t.Errorf("accepted bad config %s", b)
		}
	}
}

func TestStatusNeverLeaksCredentials(t *testing.T) {
	t.Cleanup(func() { Stop() })
	st := Start([]byte(goodCfg))
	js := JSON(st)
	if strings.Contains(js, "pass-0123456789abcdef") || strings.Contains(js, "user-abcdef01") {
		t.Fatalf("credentials leaked: %s", js)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(js), &m); err != nil {
		t.Fatal(err)
	}
}

// The AETHONE loopback gate user ("aethone", 7 bytes) must be accepted: the
// session secret, not the username, carries the entropy (RFC 1929 1..255).
func TestGateUsernameAccepted(t *testing.T) {
	t.Cleanup(func() { Stop() })
	cfg := `{"listen_host":"127.0.0.1","listen_port":0,"socks_username":"aethone","socks_password":"` +
		strings.Repeat("ab", 32) + `"}`
	st := Start([]byte(cfg))
	if !st.OK {
		t.Fatalf("gate username refused: %s", JSON(st))
	}
	if js := JSON(st); strings.Contains(js, strings.Repeat("ab", 32)) {
		t.Fatalf("gate secret leaked: %s", js)
	}
	Stop()
	long := `{"listen_host":"127.0.0.1","listen_port":0,"socks_username":"` + strings.Repeat("u", 256) +
		`","socks_password":"pass-0123456789abcdef"}`
	if st := Start([]byte(long)); st.OK {
		Stop()
		t.Fatal("accepted a 256-byte username (RFC 1929 max is 255)")
	}
}
