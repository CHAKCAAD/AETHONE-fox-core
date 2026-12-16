// SPDX-License-Identifier: GPL-3.0-only
//
// Package host is the process-wide engine the exported C/JNI functions
// drive. It owns at most one SOCKS5 listener. All inputs and outputs are
// JSON so the JNI surface stays four strings wide.
//
// PoC contract (core_api = 1):
//
//	Start(config) -> {"ok":true,"state":"running","listen":"127.0.0.1:1823",...}
//	Stop()        -> {"ok":true,"state":"stopped"}
//	Status()      -> {"ok":true,"state":"running"|"stopped",...}
//
// Config (JSON):
//
//	{"listen_host":"127.0.0.1","listen_port":1823,
//	 "socks_username":"<per-session random, >= 8 bytes>",
//	 "socks_password":"<per-session random, >= 16 bytes>"}
//
// Credentials are mandatory and never echoed back or logged.
package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/socks5"
)

// Version is stamped at build time with -ldflags "-X .../internal/host.Version=...".
var Version = "0.0.0-dev"

// APILevel is the host<->core ABI version (manifest field core_api).
const APILevel = 1

// Engine name reported to the app and carried in the manifest.
const Engine = "fox"

// Config of a session.
type Config struct {
	ListenHost    string `json:"listen_host"`
	ListenPort    int    `json:"listen_port"`
	SocksUsername string `json:"socks_username"`
	SocksPassword string `json:"socks_password"`
}

// Status is returned by every call.
type Status struct {
	OK      bool          `json:"ok"`
	Error   string        `json:"error,omitempty"`
	State   string        `json:"state"`
	Engine  string        `json:"engine"`
	Version string        `json:"version"`
	API     int           `json:"api"`
	Listen  string        `json:"listen,omitempty"`
	TCPOnly bool          `json:"tcp_only"`
	Stats   *socks5.Stats `json:"stats,omitempty"`
}

var (
	mu     sync.Mutex
	server *socks5.Server
)

func status(ok bool, err error) Status {
	st := Status{OK: ok, State: "stopped", Engine: Engine, Version: Version, API: APILevel, TCPOnly: true}
	if err != nil {
		st.Error = err.Error()
	}
	if server != nil {
		st.State = "running"
		st.Listen = server.Addr().String()
		s := server.Stats()
		st.Stats = &s
	}
	return st
}

func parse(raw []byte) (Config, error) {
	var c Config
	dec := json.NewDecoder(bytesReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	if c.ListenHost != "127.0.0.1" {
		return c, errors.New("config: listen_host must be 127.0.0.1")
	}
	if c.ListenPort < 0 || c.ListenPort > 65535 {
		return c, errors.New("config: listen_port out of range")
	}
	if len(c.SocksUsername) < 8 || len(c.SocksUsername) > 255 {
		return c, errors.New("config: socks_username must be a per-session random value of 8..255 bytes")
	}
	if len(c.SocksPassword) < 16 || len(c.SocksPassword) > 255 {
		return c, errors.New("config: socks_password must be a per-session random value of 16..255 bytes")
	}
	return c, nil
}

// Start parses the config and starts the listener. Starting while running is
// an error (the app must Stop first); it never silently reuses old credentials.
func Start(raw []byte) Status {
	mu.Lock()
	defer mu.Unlock()
	if server != nil {
		return status(false, errors.New("already running"))
	}
	c, err := parse(raw)
	if err != nil {
		return status(false, err)
	}
	s, err := socks5.Listen(socks5.Config{Host: c.ListenHost, Port: c.ListenPort, Username: c.SocksUsername, Password: c.SocksPassword})
	if err != nil {
		return status(false, err)
	}
	server = s
	return status(true, nil)
}

// Stop closes the listener and all connections. Idempotent.
func Stop() Status {
	mu.Lock()
	defer mu.Unlock()
	if server != nil {
		_ = server.Close()
		server = nil
	}
	return status(true, nil)
}

// CurrentStatus reports the engine state.
func CurrentStatus() Status {
	mu.Lock()
	defer mu.Unlock()
	return status(true, nil)
}

// JSON renders a status (never fails for this struct).
func JSON(s Status) string {
	b, _ := json.Marshal(s)
	return string(b)
}
