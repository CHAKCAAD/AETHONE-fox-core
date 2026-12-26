// SPDX-License-Identifier: GPL-3.0-only
package host

import (
	"io"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/fixture"
)

// TestMeasureGuardianFootprint is an opt-in, indicative measurement on the
// build host (FOX_MEASURE=1): Go heap/sys after start and with 64 open
// tunnels, and bulk throughput through the local fixture proxy (loopback,
// so it measures the core's CPU cost, not a network). Not an Android figure.
func TestMeasureGuardianFootprint(t *testing.T) {
	if os.Getenv("FOX_MEASURE") != "1" {
		t.Skip("set FOX_MEASURE=1")
	}
	mem := func() (heap, sys uint64) {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapInuse >> 10, m.Sys >> 10
	}
	h0, s0 := mem()
	m := fixture.New(t)
	st := mustStart(t, guardianCfg(m, refreshCred(fixture.RefreshToken), ""))
	h1, s1 := mem()
	var conns []io.ReadWriteCloser
	for i := 0; i < 64; i++ {
		c, rep := socksConnect(t, st.Listen, fixture.EchoHost, 443)
		if rep != 0 {
			t.Fatalf("rep %d", rep)
		}
		echoRoundTrip(t, c, "x")
		conns = append(conns, c)
	}
	h2, s2 := mem()
	for _, c := range conns {
		c.Close()
	}
	c, _ := socksConnect(t, st.Listen, fixture.EchoHost, 443)
	defer c.Close()
	buf := make([]byte, 32<<10)
	const total = 256 << 20
	var cpu0 = cpuTime()
	t0 := time.Now()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		got := 0
		rb := make([]byte, 64<<10)
		for got < total {
			n, err := c.Read(rb)
			if err != nil {
				return
			}
			got += n
		}
	}()
	for sent := 0; sent < total; sent += len(buf) {
		if _, err := c.Write(buf); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	el := time.Since(t0)
	cpu := cpuTime() - cpu0
	t.Logf("go heap_inuse/sys KiB: baseline %d/%d, after start %d/%d, 64 tunnels %d/%d", h0, s0, h1, s1, h2, s2)
	t.Logf("echo 256 MiB up+down through core+fixture (one process, loopback): %s = %.0f MiB/s each way, process CPU %s",
		el.Round(time.Millisecond), float64(total>>20)/el.Seconds(), cpu.Round(time.Millisecond))
}
