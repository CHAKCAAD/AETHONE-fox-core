// SPDX-License-Identifier: GPL-3.0-only
//
// fakemozilla — TEST-ONLY loopback fake of FxA + Guardian + the CONNECT
// proxy (internal/fakemozilla). Not part of libfoxcore.so, never shipped.
//
//	fakemozilla -gen DIR                       write a per-run test CA + leaf into DIR
//	fakemozilla -certs DIR [-cp A] [-proxy A] [-ctl A]   serve (loopback addresses only)
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/CHAKCAAD/AETHONE-fox-core/internal/fakemozilla"
)

func main() {
	gen := flag.String("gen", "", "generate ca.pem/leaf.pem/leaf.key into this directory and exit")
	certs := flag.String("certs", "", "directory with leaf.pem + leaf.key")
	cp := flag.String("cp", "127.0.0.1:18443", "control plane (HTTPS) listen address")
	proxy := flag.String("proxy", "127.0.0.1:18444", "CONNECT proxy (TLS) listen address")
	ctl := flag.String("ctl", "127.0.0.1:18445", "control endpoint (plain HTTP) listen address")
	flag.Parse()
	if *gen != "" {
		if err := fakemozilla.GenerateCA(*gen); err != nil {
			log.Fatal(err)
		}
		fmt.Println("generated", filepath.Join(*gen, "ca.pem"))
		return
	}
	if *certs == "" {
		log.Fatal("-certs DIR or -gen DIR required")
	}
	cert, err := os.ReadFile(filepath.Join(*certs, "leaf.pem"))
	if err != nil {
		log.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(*certs, "leaf.key"))
	if err != nil {
		log.Fatal(err)
	}
	s, err := fakemozilla.Start(fakemozilla.Config{CPAddr: *cp, ProxyAddr: *proxy, CtlAddr: *ctl, CertPEM: cert, KeyPEM: key})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("fakemozilla ready cp=%s proxy=%s ctl=%s\n", s.CPAddr(), s.ProxyAddr(), s.CtlAddr())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	s.Close()
}
