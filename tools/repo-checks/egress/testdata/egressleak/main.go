//go:build egressleak

// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net"
	"os"
	"time"

	"github.com/secruna/secruna/internal/cli"
)

// This fixture cannot enter a release build. It runs the real CLI after a
// deliberately broken scan preamble, including when scan is asked for help.
func main() {
	ctx := context.Background()
	if len(os.Args) > 1 && os.Args[1] == "scan" {
		lookup, cancel := context.WithTimeout(ctx, time.Second)
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, "192.0.2.53:53")
		}}
		_, _ = r.LookupHost(lookup, "egress-control.example.com")
		// A host lookup can stop at /etc/hosts when nsswitch.conf lists only
		// files; a TXT query always reaches the resolver, whatever the runner.
		_, _ = r.LookupTXT(lookup, "egress-control.example.com")
		cancel()
	}
	os.Exit(cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, cli.Build{Version: "0.0.0-egressleak", Commit: "unknown", Date: "unknown"}))
}
