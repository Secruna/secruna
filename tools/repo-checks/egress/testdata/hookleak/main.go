//go:build egressleak

// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net"
	"os"
	"slices"
	"time"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/hook"
)

// This fixture cannot enter a release build. It is the real binary except
// that a hook invoked with --client first queries a resolver at the fixed
// documentation address 192.0.2.53, so only the hook corpus run sees it.
func main() {
	ctx := context.Background()
	if len(os.Args) > 2 && os.Args[1] == "guard" && os.Args[2] == "hook" {
		if slices.Contains(os.Args, "--client") {
			lookup, cancel := context.WithTimeout(ctx, time.Second)
			r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, "192.0.2.53:53")
			}}
			_, _ = r.LookupTXT(lookup, "hook-control.example.com")
			cancel()
		}
		hook.Main(os.Args[3:], os.Getenv, "0.0.0-egressleak")
	}
	os.Exit(cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, cli.Build{Version: "0.0.0-egressleak", Commit: "unknown", Date: "unknown"}))
}
