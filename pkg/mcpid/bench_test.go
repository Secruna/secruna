// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"strings"
	"testing"
)

// BenchmarkLaunchID measures one identity per kind of entry: package launchers, a command
// outside the system directories, remote URLs, and long non-ASCII and reference-heavy arguments.
func BenchmarkLaunchID(b *testing.B) {
	type input struct {
		name string
		e    Entry
		c    Context
	}
	var inputs []input
	for _, id := range []string{"npx-pinned", "npx-secret-arg", "docker-volume", "home-binary", "http-query-credential", "http-idn"} {
		e, c := vectorByID(b, id).entry()
		inputs = append(inputs, input{id, e, c})
	}
	inputs = append(
		inputs,
		input{"long-non-ascii", Entry{Command: "server", Args: []string{strings.Repeat("日本語é", 4096)}}, Context{}},
		input{"many-references", Entry{Command: "server", Args: []string{strings.Repeat("${env:A}%B%$C ", 1024)}}, Context{}},
	)
	for _, in := range inputs {
		b.Run(in.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := LaunchID(in.e, in.c); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
