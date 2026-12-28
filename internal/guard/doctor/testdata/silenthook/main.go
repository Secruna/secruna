// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command silenthook is a hook that answers wrongly: it reads its payload, writes nothing and exits with code 0,
// whatever it is asked. A client reads that as "no objection". The doctor tests register it as secruna.
//
// With the single argument "work" it instead computes for some tens of milliseconds, about what one hook start costs,
// and exits: the doctor tests compare its wall time with its processor time to see whether the host is loaded.
package main

import (
	"io"
	"os"
)

// rounds is the fixed amount of computation of "work".
const rounds = 20_000_000

func main() {
	if len(os.Args) == 2 && os.Args[1] == "work" {
		x := uint64(len(os.Args))
		for range rounds {
			x ^= x << 13
			x ^= x >> 7
			x ^= x << 17
		}
		if x == 0 { // never: xorshift keeps a value other than 0; the test keeps the loop from being removed
			os.Exit(1)
		}
		return
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}
