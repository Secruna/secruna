// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"

	"github.com/secruna/secruna/tools/repo-checks/reproduce"
)

func main() {
	os.Exit(reproduce.Main(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}
