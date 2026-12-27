// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package main

import (
	"context"
	"errors"
	"io"
)

// launchRun is not implemented here: no RSS is no measurement, so the gate fails.
func launchRun(context.Context, []string, []string, io.Writer) (run, error) {
	return run{}, errors.New("the peak RSS is read on linux and darwin only")
}

func launch(context.Context, []string) int { return 2 }
