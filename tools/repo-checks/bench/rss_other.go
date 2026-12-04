// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package main

import (
	"errors"
	"os"
)

// peakRSS is not implemented here: no RSS is no measurement, so the gate fails.
func peakRSS(*os.ProcessState) (int64, error) {
	return 0, errors.New("the peak RSS is read on linux and darwin only")
}
