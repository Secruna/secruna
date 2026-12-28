// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"os"
	"os/exec"
	"reflect"
	"runtime"
)

func waitMeasured(cmd *exec.Cmd) (int64, error) {
	err := cmd.Wait()
	return maxRSSKiB(cmd.ProcessState), err
}

// maxRSSKiB reads ru_maxrss from the platform's rusage without a build tag, in KiB; 0 (not
// measured) where the field does not exist.
func maxRSSKiB(ps *os.ProcessState) int64 {
	v := reflect.ValueOf(ps.SysUsage())
	if v.Kind() == reflect.Pointer && !v.IsNil() {
		v = v.Elem()
	}

	if v.Kind() != reflect.Struct {
		return 0
	}

	f := v.FieldByName("Maxrss")
	if !f.IsValid() || !f.CanInt() {
		return 0
	}

	return rssKiB(runtime.GOOS, f.Int())
}
