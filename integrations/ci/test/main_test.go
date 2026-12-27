// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// inheritedHome is the home directory of the person or runner that tests, read before TestMain replaces it.
var inheritedHome string //nolint:gochecknoglobals // written once by TestMain, before any test runs

// isolateHome gives this process and every process it starts a new, empty home directory and returns it: a scan in
// the home of an enrolled device uploads its result to the real Control.
func isolateHome() (string, error) {
	home, err := os.MkdirTemp("", "secruna-test-home-")
	if err != nil {
		return "", err
	}
	return home, errors.Join(os.Setenv("HOME", home), os.Setenv("USERPROFILE", home), os.Unsetenv("SECRUNA_HOME"))
}

func TestMain(m *testing.M) {
	inheritedHome, _ = os.UserHomeDir()
	home, err := isolateHome()
	if err != nil {
		fmt.Fprintln(os.Stderr, "isolate the home directory:", err)
		os.Exit(1)
	}
	code := m.Run()
	if err := os.RemoveAll(home); err != nil {
		fmt.Fprintln(os.Stderr, "remove the home directory of the tests:", err)
		code = 1
	}
	os.Exit(code)
}

// TestHomeIsNotInherited: no test of this package, and no process it starts, runs in the home directory of the
// person who tests.
func TestHomeIsNotInherited(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if home == inheritedHome {
		t.Fatal("the tests run in the inherited home directory; a scan on an enrolled device would upload its result")
	}
	if _, err := os.Stat(filepath.Join(home, ".secruna")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the home directory of the tests holds a .secruna directory (%v)", err)
	}
}
