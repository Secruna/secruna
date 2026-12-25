// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package paths

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
)

// FromProcess is the production constructor: it reads os.UserHomeDir and the
// process environment once and resolves every root. This is the only file of
// the package that reads the environment (TestEnvironmentIsReadInExactlyOneFile).
func FromProcess() (*Resolver, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("paths: home directory: %w", err)
	}
	return New(Env{OS: runtime.GOOS, Home: home, LookupEnv: os.LookupEnv, Exists: dirExists, Denied: dirDenied})
}

// GitIndexFromProcess returns Git's index override for the current invocation.
// An empty value selects the repository's default index. Relative paths are
// relative to the process working directory, as they are for Git.
func GitIndexFromProcess() string {
	return os.Getenv("GIT_INDEX_FILE")
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func dirDenied(path string) bool {
	_, err := os.Stat(path)
	return errors.Is(err, fs.ErrPermission)
}
