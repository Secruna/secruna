// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"io"
	"io/fs"
)

// GuardInitOptions exposes the options of guardInit to the external tests.
type GuardInitOptions = guardInitOptions

// GuardValidateOptions exposes the options of guardValidate to the external tests.
type GuardValidateOptions = guardValidateOptions

// GuardInit exposes guardInit with injected options.
func GuardInit(ctx context.Context, opts GuardInitOptions, stdout, stderr io.Writer) int {
	return guardInit(ctx, opts, stdout, stderr)
}

// GuardValidate exposes guardValidate (guard validate, and guard test with TestsOnly).
func GuardValidate(ctx context.Context, opts GuardValidateOptions, stdout, stderr io.Writer) int {
	return guardValidate(ctx, opts, stdout, stderr)
}

// WritePolicyNew exposes the write of guard init without --force, which never replaces a file.
func WritePolicyNew(path string, data []byte, mode fs.FileMode) error {
	return writeAtomic(path, data, mode, false)
}
