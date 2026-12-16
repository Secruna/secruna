// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keychain

import (
	"context"
	"errors"
)

// errUnavailable is the error of the backend of a platform without an operating-system store.
var errUnavailable = errors.New("keychain: no operating-system store on this platform")

// unavailable is the store that the file fallback is tested through (TestFallbackWithoutOSStore). It is built on
// every platform so that the tests run it everywhere. The supported platforms (darwin, linux, windows) each have
// an operating-system backend; another platform does not build this package.
type unavailable struct{}

func (unavailable) Set(context.Context, string, string, string) error { return errUnavailable }

func (unavailable) Get(context.Context, string, string) (string, error) { return "", errUnavailable }

// Delete reports the item as absent: a platform without a store holds none, so logout removes the file and succeeds.
func (unavailable) Delete(context.Context, string, string) error { return ErrNotFound }
