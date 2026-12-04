// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keychain

import (
	"context"
	"errors"
)

// errUnavailable is the error of the backend of a platform without an operating-system store.
var errUnavailable = errors.New("keychain: no operating-system store on this platform")

// unavailable is the store of a platform without one in this build (backend_other.go). It is built on every
// platform so that the tests run it everywhere.
type unavailable struct{}

func (unavailable) Set(context.Context, string, string, string) error { return errUnavailable }

func (unavailable) Get(context.Context, string, string) (string, error) { return "", errUnavailable }

// Delete reports the item as absent: a platform without a store holds none, so logout removes the file and succeeds.
func (unavailable) Delete(context.Context, string, string) error { return ErrNotFound }
