// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin && !windows

package keychain

import (
	"context"
	"errors"
)

// errUnavailable is the error of the backend of a platform without an operating-system store.
var errUnavailable = errors.New("keychain: no operating-system store on this platform")

// unavailable is the store of a platform without one in this build. Linux Secret Service is not implemented yet
// (a known follow-up), so every call falls back to the file with the warning.
type unavailable struct{}

func platformBackend() Backend { return unavailable{} }

func (unavailable) Set(context.Context, string, string, string) error { return errUnavailable }

func (unavailable) Get(context.Context, string, string) (string, error) { return "", errUnavailable }

func (unavailable) Delete(context.Context, string, string) error { return errUnavailable }
