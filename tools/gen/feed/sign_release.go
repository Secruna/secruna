// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !testkeys

package main

import "errors"

func seal([]byte) ([]byte, error) {
	return nil, errors.New("feed: development signing requires -tags testkeys; vendor signing is done outside this tool")
}
