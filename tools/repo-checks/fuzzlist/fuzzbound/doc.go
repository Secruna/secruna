// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package fuzzbound holds the resource bounds of the parser fuzz targets, for
// test files only: one input takes less than one second and the heap stays
// below 300 MB (NFR-1.3, SEC-4).
//
// Design: design notes, private: scan-engine §13.4.
package fuzzbound
