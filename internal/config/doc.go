// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package config reads and writes the device configuration $SECRUNA_HOME/config.yaml through a
// closed registry of keys: control.scan_upload (on or off) and the log keys log.detail,
// log.durability and log.retention_days. Every effective value carries its source (default,
// user, managed or organisation); a key fixed by a source above the user's file is refused with
// that source named (a managed lock names the IT department). A change replaces the file atomically (temporary file in the
// same directory, mode 0600, rename), one process at a time, and keeps the comments of a
// file it can edit line by line. A file that does not parse, or holds an unknown key or an
// invalid value, is an error for every operation, never a default.
//
// Design notes (private): guard-runtime §8.4, §8.5, §8.7 and §14.1.
package config
