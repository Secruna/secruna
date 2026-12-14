// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package keychain stores the device's Ed25519 private key (guard-runtime §14.2 Key storage per operating
// system; ADR 0008; SEC-35).
//
// Stores: the macOS login keychain through /usr/bin/security and the Windows Credential Manager through the Win32
// credential API hold the base64 of the 32-byte seed under service "com.secruna.device" (Windows target
// "com.secruna.device:<device_id>"), account <device_id> or "pending" before enrolment. Any error of the
// operating-system store falls back to $SECRUNA_HOME/control/device.key (PKCS #8 PEM, mode 0600, directory 0700)
// with a one-line warning; SECRUNA_KEY_STORAGE=file forces the file. Store returns the key_storage value. Linux
// Secret Service is not implemented in this build: Linux always uses the file.
//
// Load takes a Purpose: only secruna sync, the approver path of the hook, doctor check 9, logout and an explicit
// secruna scan --upload load the key, never the local decision path and never a scan without --upload. callers_test.go fails when another file calls Load or when internal/guard/hook
// imports this package.
//
// Stated limit: any process of the same operating-system user can read a keychain item that the security tool
// created, and the key file. The hook's built-in layer blocks a shell segment of the security program that names
// the service (builtin/guard-keychain) and an agent read below $SECRUNA_HOME/control (builtin/guard-files-read-state),
// guard-runtime §14.2, §10.2. A security command that reaches the item without naming the service (selection by
// account, an interactive session fed on standard input, a dump of the keychain) is not matched by that rule; it
// is decided by the template's rules for unknown commands. Nothing here protects the key from other programs of
// that user.
//
// Design notes (private): guard-runtime §14.2; tech-stack §3.1;
// ADR 0008.
package keychain
