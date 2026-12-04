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
// Load takes a Purpose: only secruna sync, the approver path of the hook, doctor check 9 and logout load the key,
// never the local decision path. callers_test.go fails when another package calls Load.
//
// Stated limit: any process of the same operating-system user can read a keychain item that the security tool
// created, and the key file. The key is protected from the agent's tool calls (built-in rules builtin/guard-keychain
// and builtin/guard-files-read-state, guard-runtime §14.2, §10.2), not from other programs of that user.
//
// Design notes (private): guard-runtime §14.2; tech-stack §3.1;
// ADR 0008.
package keychain
