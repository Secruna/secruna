// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package keychain stores the device's Ed25519 private key (guard-runtime §14.2 Key storage per operating
// system; ADR 0008; SEC-35).
//
// Stores: the macOS login keychain through /usr/bin/security, Linux Secret Service over D-Bus through
// go-keyring, and the Windows Credential Manager through the Win32 credential API hold the base64 of the
// 32-byte seed under service "com.secruna.device" (Windows target "com.secruna.device:<device_id>"), account
// <device_id> or "pending" before enrolment. Linux permits the file fallback only when the session bus or
// Secret Service is unavailable; a reachable service refusing access returns an error, and so does a session bus
// address that is not a Unix socket, which is never connected to. Other platforms
// retain fallback on operating-system store errors. The file is $SECRUNA_HOME/control/device.key
// (PKCS #8 PEM, mode 0600, directory 0700), with a one-line warning when fallback is selected;
// SECRUNA_KEY_STORAGE=file forces it. A key file that is not a regular file or, except on Windows, that other
// accounts can access is refused. Store returns the key_storage value; the caller records it.
//
// A key file is always the key stored last: Store removes it after the operating-system store took a key, and Load
// prefers it over an item that an earlier Store left in that store. Load does not need the recorded key_storage.
//
// Load takes a Purpose: only secruna sync, the approver path of the hook, doctor check 9, logout and a secruna scan
// whose upload is due (an enrolled device, unless turned off) load the key, never the local decision path and never a
// scan that sends nothing. callers_test.go fails when another file calls Load or when internal/guard/hook
// imports this package.
//
// Stated limit: any process of the same operating-system user can read a keychain item that the security tool
// created, and the key file. The hook's built-in layer blocks a shell segment of the security program that names
// the service (builtin/guard-keychain) and an agent read below $SECRUNA_HOME/control (builtin/guard-files-read-state),
// guard-runtime §14.2, §10.2. A security command that reaches the item without naming the service (selection by
// account, an interactive session fed on standard input, a dump of the keychain) and another program that reaches it
// (osascript, secret-tool, cmdkey) are not matched by that rule; the template's rules decide them. A service name
// built at run time is blocked as an unresolved operand (builtin/guard-unresolved-operand). Nothing here protects
// the key from other programs of that user.
//
// Design notes (private): guard-runtime §14.2; tech-stack §3.1;
// ADR 0008.
package keychain
