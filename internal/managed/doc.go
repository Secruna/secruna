// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package managed reads the managed configuration that IT deploys for zero-touch enrolment: control_url,
// enrolment_token, device_label, asserted_user, guard_clients, lock_settings and allow_logout.
//
// Sources: Linux /etc/secruna/managed.json; macOS /Library/Application Support/Secruna/managed.json; Windows the
// policy key HKLM\SOFTWARE\Policies\Secruna\CLI. A source is used only when it and every parent are owned by root
// (SYSTEM, Administrators or TrustedInstaller on Windows) and writable by nobody else; otherwise it is untrusted and
// its content is not returned, and a trusted source that does not validate is invalid. Callers treat both as no
// configuration and report them (guard doctor: managed_config_untrusted, managed_config_invalid).
//
// The macOS managed preferences domain com.secruna.cli (a configuration profile, written as a property list) is not
// read: the binary has no cgo and no property-list module among its approved libraries, and the profile is often in
// the binary property-list format. Only the JSON file is read on macOS; when a profile exists without it, Load reports
// the source as invalid and names the JSON path. A group-writable /Library/Application Support (0775) makes the JSON
// source untrusted even when the group is admin; the file-source rule has no group exception.
// The Windows key is read with the registry and security functions of
// the standard library's syscall package; its owner and DACL are checked as SDDL.
//
// The Guard hook never imports this package: nothing on the decision path reads the enrolment token or enrols.
//
// Design notes (private): guard-runtime §14.9; ADR 0033.
package managed
