// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package securitytxt checks a security.txt file (RFC 9116) as the product
// domain publishes it: Contact, Expires, Preferred-Languages, Canonical and a
// Policy that points at SECURITY.md are present, and Expires is more than 30
// days and at most one year ahead. The scheduled workflow securitytxt.yml runs
// it over the committed file docs/public/.well-known/security.txt and over the
// published one.
//
// Design: design notes, private: sdl §7.1 (the file) and §2.3 (workflow rules);
// requirement SEC-145.
package securitytxt
