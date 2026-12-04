// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package claims checks the claims register: every claim marker in a scanned
// text has a row in docs/claims.md, every active row has its markers and an
// existing backing, the marked text contains the registered sentence, and no
// scanned text uses a word of the forbidden-word list outside a quoted
// prohibition.
//
// Design: design notes, private: claims-register §2 to §6 (NFR-0.14, SEC-1).
package claims
