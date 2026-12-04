// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command npm stamps the npm packages of integrations/npm with a version and
// copies the binaries from the GoReleaser output, checked against
// checksums.txt. A "scripts" key in a template is refused (NFR-0.6).
// Exit codes: 0 generated, 1 refused, 2 usage. Design: tech-stack §8.
package main
