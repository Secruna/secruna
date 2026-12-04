// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command reproduce runs package reproduce: "sums -dist DIR [-out FILE]" writes checksums-unsigned.txt of a
// GoReleaser build, "compare -want FILE (-got FILE | -dist DIR)" prints "5/5 identical" or names each differing
// target, and "workflow [-file release.yml]" asserts the rebuild gate (sdl.md §5.3).
package main
