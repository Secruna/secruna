// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package npmscripts is the check that no npm package the project publishes
// declares an install-time script (NFR-0.6): every package.json
// under integrations/npm/ and tools/gen/npm/ is read, and a "scripts" entry
// named install, prepare or their pre/post hooks fails the check, naming the
// file and the hook. A binding.gyp sibling or gypfile: true also fails the
// check for implicit installs. A package.json that cannot be read or parsed,
// exceeds 1 MiB, or no package.json at all, exits with code 2.
//
// Design: design notes, private: tech-stack §8; design notes, private: sdl §4.
package npmscripts
