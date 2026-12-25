// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command securitytxt checks one security.txt file with the real clock:
// "go run ./tools/repo-checks/securitytxt/cmd/securitytxt [-content-type TYPE] FILE".
// TYPE is the Content-Type the file was served with. The workflow
// securitytxt.yml runs it (SEC-145; design notes, private: sdl §7.1).
package main
