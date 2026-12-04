// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package mcpdiscover finds the MCP servers configured for Claude Code through
// Scan's discovery table and MCP parser, for the native settings compile step.
//
// It lives apart from package compile so that the hook, which loads the
// compiled policy cache, never reaches Scan (guard-runtime §2.1,
// tech-stack §11). Only apply and CLI code may import it, never the hook.
//
// Design notes (private): policy-language Part B.
package mcpdiscover
