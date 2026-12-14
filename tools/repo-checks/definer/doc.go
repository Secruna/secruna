// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package definer is the migration lint for SECURITY DEFINER functions
// (SEC-52). It fails on a definer function missing from -allowlist, one
// that does not pin search_path ending in pg_temp, an ALTER of either
// property, SECURITY DEFINER where it cannot be checked, and a stale
// allow-list entry. A gate that cannot run (bad allow-list, no migration,
// oversized or unsplittable file) exits 2.
package definer
