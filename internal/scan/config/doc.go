// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package config loads and validates the scan configuration
// secruna.scan-config/v1: <unit>/.secruna/scan.yaml or the file named by
// --config. The file is data only: it is parsed under the YAML limits of
// scan-engine §3.2, validated against the closed schema
// schemas/scan-config-v1.schema.json (SEC-9) and never executed. Any fault is
// config_invalid (exit 2, scan-engine §3.3).
//
// Design notes (private): scan-engine §3.3, §4.12;
// ADR 0021.
package config
