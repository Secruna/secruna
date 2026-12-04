// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command sarifupload runs package sarifupload:
// "sarifupload -expected FILE -session FILE -move-path PATH -move-lines N",
// "sarifupload fresh -jobs FILE -now RFC3339" for release checklist item
// 27 (release.yml job sarif-fresh), and "sarifupload actions-off -permissions
// FILE" before every push of live.sh. The workflow sarif-upload.yml runs it (FR-1.9;
// design notes, private: scan-engine §6.1 and §13.9).
package main
