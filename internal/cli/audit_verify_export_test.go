// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import "encoding/json"

// WalkAudit runs the record walk of audit verify over the export in dir under the manifest payload, without the
// file check that precedes it, as when a file changes between the two. It returns the reason and the file of the
// failure, or two empty strings.
func WalkAudit(dir string, payload []byte) (reason, file string, err error) {
	var m auditManifest
	if err := json.Unmarshal(payload, &m); err != nil {
		return "", "", err
	}

	_, _, failure, err := walkRecords(dir, m, -1)
	if err != nil || failure == nil {
		return "", "", err
	}

	return failure.Reason, failure.File, nil
}
