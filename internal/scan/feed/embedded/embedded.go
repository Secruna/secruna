// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !testkeys

package embedded

import (
	_ "embed"

	"github.com/secruna/secruna/pkg/sign/keysets"
)

//go:embed feed.dsse.json
var releaseFeed []byte

// Feed returns the release envelope only after release key provisioning.
func Feed() []byte {
	if keysets.FeedRoot() == "" && keysets.FeedKeySet() == "" {
		return nil
	}
	return append([]byte(nil), releaseFeed...)
}
