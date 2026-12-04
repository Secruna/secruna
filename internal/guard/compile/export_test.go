// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"context"
	"time"
)

// ValidateRulesWithin exposes the exec-policy check with a chosen timeout, so
// that a test can reach the timeout path without waiting the production 5 s.
func ValidateRulesWithin(ctx context.Context, rules []byte, timeout time.Duration) error {
	return validateRules(ctx, rules, timeout)
}
