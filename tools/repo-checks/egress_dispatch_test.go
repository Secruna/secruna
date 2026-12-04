// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestDispatcherKnowsEgress(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"egress", "-unknown"}, &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "egress:") || strings.Contains(errOut.String(), "known checks:") {
		t.Fatalf("egress dispatch = %d: %s", code, errOut.String())
	}
}
