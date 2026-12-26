// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"regexp"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

// TestLoginPatternFault: when the login pattern is not available, each
// detector that records login commands returns the error and no output, so
// that the runner reports the rule as not assessed. The test replaces a
// package variable: it is not parallel, and the parallel tests of the
// package resume only after it has restored the variable.
func TestLoginPatternFault(t *testing.T) {
	fault, saved := errors.New("fault"), gitlabLogin
	gitlabLogin = func() (*regexp.Regexp, error) { return nil, fault }
	defer func() { gitlabLogin = saved }()

	for _, d := range []Detector{GitLabIDToken{}, BitbucketOIDC{}, CircleCIOIDC{}} {
		out, err := d.Detect(t.Context(), DetectInput{Nodes: model.NewIndex()})
		if !errors.Is(err, fault) {
			t.Errorf("%s: error = %v, want the injected fault", d.Name(), err)
		}
		if len(out.Hits)+len(out.Unassessed) != 0 {
			t.Errorf("%s: output beside the error: %+v", d.Name(), out)
		}
	}
}
