// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarifupload

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

var errNoEnabled = errors.New(`the answer has no boolean "enabled"`)

// ActionsDisabled decodes the answer of GET /repos/{owner}/{repo}/actions/permissions
// and reports whether it says "enabled": false. A missing, null or non-boolean
// "enabled" is an error, never a pass.
func ActionsDisabled(content []byte) (bool, error) {
	var answer struct {
		Enabled *bool `json:"enabled"`
	}

	if err := json.Unmarshal(content, &answer); err != nil {
		return false, fmt.Errorf("the Actions permissions are not JSON: %w", err)
	}

	if answer.Enabled == nil {
		return false, errNoEnabled
	}

	return !*answer.Enabled, nil
}

// runActionsOff is the mode "actions-off": sarifupload actions-off -permissions FILE.
// live.sh runs it before every push: the corpus fixture holds a deliberately
// vulnerable workflow that must never be live on the public test repository.
// Exit 0 when Actions is disabled there, 1 when it is enabled, 2 when the
// answer is absent or unparsable.
func runActionsOff(args []string, out, errs *kit.Printer) int {
	flags := flag.NewFlagSet("sarifupload actions-off", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("permissions", "", "answer of GET /repos/{owner}/{repo}/actions/permissions for the test repository")

	if err := flags.Parse(args); err != nil || *file == "" || flags.NArg() != 0 {
		errs.Printf("sarifupload: usage: sarifupload actions-off -permissions FILE\n")

		return kit.ExitCannotRun
	}

	content, err := readLimited(*file)
	if err != nil {
		errs.Printf("sarifupload: actions-off: cannot read the Actions permissions: %v: failing closed\n", err)

		return kit.ExitCannotRun
	}

	disabled, err := ActionsDisabled(content)
	if err != nil {
		errs.Printf("sarifupload: actions-off: %v: failing closed\n", err)

		return kit.ExitCannotRun
	}

	if !disabled {
		out.Printf("sarifupload: actions-off: GitHub Actions is enabled on the test repository: the fixture's workflow would be live; refusing to push\n")

		return kit.ExitViolation
	}

	out.Printf("sarifupload: actions-off: GitHub Actions is disabled on the test repository\n")

	return kit.ExitClean
}
