// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package keychain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// toolTimeout bounds one run of the security tool. A locked keychain shows a dialog, and a person needs time to type
// the password, so the bound is not shorter; an earlier deadline of the caller's context ends the tool first.
const toolTimeout = 30 * time.Second

// maxToolOutput bounds what is kept of the tool's standard output; the value is 44 bytes of base64.
const maxToolOutput = 4 << 10

// exitItemNotFound is errSecItemNotFound as the security tool reports it.
const exitItemNotFound = 44

// securityTool is the login keychain through /usr/bin/security, as zalando/go-keyring drives it: the secret is
// written through the standard input of "security -i", never on a command line, and read from standard output.
type securityTool struct{}

func platformBackend() Backend { return securityTool{} }

func (securityTool) run(ctx context.Context, stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	out := &capped{}
	cmd := exec.CommandContext(ctx, "/usr/bin/security", args...) //nolint:gosec // G204: fixed program; arguments are constants, the service and a validated account

	cmd.Stdout, cmd.Stderr = out, io.Discard
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit) && exit.ExitCode() == exitItemNotFound:
		return "", ErrNotFound
	case err != nil:
		return "", fmt.Errorf("keychain: security %s: %w", args[0], err)
	case out.over:
		return "", errors.New("keychain: security printed too much")
	}
	return out.String(), nil
}

// Set adds or updates the item and reads it back: "security -i" does not report a failed command in its exit code.
func (b securityTool) Set(ctx context.Context, service, account, value string) error {
	line := fmt.Sprintf("add-generic-password -U -s %s -a %s -w %s\n", service, account, value)
	if _, err := b.run(ctx, line, "-i"); err != nil {
		return err
	}
	got, err := b.Get(ctx, service, account)
	if err != nil {
		return err
	}
	if got != value {
		return errors.New("keychain: the keychain item was not written")
	}
	return nil
}

func (b securityTool) Get(ctx context.Context, service, account string) (string, error) {
	out, err := b.run(ctx, "", "find-generic-password", "-s", service, "-a", account, "-w")
	return strings.TrimSuffix(out, "\n"), err
}

func (b securityTool) Delete(ctx context.Context, service, account string) error {
	_, err := b.run(ctx, "", "delete-generic-password", "-s", service, "-a", account)
	return err
}

// capped keeps at most maxToolOutput bytes and records that more were written.
type capped struct {
	bytes.Buffer

	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.Len()+len(p) > maxToolOutput {
		c.over = true
		return len(p), nil
	}
	return c.Buffer.Write(p)
}
