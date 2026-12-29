// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"strings"
	"syscall"
	"time"
)

// CodeAlphabet is the alphabet of the typed confirmation code (guard-runtime §10.2).
const CodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ23456789"

// ConfirmTimeout is the time a person has to type the code back (guard-runtime §10.2).
const ConfirmTimeout = 60 * time.Second

const (
	codeLength = 6
	maxAnswer  = 64 // bytes of the typed line that are read
)

// ErrNotConfirmed is returned by Confirm for a mismatch, a missing terminal, a failed flush,
// read or write, and a code not typed within ConfirmTimeout.
var ErrNotConfirmed = errors.New("tty: the typed code does not match")

// Confirm is the typed confirmation of guard-runtime §10.2 (SEC-26 (c)): it draws a code of
// six characters from rnd (nil is crypto/rand), writes it to term, the controlling terminal,
// and reads one line back from term. The line must be the code, without regard to case. Input
// typed before the code is shown is discarded, so that it is not taken as the answer. A
// process that writes to the terminal without reading it cannot know the code; one that reads
// the terminal can (the residual limit of §12.5). Every failure is ErrNotConfirmed.
func Confirm(ctx context.Context, term io.ReadWriter, rnd io.Reader) error {
	if term == nil {
		return ErrNotConfirmed
	}
	if rnd == nil {
		rnd = rand.Reader
	}
	code, err := newCode(rnd)
	if err != nil {
		return ErrNotConfirmed
	}
	if discardTypeAhead(term) != nil {
		return ErrNotConfirmed
	}
	if _, err := fmt.Fprintf(term, "To confirm, type this code: %s\n> ", code); err != nil {
		return ErrNotConfirmed
	}

	ctx, cancel := context.WithTimeout(ctx, ConfirmTimeout)
	defer cancel()
	type answer struct {
		line string
		err  error
	}
	done := make(chan answer, 1)
	go func() { // ends at the deadline set below, or else when the terminal is closed
		line, err := bufio.NewReader(io.LimitReader(term, maxAnswer)).ReadString('\n')
		done <- answer{line, err}
	}()
	select {
	case <-ctx.Done():
		// End the pending read where the terminal has deadlines, so that it takes no later line.
		if d, ok := term.(interface{ SetReadDeadline(t time.Time) error }); ok && d.SetReadDeadline(time.Unix(1, 0)) == nil {
			<-done
		}
		return ErrNotConfirmed
	case a := <-done:
		typed := strings.ToUpper(strings.TrimSpace(a.line))
		if a.err != nil && !errors.Is(a.err, io.EOF) || subtle.ConstantTimeCompare([]byte(typed), code) != 1 {
			return ErrNotConfirmed
		}
		return nil
	}
}

// discardTypeAhead discards the input that waits unread on term, a terminal device. A reader
// without a file descriptor holds no such input.
func discardTypeAhead(term io.ReadWriter) error {
	device, ok := term.(syscall.Conn)
	if !ok {
		return nil
	}
	conn, err := device.SyscallConn()
	if err != nil {
		return err
	}
	var flushErr error
	if err := conn.Control(func(fd uintptr) { flushErr = flushInput(fd) }); err != nil {
		return err
	}
	return flushErr
}

// NotAgent is the part of Check that needs no terminal: the agent markers of the environment
// and the agent ancestors (guard-runtime §12.5 steps 2 and 3). An unattended caller, which has
// no terminal to check, still passes through it. Any look-up that fails refuses.
func NotAgent(ctx context.Context, in Inputs) error {
	in.StdinTerminal, in.StdoutTerminal = true, true
	in.Open = func() (io.ReadWriteCloser, error) { return noTerminal{}, nil }
	term, err := Check(ctx, in)
	if err != nil {
		return ErrRefused
	}
	return term.Close()
}

// noTerminal stands for the controlling terminal that NotAgent does not open.
type noTerminal struct{}

func (noTerminal) Read([]byte) (int, error)    { return 0, io.EOF }
func (noTerminal) Write(p []byte) (int, error) { return len(p), nil }
func (noTerminal) Close() error                { return nil }

// newCode draws codeLength characters of CodeAlphabet from rnd without modulo bias.
func newCode(rnd io.Reader) ([]byte, error) {
	code := make([]byte, 0, codeLength)
	limit := byte(256 / len(CodeAlphabet) * len(CodeAlphabet)) // 252
	for b := make([]byte, 1); len(code) < codeLength; {
		if _, err := io.ReadFull(rnd, b); err != nil {
			return nil, err
		}
		if b[0] < limit {
			code = append(code, CodeAlphabet[int(b[0])%len(CodeAlphabet)])
		}
	}
	return code, nil
}
