// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var shownCode = regexp.MustCompile(`type this code: ([` + CodeAlphabet + `]{6})`)

// codeTerminal is a terminal that answers with input, or with the shown code when input is "".
type codeTerminal struct {
	out   bytes.Buffer
	input string
	in    io.Reader
	err   error // returned by Write
}

func (c *codeTerminal) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	return c.out.Write(p)
}

func (c *codeTerminal) Read(p []byte) (int, error) {
	if c.in == nil {
		answer := c.input
		if m := shownCode.FindStringSubmatch(c.out.String()); answer == "" && m != nil {
			answer = m[1] + "\n"
		}
		c.in = strings.NewReader(answer)
	}
	return c.in.Read(p)
}

// blocking is a terminal on which nobody types.
type blocking struct{ bytes.Buffer }

func (*blocking) Read([]byte) (int, error) { select {} }

func TestConfirm(t *testing.T) {
	t.Parallel()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	cases := []struct {
		name string
		term io.ReadWriter
		rnd  io.Reader
		ctx  context.Context
		ok   bool
	}{
		{name: "shown code typed back", term: &codeTerminal{}, ok: true},
		{name: "fixed code from the injected source", term: &codeTerminal{input: "bbbbbb\n"}, rnd: bytes.NewReader(make([]byte, 6)), ok: true},
		{name: "byte values at or above 252 are drawn again", term: &codeTerminal{input: "BBBBBC\n"}, rnd: bytes.NewReader([]byte{252, 255, 0, 0, 0, 0, 0, 1}), ok: true},
		{name: "y", term: &codeTerminal{input: "y\n"}},
		{name: "empty", term: &codeTerminal{input: "\n"}},
		{name: "end of input", term: &codeTerminal{input: "x"}},
		{name: "wrong code", term: &codeTerminal{input: "BBBBBC\n"}, rnd: bytes.NewReader(make([]byte, 6))},
		{name: "code with trailing text", term: &codeTerminal{input: "BBBBBBX\n"}, rnd: bytes.NewReader(make([]byte, 6))},
		{name: "random source fails", term: &codeTerminal{}, rnd: bytes.NewReader(nil)},
		{name: "terminal write fails", term: &codeTerminal{err: errors.New("gone")}},
		{name: "nil terminal"},
		{name: "nobody types and the time is up", term: &blocking{}, ctx: cancelled},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := c.ctx
			if ctx == nil {
				ctx = t.Context()
			}
			err := Confirm(ctx, c.term, c.rnd)
			if c.ok != (err == nil) || err != nil && !errors.Is(err, ErrNotConfirmed) {
				t.Fatalf("Confirm = %v, want ok %t", err, c.ok)
			}
		})
	}
}

// deadlineTerminal is a terminal on which nobody types and whose pending Read ends when a read
// deadline is set, as that of an *os.File in the runtime's poller does.
type deadlineTerminal struct {
	bytes.Buffer
	reading, expired chan struct{}
	ended            atomic.Bool
	unsupported      bool // SetReadDeadline fails, as on a file outside the poller
}

func (d *deadlineTerminal) Read([]byte) (int, error) {
	close(d.reading)
	<-d.expired
	d.ended.Store(true)
	return 0, os.ErrDeadlineExceeded
}

func (d *deadlineTerminal) SetReadDeadline(time.Time) error {
	if d.unsupported {
		return os.ErrNoDeadline
	}
	close(d.expired)
	return nil
}

// TestConfirmEndsReaderOnTimeout: when the time is up, Confirm ends the read it left pending
// where the terminal has read deadlines, so that no reader outlives it to take a later line;
// without deadlines it still returns and refuses.
func TestConfirmEndsReaderOnTimeout(t *testing.T) {
	t.Parallel()
	for _, unsupported := range []bool{false, true} {
		term := &deadlineTerminal{reading: make(chan struct{}), expired: make(chan struct{}), unsupported: unsupported}
		ctx, cancel := context.WithCancel(t.Context())
		go func() { <-term.reading; cancel() }()
		if err := Confirm(ctx, term, nil); !errors.Is(err, ErrNotConfirmed) {
			t.Fatalf("deadlines unsupported %t: Confirm = %v, want ErrNotConfirmed", unsupported, err)
		}
		if term.ended.Load() == unsupported {
			t.Errorf("deadlines unsupported %t: reader ended %t", unsupported, term.ended.Load())
		}
		if unsupported {
			close(term.expired)
		}
	}
}
