// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"encoding/binary"
	"slices"
	"strings"
	"testing"
)

// procArgs2 builds a kern.procargs2 buffer: argc, the executable path, padding,
// the arguments, then the environment.
func procArgs2(argc uint32, path string, padding int, args, environ []string) []byte {
	buf := binary.LittleEndian.AppendUint32(nil, argc)
	buf = append(buf, path...)
	buf = append(buf, make([]byte, 1+padding)...)

	for _, s := range slices.Concat(args, environ) {
		buf = append(append(buf, s...), 0)
	}

	return buf
}

// TestParseProcArgs2: exactly argc strings after the executable path are the
// argument vector; the environment behind them is never returned, and a buffer
// that does not hold argc strings is refused.
func TestParseProcArgs2(t *testing.T) {
	t.Parallel()

	environ := []string{"HOME=/home/alice", "-p", "--print", "exec"}

	for name, c := range map[string]struct {
		buf  []byte
		want []string
		ok   bool
	}{
		"print run":             {procArgs2(3, "/opt/bin/claude", 5, []string{"claude", "-p", "fix it"}, environ), []string{"claude", "-p", "fix it"}, true},
		"no padding":            {procArgs2(1, "/bin/zsh", 0, []string{"-zsh"}, environ), []string{"-zsh"}, true},
		"empty argument kept":   {procArgs2(3, "/x/codex", 3, []string{"codex", "", "exec"}, nil), []string{"codex", "", "exec"}, true},
		"environment not args":  {procArgs2(1, "/opt/bin/claude", 1, []string{"claude"}, environ), []string{"claude"}, true},
		"empty buffer":          {nil, nil, false},
		"argc only":             {procArgs2(1, "", 0, nil, nil)[:4], nil, false},
		"argc zero":             {procArgs2(0, "/bin/x", 0, nil, environ), nil, false},
		"argc beyond the data":  {procArgs2(9, "/bin/x", 0, []string{"x", "-p"}, nil), nil, false},
		"argc enormous":         {procArgs2(1<<31, "/bin/x", 0, []string{"x"}, nil), nil, false},
		"path not terminated":   {binary.LittleEndian.AppendUint32(nil, 1), nil, false},
		"last arg unterminated": {[]byte(strings.TrimSuffix(string(procArgs2(2, "/bin/x", 0, []string{"x", "-p"}, nil)), "\x00")), nil, false},
	} {
		got, err := parseProcArgs2(c.buf)
		if (err == nil) != c.ok || !slices.Equal(got, c.want) {
			t.Errorf("%s: parseProcArgs2 = %q, %v; want %q, ok=%v", name, got, err, c.want, c.ok)
		}
	}
}

// FuzzParseProcArgs2: the parser never panics, and what it returns is as many
// strings as the buffer announces, each of them present in the buffer.
func FuzzParseProcArgs2(f *testing.F) {
	f.Add(procArgs2(3, "/opt/bin/claude", 5, []string{"claude", "-p", "fix it"}, []string{"A=b"}))
	f.Add(procArgs2(9, "/bin/x", 0, []string{"x"}, nil))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, buf []byte) {
		args, err := parseProcArgs2(buf)
		if err != nil {
			if args != nil {
				t.Fatalf("parseProcArgs2 refused the buffer but returned %q", args)
			}

			return
		}

		if argc := binary.LittleEndian.Uint32(buf); uint32(len(args)) != argc { //nolint:gosec // G115: a length is not negative.
			t.Fatalf("parseProcArgs2 returned %d arguments for argc %d", len(args), argc)
		}

		for _, a := range args {
			if !strings.Contains(string(buf[4:]), a+"\x00") {
				t.Fatalf("argument %q is not a string of the buffer", a)
			}
		}
	})
}
