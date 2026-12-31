// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/canon"
)

// Context carries the machine paths that path normalisation replaces by tokens
// (scan-engine §8.2 step 3). As in the reference, they are compared as written, without Unicode
// normalisation, and the root directory "/" covers every absolute path.
type Context struct {
	Home      string // absolute home directory of the machine that holds the configuration
	Workspace string // absolute unit (repository) root, "" for user-scope entries
}

// Entry is one normalised MCP server entry (scan-engine §8.1). It carries names only,
// never environment or header values.
type Entry struct {
	Transport  string // as written: stdio, local, http, streamable-http, sse, ws, websocket, or ""
	Command    string
	Args       []string
	EnvKeys    []string // names only
	URL        string
	HeaderKeys []string // names only
	Cwd        string
}

// Launch is the identity of an MCP server launch definition.
type Launch struct {
	ID        string // "sl1:" + 26 Crockford base32 characters
	Canonical []byte // JCS bytes that were hashed; for tests and explanations; never written to outputs
	Pinned    *bool  // true, false, or nil when the concept does not apply; false for a launcher without a package
	Package   string // canonical coordinate with URL credentials redacted, "" if none; for outputs, not hashed
	AutoYes   bool   // -y or --yes among the launcher's own options; not part of the identity
}

// Input limits: an entry beyond them has no identity.
const (
	maxArgs   = 4096      // arguments, environment names or header names per entry
	maxString = 64 * 1024 // bytes per string
)

// ErrInvalidEntry is wrapped by every error for an entry that has no sl1 identity.
var ErrInvalidEntry = errors.New("mcpid: entry has no launch identity")

// stdioObject and remoteObject are the canonical objects of step 7.
type stdioObject struct {
	T            string   `json:"t"`
	Cmd          string   `json:"cmd"`
	CmdDir       string   `json:"cmd_dir,omitempty"`
	LauncherArgs []string `json:"launcher_args,omitempty"`
	Pkg          string   `json:"pkg,omitempty"`
	Bin          string   `json:"bin,omitempty"`
	Args         []string `json:"args"`
	Cwd          string   `json:"cwd,omitempty"`
	EnvKeys      []string `json:"env_keys"`
}

type remoteObject struct {
	T           string   `json:"t"`
	URL         string   `json:"url"`
	HeaderKeys  []string `json:"header_keys"`
	URLUnparsed bool     `json:"url_unparsed,omitempty"`
}

// LaunchID computes the sl1 launch identity of e (scan-engine §8.2). It never reads the
// file system. An entry outside the limits, with a string that is not valid UTF-8 or not known
// to be in NFC, with an unknown transport, or without a command or URL, and a home or workspace
// over the string limit give an error wrapping ErrInvalidEntry.
func LaunchID(e Entry, c Context) (Launch, error) {
	if err := validate(e, c); err != nil {
		return Launch{}, err
	}
	t, err := transport(e)
	if err != nil {
		return Launch{}, err
	}
	var obj any
	var r resolved
	if t == "stdio" {
		so, sr, err := stdio(e, c)
		if err != nil {
			return Launch{}, err
		}
		obj, r = so, sr
	} else {
		if e.URL == "" {
			return Launch{}, fmt.Errorf("%w: remote entry without a URL", ErrInvalidEntry)
		}
		url, parsed := canonicalURL(e.URL)
		obj = remoteObject{T: t, URL: url, HeaderKeys: sortedKeys(e.HeaderKeys, alower), URLUnparsed: !parsed}
	}
	b, err := canon.Marshal(obj)
	if err != nil {
		return Launch{}, fmt.Errorf("%w: %w", ErrInvalidEntry, err)
	}
	sum := sha256.Sum256(b)
	return Launch{ID: "sl1:" + crockford26(sum[:]), Canonical: b, Pinned: r.pinned, Package: outputPackage(r.coord), AutoYes: r.autoYes}, nil
}

func validate(e Entry, c Context) error {
	if len(e.Args) > maxArgs || len(e.EnvKeys) > maxArgs || len(e.HeaderKeys) > maxArgs {
		return fmt.Errorf("%w: more than %d arguments or names", ErrInvalidEntry, maxArgs)
	}
	strs := slices.Concat([]string{e.Command, e.URL, e.Cwd}, e.Args, e.EnvKeys, e.HeaderKeys)
	for _, s := range append(strs, e.Transport, c.Home, c.Workspace) {
		if len(s) > maxString {
			return fmt.Errorf("%w: string longer than %d bytes", ErrInvalidEntry, maxString)
		}
	}
	for _, s := range strs {
		if !nfcInert(s) {
			return fmt.Errorf("%w: string is not valid UTF-8 or not known to be in NFC", ErrInvalidEntry)
		}
	}
	return nil
}

// transport is step 1. An unknown transport fails closed instead of defaulting.
func transport(e Entry) (string, error) {
	// Python's str.lower, as far as it can produce an ASCII transport name.
	switch strings.ToLower(strings.ReplaceAll(e.Transport, "\u0130", "i\u0307")) {
	case "stdio", "local":
		return "stdio", nil
	case "http", "streamable-http", "streamablehttp":
		return "http", nil
	case "sse":
		return "sse", nil
	case "ws", "websocket":
		return "ws", nil
	case "":
		if e.URL != "" {
			return "http", nil
		}
		return "stdio", nil
	}
	return "", fmt.Errorf("%w: unknown transport", ErrInvalidEntry)
}

// stdio is the stdio object of an entry and the resolution of its launcher (zero without one).
func stdio(e Entry, c Context) (stdioObject, resolved, error) {
	if e.Command == "" {
		return stdioObject{}, resolved{}, fmt.Errorf("%w: stdio entry without a command", ErrInvalidEntry)
	}
	args := e.Args
	base, dir := splitCommand(e.Command, c)
	// Windows shim: "cmd /c <command> <args...>" is "<command> <args...>".
	for base == "cmd" && len(args) >= 2 && alower(args[0]) == "/c" {
		base, dir = splitCommand(args[1], c)
		args = args[2:]
	}
	obj := stdioObject{T: "stdio", EnvKeys: sortedKeys(e.EnvKeys, nil)}
	if e.Cwd != "" {
		obj.Cwd = normArg(e.Cwd, c)
	}
	var r resolved
	launcher, rest := identifyLauncher(base, args)
	switch launcher {
	case "":
		obj.Cmd, obj.CmdDir = base, dir
		obj.Args = redactArgs(normArgs(args, c))
	default:
		toks := make([]string, 0, len(rest))
		for _, a := range rest {
			toks = append(toks, normaliseRefs(a))
		}
		if t, ok := packageLauncher(launcher); ok {
			r = resolvePackage(launcher, t, toks)
		} else {
			r = resolveDocker(toks, c)
		}
		obj.Cmd, obj.Pkg, obj.Bin = launcher, r.coord, r.bin
		if len(r.opts) > 0 {
			obj.LauncherArgs = redactArgs(r.opts)
		}
		obj.Args = redactArgs(normArgs(r.args, c))
	}
	return obj, r, nil
}

// sortedKeys returns the names, mapped by f when it is not nil, de-duplicated and sorted by
// bytes; never nil.
func sortedKeys(keys []string, f func(string) string) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if f != nil {
			k = f(k)
		}
		out = append(out, k)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// crockford26 encodes the first 130 bits of digest, most significant bit first, as 26
// lower-case Crockford base32 symbols.
func crockford26(digest []byte) string {
	const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	out := make([]byte, 26)
	for i := range out {
		v := 0
		for j := range 5 {
			bit := 5*i + j
			v = v<<1 | int(digest[bit/8]>>(7-bit%8)&1)
		}
		out[i] = alphabet[v]
	}
	return string(out)
}
