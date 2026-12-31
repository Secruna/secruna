// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits of NormalisePath. A longer path, or a path through more links, is unresolved.
const (
	// MaxPathBytes is the longest path word and the longest result, in bytes.
	MaxPathBytes = 32 << 10
	// MaxLinkHops is the number of symbolic links followed for one path (§4.2 step 8).
	MaxLinkHops = 40
)

const (
	goosLinux   = "linux"
	goosDarwin  = "darwin"
	goosWindows = "windows"
)

// PathContext is what NormalisePath needs besides the path word
// (guard-classification §4.2, "Input").
type PathContext struct {
	// OS is the operating system whose rules apply: "linux", "darwin" or "windows". Any other
	// value makes every path unresolved.
	OS string
	// Home is the home directory from the operating-system account database, never from HOME
	// or USERPROFILE.
	Home string
	// Cwd is the tracked working directory, which the caller maintains across cd, pushd and
	// popd. Empty when it is not known: a relative path is then unresolved.
	Cwd string
	// Env is the environment snapshot of the hook process. Only the allow-listed variables of
	// §4.2 step 3 are read from it. A caller that tracks cd sets PWD to the tracked directory.
	Env map[string]string
	// Lookups answers the file-system questions of the paths of one call from memory; nil asks
	// the file system every time.
	Lookups *Lookups
}

// PathInfo is what NormalisePath found out about a path.
type PathInfo struct {
	// Exists is true when the file system was consulted and every component exists.
	Exists bool
	// SymlinkResolved is true when the path was rewritten by resolving a symbolic link.
	SymlinkResolved bool
	// Unresolved is true when the path cannot be normalised (§4.3). The returned path is then
	// empty, and the caller treats the action as touching a path outside every scope.
	Unresolved bool
}

// hostFS is the file system NormalisePath consults in step 8, and the operating system it
// belongs to. Tests replace it.
type hostFS struct {
	os       string
	lstat    func(name string) (isLink bool, err error)
	readlink func(name string) (string, error)
}

// NormalisePath turns a path word (after shell quote removal) into the form scopes are
// matched on: absolute, forward slashes, no trailing slash, symbolic links resolved, and
// case-folded on macOS and Windows (guard-classification §4.2, steps 1 to 9). A path that
// cannot be normalised is unresolved (§4.3): ~user, a variable outside the allow-list or
// absent from ctx.Env, a substitution, a glob or brace character, a drive-relative form, a
// relative path without a tracked directory, more than MaxLinkHops links, a file-system error
// other than "does not exist", and a string that is not known to be in NFC.
//
// The only I/O is one lstat per component of the path and of every link target followed, and
// one readlink per link. There is none when ctx.OS is not the operating system of this process
// or the path is a network (UNC) path: such a path is normalised lexically, with
// PathInfo.Exists false. Each lstat passes the whole name so far, so the cost of a long path
// grows with the square of its length, up to MaxPathBytes or the shorter limit of the system.
func NormalisePath(p string, ctx PathContext) (string, PathInfo) {
	return normalisePath(p, ctx, ctx.Lookups.host())
}

func osLstat(name string) (bool, error) {
	fi, err := os.Lstat(name)
	if err != nil {
		return false, err
	}

	return linkMode(fi.Mode())
}

// errIrregular is the lstat result for a component of unknown type.
var errIrregular = errors.New("irregular file: not followed")

// linkMode reports whether a component of this mode is a symbolic link. An irregular
// component (on Windows a junction, a mount point or another reparse point that Lstat does
// not report as a link) is an error: it may redirect the path, and it is not followed.
func linkMode(mode fs.FileMode) (bool, error) {
	if mode&fs.ModeIrregular != 0 {
		return false, errIrregular
	}

	return mode&fs.ModeSymlink != 0, nil
}

func normalisePath(p string, ctx PathContext, host hostFS) (string, PathInfo) {
	unresolved := PathInfo{Unresolved: true}
	windows := ctx.OS == goosWindows

	if ctx.OS != goosLinux && ctx.OS != goosDarwin && !windows {
		return "", unresolved
	}

	if p == "" || len(p) > MaxPathBytes || strings.IndexByte(p, 0) >= 0 {
		return "", unresolved
	}

	// Steps 2 and 3, then step 1 on the result: the value of a Windows variable carries
	// backslashes too.
	expanded, ok := expandPath(p, ctx, windows)
	if !ok {
		return "", unresolved
	}

	s, unc := slashed(expanded, windows)

	// Step 4. A backslash root without a drive is on the drive or share of the tracked
	// directory. A root written with a slash (/c/…) stays as given (step 5).
	rooted := windows && isRooted(expanded)
	if rooted || !isAbsPath(s) {
		if len(ctx.Cwd) > MaxPathBytes-len(s)-1 {
			return "", unresolved
		}

		cwd, cwdUNC := slashed(ctx.Cwd, windows)
		if hasDrive(s) || !isAbsPath(cwd) || (windows && isRooted(ctx.Cwd)) {
			return "", unresolved
		}

		if rooted {
			if cwd, _, ok = splitRoot(cwd, cwdUNC); !ok || cwd == "/" {
				return "", unresolved
			}
		}

		s, unc = cwd+"/"+s, cwdUNC
	}

	// Steps 5 and 6.
	root, rest, ok := splitRoot(s, unc)
	if !ok {
		return "", unresolved
	}

	segs, info := strings.Split(rest, "/"), PathInfo{}
	onHost := host.os == ctx.OS && windows == (root != "/") && !unc

	// On Linux and macOS the kernel applies ".." to the directory a link points to, so step 8
	// applies it while it resolves; a lexical clean first would climb from the link itself.
	// Windows collapses ".." lexically before it opens a path, and a path that is not resolved
	// has no links to follow.
	if windows || !onHost {
		segs = cleanSegments(segs)
	}

	// Step 8, for a local path of this machine only.
	if onHost {
		if root, segs, info = resolveLinks(root, segs, windows, host); info.Unresolved {
			return "", unresolved
		}
	}

	out := root + strings.Join(segs, "/")
	if unc && len(segs) > 0 {
		out = root + "/" + strings.Join(segs, "/")
	}

	// Step 7. The standard library has no NFC: a string that NFC could change is refused.
	if len(out) > MaxPathBytes || !nfcInert(out) {
		return "", unresolved
	}

	// Step 9. Lower-casing can change the length of a non-ASCII string.
	if ctx.OS != goosLinux {
		out = strings.ToLower(out)
	}
	if len(out) > MaxPathBytes {
		return "", unresolved
	}

	return out, info
}

// expandPath applies steps 2 and 3: the leading tilde and the allow-listed variables. It
// reports false for ~user, any other variable or substitution, glob or brace syntax,
// and any expansion exceeding MaxPathBytes.
func expandPath(p string, ctx PathContext, windows bool) (string, bool) {
	// The extended prefix \\?\ is removed first (step 5): its "?" is not a glob character.
	if strings.HasPrefix(p, `\\?\`) || (windows && strings.HasPrefix(p, "//?/")) {
		p = p[4:]

		switch {
		case len(p) > 4 && strings.EqualFold(p[:3], "UNC") && (p[3] == '\\' || p[3] == '/'):
			p = `\\` + p[4:]
		case !hasDrive(p):
			return "", false
		}
	}

	var b strings.Builder

	if p[0] == '~' {
		if len(ctx.Home) > MaxPathBytes {
			return "", false
		}

		home, _ := slashed(ctx.Home, windows)
		if !isAbsPath(home) || (len(p) > 1 && p[1] != '/' && (!windows || p[1] != '\\')) {
			return "", false
		}

		b.WriteString(ctx.Home)

		p = p[1:]
	}

	for i := 0; i < len(p); {
		name, used := "", 1

		switch c := p[i]; {
		case c == '*' || c == '?' || c == '[' || c == '`' || c == '{' || c == '}':
			return "", false
		case c == '$':
			name, used = dollarName(p[i+1:])
			if !allowedVariable(name, false) {
				return "", false
			}
		case c == '%' && windows:
			if end := strings.IndexByte(p[i+1:], '%'); end >= 0 {
				name, used = strings.ToUpper(p[i+1:i+1+end]), end+2
				if !allowedVariable(name, true) {
					return "", false
				}
			}
		}

		if name == "" {
			if b.Len() == MaxPathBytes {
				return "", false
			}
			b.WriteByte(p[i])
		} else if value := ctx.Env[name]; value != "" {
			if len(value) > MaxPathBytes-b.Len() {
				return "", false
			}
			b.WriteString(value)
		} else {
			return "", false
		}

		i += used
	}

	return b.String(), true
}

// dollarName reads the variable name after a "$": NAME or {NAME}. It returns the name and the
// number of bytes of the whole reference; the name is empty or not allow-listed for every
// other form ($1, $(…), ${X:-y}, a lone $).
func dollarName(s string) (string, int) {
	if strings.HasPrefix(s, "{") {
		end := strings.IndexByte(s, '}')
		if end < 0 {
			return "", 1
		}

		return s[1:end], end + 2
	}

	n := 0
	for n < len(s) && (s[n] == '_' || s[n] >= '0' && s[n] <= '9' || isLetter(s[n])) {
		n++
	}

	return s[:n], n + 1
}

// allowedVariable is the allow-list of §4.2 step 3, for the $ forms and the % forms.
func allowedVariable(name string, percent bool) bool {
	switch name {
	case "USERPROFILE":
		return true
	case "TEMP", "TMP":
		return percent
	case "HOME", "PWD", "TMPDIR", "XDG_CONFIG_HOME":
		return !percent
	default:
		return false
	}
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// hasDrive reports whether s begins with a drive letter and a colon.
func hasDrive(s string) bool { return len(s) >= 2 && isLetter(s[0]) && s[1] == ':' }

// isAbsPath reports whether s, with forward slashes, is absolute: "/…", "C:" or "C:/…". The
// drive-relative form "C:foo" is not.
func isAbsPath(s string) bool {
	return strings.HasPrefix(s, "/") || hasDrive(s) && (len(s) == 2 || s[2] == '/')
}

// isRooted reports whether a Windows path as written begins with a single backslash: a root
// without a drive (\Temp), and not a network or device path (\\server, \\?\).
func isRooted(s string) bool {
	return strings.HasPrefix(s, `\`) && (len(s) == 1 || s[1] != '\\' && s[1] != '/')
}

// slashed is step 1: on Windows, and for a string that begins with a drive letter or "\\",
// every backslash becomes a slash. It also reports whether the result is a UNC path: "//" is
// a network root on Windows and when it was written with backslashes, and an ordinary
// repeated slash in a POSIX path.
func slashed(s string, windows bool) (string, bool) {
	backslashes := strings.HasPrefix(s, `\\`)
	if windows || backslashes || hasDrive(s) {
		s = strings.ReplaceAll(s, `\`, "/")
	}

	return s, strings.HasPrefix(s, "//") && (windows || backslashes)
}

// splitRoot is step 5: it splits an absolute path into its root ("/", "c:/" or
// "//server/share") and the rest.
func splitRoot(s string, unc bool) (root, rest string, ok bool) {
	switch {
	case unc:
		server, after, _ := strings.Cut(strings.TrimLeft(s, "/"), "/")
		share, rest, _ := strings.Cut(strings.TrimLeft(after, "/"), "/")

		for _, part := range [...]string{server, share} {
			if part == "" || part == "." || part == ".." {
				return "", "", false
			}
		}

		return "//" + server + "/" + share, rest, true
	case hasDrive(s):
		return strings.ToLower(s[:1]) + ":/", s[2:], true
	default:
		return "/", s, true
	}
}

// cleanSegments is step 6: empty and "." segments are removed and ".." removes the segment
// before it; above the root it is dropped.
func cleanSegments(segs []string) []string {
	out := make([]string, 0, len(segs))

	for _, seg := range segs {
		switch seg {
		case "", ".":
		case "..":
			out = out[:max(len(out)-1, 0)]
		default:
			out = append(out, seg)
		}
	}

	return out
}

// resolveLinks is step 8: it walks the components from the root with one lstat each, follows
// symbolic links, and appends the tail that does not exist as it is. A ".." removes the last
// resolved component, so it climbs from a link's target; when it climbs back out of the
// non-existing tail, the walk checks the file system again.
func resolveLinks(root string, segs []string, windows bool, host hostFS) (string, []string, PathInfo) {
	unresolved := PathInfo{Unresolved: true}
	info := PathInfo{Exists: true}
	done := make([]string, 0, len(segs))
	prefix := []byte(root) // root and done, with a trailing slash; updated incrementally
	existing := 0          // the number of components of done that exist, while info.Exists is false

	for hops := 0; len(segs) > 0; {
		seg := segs[0]
		segs = segs[1:]

		if seg == "" || seg == "." || seg == ".." || !info.Exists {
			switch seg {
			case "", ".":
			case "..":
				if len(done) > 0 {
					prefix = prefix[:len(prefix)-len(done[len(done)-1])-1]
					done = done[:len(done)-1]
				}
			default:
				done = append(done, seg)
				prefix = append(prefix, seg...)
				prefix = append(prefix, '/')
			}
			info.Exists = info.Exists || len(done) <= existing

			continue
		}

		name := string(append(prefix, seg...))

		isLink, err := host.lstat(name)

		switch {
		case err == nil && !isLink:
			done = append(done, seg)
			prefix = append(prefix, seg...)
			prefix = append(prefix, '/')
		case err == nil:
			target, err := host.readlink(name)
			if hops++; hops > MaxLinkHops || err != nil || target == "" {
				return "", nil, unresolved
			}

			switch {
			case windows:
				t, unc := slashed(target, true)
				if unc || hasDrive(t) != isAbsPath(t) {
					// A network target, a rooted target without a drive, a drive-relative target.
					return "", nil, unresolved
				}

				if target = t; hasDrive(t) {
					root, target, done = strings.ToLower(t[:1])+":/", t[2:], done[:0]
				}
			case strings.HasPrefix(target, "/"):
				done = done[:0]
			}
			if len(done) == 0 {
				prefix = append(prefix[:0], root...)
			}

			info.SymlinkResolved = true
			segs = append(strings.Split(target, "/"), segs...)
		case noSuchFile(err):
			info.Exists, existing = false, len(done)
			done = append(done, seg)
			prefix = append(prefix, seg...)
			prefix = append(prefix, '/')
		default:
			return "", nil, unresolved
		}
	}

	return root, done, info
}

// nfcInert reports whether s is valid UTF-8 made only of code points that NFC never changes,
// reorders or composes, so that s is its own NFC form (the rule of pkg/mcpid: the standard
// library has no NFC normaliser, and none is an approved dependency yet).
func nfcInert(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}

	for _, r := range s {
		if r >= 0x80 && !nfcInertRune(r) {
			return false
		}
	}

	return true
}

func nfcInertRune(r rune) bool {
	if unicode.Is(unicode.M, r) ||
		!unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.Cc, unicode.Cf, unicode.Co) {
		return false
	}

	// Hangul jamo, and supersets of the NFC_QC=No and composing-letter code points.
	for _, rg := range [...][2]rune{
		{0x1100, 0x11FF},
		{0xA960, 0xA97F},
		{0xD7B0, 0xD7FF},
		{0x0374, 0x0374},
		{0x037E, 0x037E},
		{0x0387, 0x0387},
		{0x0958, 0x095F},
		{0x09DC, 0x09DF},
		{0x0A33, 0x0A33},
		{0x0A36, 0x0A36},
		{0x0A59, 0x0A5E},
		{0x0B5C, 0x0B5D},
		{0x0F43, 0x0FB9},
		{0x1F00, 0x1FFF},
		{0x2000, 0x2001},
		{0x2126, 0x2126},
		{0x212A, 0x212B},
		{0x2329, 0x232A},
		{0x2ADC, 0x2ADC},
		{0xF900, 0xFAFF},
		{0xFB1D, 0xFB4F},
		{0x16D40, 0x16D7F},
		{0x1D15E, 0x1D164},
		{0x1D1BB, 0x1D1C0},
		{0x2F800, 0x2FA1F},
	} {
		if r >= rg[0] && r <= rg[1] {
			return false
		}
	}

	return true
}
