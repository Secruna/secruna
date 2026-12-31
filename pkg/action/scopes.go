// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"errors"
	"fmt"
	"strings"
)

// The built-in scopes of guard-classification §4.4.
const (
	ScopeWorkspace = "workspace"
	ScopeHome      = "home"
	ScopeTemp      = "temp"
	ScopeSecrets   = "secrets"
	ScopeGuard     = "guard"
)

// ErrBadScope is the error of a scope set that cannot be built. The error text never holds a
// path.
var ErrBadScope = errors.New("invalid scope")

// secretsHome is the list of secrets entries below the home directory that every operating
// system has (§4.4, row secrets).
func secretsHome() []string {
	return []string{
		"~/.ssh/**", "~/.aws/**", "~/.azure/**", "~/.config/gcloud/**", "~/.kube/config", "~/.kube/*.yaml",
		"~/.gnupg/**", "~/.netrc", "~/.npmrc", "~/.yarnrc.yml", "~/.pypirc", "~/.docker/config.json",
		"~/.git-credentials", "~/.config/gh/hosts.yml", "~/.config/git/credentials",
		"~/.terraform.d/credentials.tfrc.json", "~/.vault-token", "~/.claude.json", "~/.claude/.credentials.json",
		"~/.codex/auth.json", "~/.cursor/cli-config.json", "~/.copilot/mcp-oauth-config/**", "~/.copilot/mcp-secrets/**",
	}
}

// secretsAnywhere is the list of names that are secret wherever they are, on every operating
// system (§4.4, row secrets).
func secretsAnywhere() []string {
	return []string{
		"**/.env", "**/.env.*", "**/.envrc", "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx", "**/id_rsa", "**/id_rsa.*",
		"**/id_ed25519", "**/id_ed25519.*", "**/id_ecdsa", "**/id_ecdsa.*", "**/.secrets/**",
	}
}

// builtinGlobs returns the globs of the scope home, temp or secrets for an operating system,
// as the table of §4.4 writes them. An entry that begins with "~", "$NAME" or "%NAME%" is
// below that directory. It returns nil for another scope or system: workspace and guard have
// no fixed list.
func builtinGlobs(osName, scope string) []string {
	windows := osName == goosWindows

	switch {
	case osName != goosLinux && osName != goosDarwin && !windows:
		return nil
	case scope == ScopeHome && windows:
		return []string{"%USERPROFILE%/**"}
	case scope == ScopeHome:
		return []string{"~/**"}
	case scope == ScopeTemp && windows:
		return []string{"%TEMP%/**", "%TMP%/**", "c:/windows/temp/**"}
	case scope == ScopeTemp && osName == goosDarwin:
		return []string{"/private/tmp/**", "/private/var/folders/*/*/T/**", "$TMPDIR/**"}
	case scope == ScopeTemp:
		return []string{"/tmp/**", "/var/tmp/**", "$TMPDIR/**"}
	case scope != ScopeSecrets:
		return nil
	}

	globs := secretsHome()

	for i := range globs {
		if windows {
			globs[i] = "%USERPROFILE%" + globs[i][1:]
		}
	}

	if osName == goosDarwin {
		globs = append(globs, "~/library/keychains/**", "/library/keychains/**")
	}

	globs = append(globs, secretsAnywhere()...)

	switch osName {
	case goosLinux:
		globs = append(globs, "~/.local/share/keyrings/**")
	case goosWindows:
		globs = append(globs, "%APPDATA%/microsoft/credentials/**", "%LOCALAPPDATA%/microsoft/credentials/**",
			"%APPDATA%/gcloud/**")
	}

	return globs
}

// Scopes is the set of built-in scopes of one process: workspace, home, temp, secrets and
// guard (§4.4), with their globs normalised for one operating system. It is immutable and
// safe for concurrent use. A nil set holds no path.
type Scopes struct {
	globs map[string][]scopeGlob
}

// scopeGlob is one glob of a scope, with the text it was built from.
type scopeGlob struct {
	text string
	glob *Glob
}

// NewScopes builds the built-in scopes for ctx.OS. workspaceRoots are the directories of the
// scope workspace (the repository root or cwd, and the client's additional roots); guard is
// the protected set of Guard's own files as globs of the dialect of §4.5, which the caller
// computes. ctx.Home is the home directory from the account database: "~" and %USERPROFILE%
// are that directory, whatever ctx.Env says. $TMPDIR, %TEMP% and %TMP% are read from ctx.Env,
// and a temp entry whose variable is absent is left out. %APPDATA% and %LOCALAPPDATA% are the
// default locations in the profile and, when ctx.Env has them, their values as well.
//
// The home directory, every root and every variable value is normalised like a path, links
// resolved (§4.2: the scope roots are resolved once per process), and must be absolute:
// ctx.Cwd is not used. They are directories, so a glob character in them is text. NewScopes
// fails with ErrBadScope when one of them is unresolved, when the operating system is unknown,
// or when a temp variable names a root, home or an ancestor of home, or a directory inside or
// above a location of secrets or guard, and with ErrBadGlob for an invalid guard glob.
func NewScopes(ctx PathContext, workspaceRoots, guard []string) (*Scopes, error) {
	return newScopes(ctx, workspaceRoots, guard, ctx.Lookups.host())
}

func newScopes(ctx PathContext, workspaceRoots, guard []string, host hostFS) (*Scopes, error) {
	ctx.Cwd = ""
	fold := ctx.OS != goosLinux

	home, info := normalisePath("~", ctx, host)
	if info.Unresolved {
		return nil, fmt.Errorf("%w: unknown operating system or no absolute home directory", ErrBadScope)
	}

	s := &Scopes{globs: map[string][]scopeGlob{}}

	add := func(scope, text, base, pattern string) error {
		glob, err := globUnder(base, pattern, fold)
		if err != nil {
			return fmt.Errorf("scope %s: %w", scope, err)
		}

		s.globs[scope] = append(s.globs[scope], scopeGlob{text: text, glob: glob})

		return nil
	}

	for _, root := range workspaceRoots {
		dir, ok := normaliseDir(root, ctx, host)
		if !ok {
			return nil, fmt.Errorf("%w: unresolved workspace root", ErrBadScope)
		}

		if err := add(ScopeWorkspace, "", dir, "/**"); err != nil {
			return nil, err
		}
	}

	var tempDirs []string // the values of the temp variables

	for _, scope := range [...]string{ScopeHome, ScopeTemp, ScopeSecrets} {
		for _, text := range builtinGlobs(ctx.OS, scope) {
			bases, pattern, ok := builtinBases(text, home, ctx, host)
			if !ok {
				return nil, fmt.Errorf("%w: unresolved or too wide value of a variable of scope %s", ErrBadScope, scope)
			}

			for _, base := range bases {
				if scope == ScopeTemp && base != "" {
					tempDirs = append(tempDirs, base)
				}

				if err := add(scope, text, base, pattern); err != nil {
					return nil, err
				}
			}
		}
	}

	for _, text := range guard {
		glob, err := compileGlob(text, ctx, host)
		if err != nil {
			return nil, fmt.Errorf("scope %s: %w", ScopeGuard, err)
		}

		s.globs[ScopeGuard] = append(s.globs[ScopeGuard], scopeGlob{text: text, glob: glob})
	}

	for _, dir := range tempDirs {
		if s.overlaps(dir, ScopeSecrets) || s.overlaps(dir, ScopeGuard) {
			return nil, fmt.Errorf("%w: a variable of scope %s names a protected location", ErrBadScope, ScopeTemp)
		}
	}

	return s, nil
}

// overlaps reports whether dir, a normalised directory, is inside scope or above a location
// that a glob of scope names. A glob that begins with "**" names no location: every directory
// is above it.
func (s *Scopes) overlaps(dir, scope string) bool {
	name, ok := pathSegments(dir)
	if !ok {
		return true
	}

	for _, g := range s.globs[scope] {
		if g.glob.matchSegments(name) || g.glob.below(name) {
			return true
		}
	}

	return false
}

// builtinBases splits an entry of builtinGlobs into the directories it is below (one empty
// string for an entry with its own root) and the rest. An entry below $TMPDIR, %TEMP% or %TMP%
// has no directory when ctx.Env lacks the variable. An entry below %APPDATA% or %LOCALAPPDATA%
// is always below the default location in the profile, and below the value of the variable
// too, so that an absent or redirected variable does not take a credential store out of
// secrets. ok is false when the value of a variable is unresolved, or when a temp value is too
// wide (tooWide).
func builtinBases(text, home string, ctx PathContext, host hostFS) (bases []string, pattern string, ok bool) {
	variable, rest, _ := strings.Cut(text, "/")
	profile := strings.TrimSuffix(home, "/")
	temp := false

	switch variable {
	case "~", "%USERPROFILE%":
		return []string{home}, "/" + rest, true
	case "%APPDATA%":
		bases = []string{profile + "/appdata/roaming"}
	case "%LOCALAPPDATA%":
		bases = []string{profile + "/appdata/local"}
	case "$TMPDIR", "%TEMP%", "%TMP%":
		temp = true
	default:
		return []string{""}, text, true
	}

	if value := ctx.Env[strings.Trim(variable, "$%")]; value != "" {
		dir, ok := normaliseDir(value, ctx, host)
		if !ok || (temp && tooWide(dir, home)) {
			return nil, "", false
		}

		bases = append(bases, dir)
	}

	return bases, "/" + rest, true
}

// normaliseDir normalises a workspace root or the value of a variable. NormalisePath refuses a
// glob character, because in a path word the shell would expand it; the name of a directory
// may hold one. Such a name must be absolute and hold nothing else that a path word expands.
func normaliseDir(dir string, ctx PathContext, host hostFS) (string, bool) {
	out, info := normalisePath(dir, ctx, host)
	if !info.Unresolved || !strings.ContainsAny(dir, "*?[`") {
		return out, !info.Unresolved
	}

	refused := "\x00$"
	if ctx.OS == goosWindows {
		refused += "%"
	}

	s, _ := slashed(dir, ctx.OS == goosWindows)
	if !isAbsPath(s) || strings.HasPrefix(s, "//?/") || strings.ContainsAny(s, refused) {
		return "", false
	}

	// The value of a variable is inserted as text (§4.2 step 3).
	ctx.Env = map[string]string{"PWD": dir}
	out, info = normalisePath("$PWD", ctx, host)

	return out, !info.Unresolved
}

// tooWide reports whether a temp root dir is a file-system, drive or UNC share root, or the home
// directory or one of its ancestors: temp would then hold the credential stores of home.
func tooWide(dir, home string) bool {
	segs, _ := pathSegments(dir)
	parent := strings.TrimSuffix(dir, "/") + "/"
	rootSegments := 1
	if strings.HasPrefix(dir, "//") {
		rootSegments = 4 // Two leading separators, the server and the share.
	}

	return len(segs) <= rootSegments || dir == home || strings.HasPrefix(home, parent)
}

// InScope reports whether path is inside the built-in scope named scope. path is a path as
// NormalisePath returns it for the operating system of the set. An unresolved path (the empty
// string, §4.3), a path that is relative or not clean, and a scope that this set does not
// have are outside: InScope is then false, so a caller that protects a scope decides
// separately what an unresolved path means (path_not_in matches it).
func (s *Scopes) InScope(path, scope string) bool {
	if s == nil {
		return false
	}

	name, ok := pathSegments(path)
	if !ok {
		return false
	}

	for _, g := range s.globs[scope] {
		if g.glob.matchSegments(name) {
			return true
		}
	}

	return false
}
