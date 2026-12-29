// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

// Package coordinates and pinned for npm, PyPI, NuGet and OCI (scan-engine §8.2 step 5), as
// npm_coordinate, pypi_coordinate, nuget_coordinate and oci_coordinate of mcpid_ref.py. Python
// `$` also matches before a final newline; the expressions below carry `\n?` for that.

import (
	"regexp"
	"slices"
	"strings"
)

var (
	semverExactRe = regexp.MustCompile(`^v?=?(\p{Nd}+)\.(\p{Nd}+)\.(\p{Nd}+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?\n?$`)
	hexCommitRe   = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?\n?$`)
	pep503SepRe   = regexp.MustCompile(`[-_.]+`)
	pySpecRe      = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?[` + pySpace + `]*(.*)$`)
	pyVersionRe   = regexp.MustCompile(`^[0-9][0-9A-Za-z.+!-]*\n?$`)
	nugetExactRe  = regexp.MustCompile(`^\p{Nd}+(\.\p{Nd}+){1,3}(-[0-9A-Za-z.-]+)?\n?$`)
	ociDigestRe   = regexp.MustCompile(`^sha256:[0-9a-f]{64}\n?$`)
)

func boolPtr(b bool) *bool { return &b }

// unscopedName is the package name without scope and version. A scope without a name has
// none (the reference implementation raises there).
func unscopedName(nameAndVersion string) string {
	if !strings.HasPrefix(nameAndVersion, "@") {
		name, _, _ := strings.Cut(nameAndVersion, "@")
		return name
	}
	_, rest, ok := strings.Cut(nameAndVersion, "/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "@")
	return name
}

// npmCoordinate returns the canonical coordinate of an npm package spec and whether it is
// pinned (nil for a local path).
func npmCoordinate(spec string) (string, *bool) {
	s := redactPackageURL(spec)
	if hasAnyPrefix(s, "file:", ".", "/", "<workspace>", "<home>") {
		return "npm-file:" + s, nil
	}
	if hasAnyPrefix(s, "http://", "https://") && !hasAnyPrefix(s, "https://github.com/", "http://github.com/") {
		return "npm-url:" + s, boolPtr(false)
	}
	first, _, _ := strings.Cut(s, "/")
	if hasAnyPrefix(s, "git+", "git://", "github:", "gitlab:", "bitbucket:", "https://github.com/", "http://github.com/") ||
		(strings.Contains(s, "/") && !strings.HasPrefix(s, "@") && !strings.Contains(first, "@")) {
		url, ref, _ := strings.Cut(s, "#")
		coord := "npm-git:" + url
		if ref != "" {
			coord += "#" + ref
		}
		return coord, boolPtr(hexCommitRe.MatchString(alower(ref)))
	}
	idx := strings.Index(s, "@")
	if strings.HasPrefix(s, "@") {
		if idx = strings.Index(s[1:], "@"); idx >= 0 {
			idx++
		}
	}
	if idx < 0 {
		return "npm:" + alower(s), boolPtr(false)
	}
	name, ver := alower(s[:idx]), s[idx+1:]
	if semverExactRe.MatchString(ver) {
		return "npm:" + name + "@" + strings.TrimLeft(ver, "v="), boolPtr(true)
	}
	return "npm:" + name + "@" + ver, boolPtr(false)
}

// pep503 is the normalised PyPI project name.
func pep503(name string) string { return alower(pep503SepRe.ReplaceAllString(name, "-")) }

// pypiCoordinate returns the canonical coordinate of a PyPI requirement and whether it is pinned.
func pypiCoordinate(spec string) (string, *bool) {
	s := redactPackageURL(spec)
	if strings.HasPrefix(s, "git+") {
		// The revision follows the last '@' that comes after the last '/' (pip VCS URL syntax).
		ref := ""
		if at := strings.LastIndex(s, "@"); at > strings.LastIndex(s, "/") {
			ref = s[at+1:]
		}
		return "pypi-git:" + s, boolPtr(hexCommitRe.MatchString(alower(ref)))
	}
	m := pySpecRe.FindStringSubmatch(s)
	if m == nil {
		return "pypi:" + s, boolPtr(false)
	}
	extras := m[2]
	if extras != "" {
		var items []string
		for _, x := range strings.Split(extras[1:len(extras)-1], ",") {
			if x = pyStrip(x); x != "" {
				items = append(items, pep503(x))
			}
		}
		slices.Sort(items)
		extras = "[" + strings.Join(slices.Compact(items), ",") + "]"
	}
	rest := strings.ReplaceAll(m[3], " ", "")
	base := "pypi:" + pep503(m[1]) + extras
	switch {
	case rest == "":
		return base, boolPtr(false)
	case strings.HasPrefix(rest, "@"):
		ver := rest[1:]
		return base + "@" + ver, boolPtr(ver != "latest" && pyVersionRe.MatchString(ver))
	// Unlike the reference, the operand of == and === must be a version: no wildcard, comma,
	// empty operand or "latest" is pinned (§8.2).
	case strings.HasPrefix(rest, "===") && pyVersionRe.MatchString(rest[3:]):
		return base + "@" + rest[3:], boolPtr(true)
	case strings.HasPrefix(rest, "==") && pyVersionRe.MatchString(rest[2:]):
		return base + "@" + rest[2:], boolPtr(true)
	}
	return base + "@" + rest, boolPtr(false)
}

// redactPackageURL applies R1 before a coordinate prefix can hide URL userinfo. Restrict
// this to URLs so requirement names ending in a credential suffix retain their version.
func redactPackageURL(spec string) string {
	s := pyStrip(spec)
	if strings.Contains(s, "://") {
		return redactArgs([]string{s})[0]
	}
	return s
}

// outputPackage is coord for Launch.Package: without the credentials of a URL anywhere in it,
// also those that R1 leaves in the hashed pkg member ("name @ URL", a token as the user name, a
// credential query pair). A whole ${...} reference is kept.
func outputPackage(coord string) string {
	if !strings.Contains(coord, "://") {
		return coord
	}
	// The scheme and the user information, up to the last "@" of the authority. Compiled here and
	// not at package level: only a URL coordinate needs it, and the hook links this package.
	userinfo := regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*)://([^/?#` + pySpace + `]*)@`)
	coord = userinfo.ReplaceAllStringFunc(coord, func(s string) string {
		m := userinfo.FindStringSubmatch(s)
		user, password, hasPassword := strings.Cut(m[2], ":")
		if refFullRe.MatchString(m[2]) { // "${NAME:-default}" holds a colon
			user, password, hasPassword = m[2], "", false
		}
		// Over HTTP a user without a password is a token; over SSH it is an account name.
		scheme := alower(m[1])
		http := strings.HasSuffix(scheme, "http") || strings.HasSuffix(scheme, "https")
		if user != "" && !refFullRe.MatchString(user) && (valueIsSecret(user) || (http && password == "")) {
			user = redacted
		}
		if password != "" && !refFullRe.MatchString(password) {
			password = redacted
		}
		if hasPassword {
			user += ":" + password
		}
		return m[1] + "://" + user + "@"
	})
	return redactUnparsed(coord)
}

// nugetCoordinate returns the canonical coordinate of a NuGet Name[@version] and whether it is
// pinned (an exact numeric version).
func nugetCoordinate(spec string) (string, *bool) {
	name, ver, _ := strings.Cut(spec, "@")
	coord := "nuget:" + alower(name)
	if ver != "" {
		coord += "@" + ver
	}
	return coord, boolPtr(ver != "" && nugetExactRe.MatchString(ver))
}

// ociCoordinate returns the canonical coordinate of an image reference and whether it is pinned
// (a sha256 digest).
func ociCoordinate(ref string) (string, *bool) {
	r, digest, _ := strings.Cut(pyStrip(ref), "@")
	registry, path := "docker.io", r
	if first, rest, _ := strings.Cut(r, "/"); rest != "" && (strings.ContainsAny(first, ".:") || first == "localhost") {
		registry, path = alower(first), rest
	}
	tag := ""
	if strings.Contains(path[strings.LastIndex(path, "/")+1:], ":") {
		i := strings.LastIndex(path, ":")
		path, tag = path[:i], path[i+1:]
	}
	if registry == "docker.io" && !strings.Contains(path, "/") {
		path = "library/" + path
	}
	if digest != "" {
		d := alower(digest)
		return "oci:" + registry + "/" + path + "@" + d, boolPtr(ociDigestRe.MatchString(d))
	}
	if tag == "" {
		tag = "latest"
	}
	return "oci:" + registry + "/" + path + ":" + tag, boolPtr(false)
}
