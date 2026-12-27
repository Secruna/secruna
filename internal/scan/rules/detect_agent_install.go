// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"path"
	"slices"
	"strings"
)

// unpinnedPackage returns the known agent package when its selector does
// not fix a version. npm selectors use semver; PyPI accepts shorter releases.
func unpinnedPackage(spec string) string {
	name, version := spec, ""
	if i := strings.LastIndex(spec, "@"); i > 0 {
		name, version = spec[:i], spec[i+1:]
	}
	packages := packageCLIs()
	if _, known := packages[name]; known && name != "aider-chat" {
		if !isVersion(version) {
			return name
		}
		return ""
	}
	// An extra selects dependencies, not a version. Normalize PyPI names.
	name = spec
	if i := strings.IndexAny(name, "[<>=!~;@ "); i >= 0 {
		name = name[:i]
	}
	name = strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(name))
	if name != "aider-chat" {
		return ""
	}
	_, version, exact := strings.Cut(spec, "==")
	if _, err := parsePEP440(version); !exact || err != nil {
		return name
	}
	return ""
}

// unpinnedRunner examines package selectors before the invoked command.
// Arguments of that command are not additional packages to install.
func unpinnedRunner(args []string) []string {
	var out []string
	explicit := false
	add := func(spec string) {
		if name := unpinnedPackage(spec); name != "" {
			out = append(out, name)
		}
	}
	for k := 0; k < len(args); k++ {
		option, value, eq := strings.Cut(args[k], "=")
		selector := slices.Contains([]string{"-p", "--package", "--from", "--with", "--spec"}, option)
		if slices.Contains(runnerValueOptions(), option) {
			if !eq && k+1 < len(args) {
				k++
				value = args[k]
			}
			if selector {
				explicit = true
				add(value)
			}
		} else if args[k] != "" && !strings.HasPrefix(args[k], "-") {
			if !explicit {
				add(args[k])
			}
			break
		}
	}
	return out
}

// installShellInput distinguishes code read from stdin from a local script
// or a -c command whose stdin is only data.
func installShellInput(words []string) (file string, stdin bool) {
	if len(words) == 0 || !isShell(path.Base(words[0])) {
		return "", false
	}
	for k := 1; k < len(words); k++ {
		a := words[k]
		if a == "--" {
			if k+1 < len(words) {
				return words[k+1], false
			}
			break
		}
		if a == "-o" || a == "+o" {
			k++
			continue
		}
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "c") {
				return "", false
			}
			if strings.Contains(a, "s") {
				return "", true
			}
			continue
		}
		return a, false
	}
	return "", true
}

// downloadFile reads the explicit destination and URL of curl or wget.
func downloadFile(words []string) (file, ref string) {
	if len(words) == 0 {
		return "", ""
	}
	var short, long string
	switch path.Base(words[0]) {
	case "curl":
		short, long = "-o", "--output"
	case "wget":
		short, long = "-O", "--output-document"
	default:
		return "", ""
	}
	for k := 1; k < len(words); k++ {
		a := words[k]
		switch {
		case a == short || a == long:
			if k+1 < len(words) {
				k++
				file = words[k]
			}
		case strings.HasPrefix(a, short):
			file = strings.TrimPrefix(a, short)
		case strings.HasPrefix(a, long+"="):
			file = strings.TrimPrefix(a, long+"=")
		case strings.HasPrefix(a, "https://") || strings.HasPrefix(a, "http://"):
			ref = a
		}
	}
	return file, ref
}

// savedInstall follows an immediately preceding download into the local
// script executed by the shell. No file is opened or command executed.
func savedInstall(words, prev []string) string {
	script, _ := installShellInput(words)
	file, ref := downloadFile(prev)
	if script == "" || file == "" || file == "-" || strings.ContainsAny(script+file, "$`~") {
		return ""
	}
	if path.Clean(script) == path.Clean(file) {
		return ref
	}
	return ""
}
