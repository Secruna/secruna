// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

// Launcher resolution (scan-engine §8.2 step 5), as LAUNCHERS, identify_launcher,
// resolve_package_launcher and resolve_docker of mcpid_ref.py. Where the launcher table of
// §8.2 and the reference differ, the reference (and its vectors) wins.

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// resolved is the outcome of a launcher: package coordinate, pinned, behaviour-affecting
// options, the bin name when it is kept, the server arguments, and whether -y or --yes was one
// of the launcher's own (neutral) options.
type resolved struct {
	coord   string
	pinned  *bool
	opts    []string
	bin     string
	args    []string
	autoYes bool
}

// launcherTable lists the neutral options (dropped), the value options (consume the next token
// unless written --opt=value) and the package ecosystem of a package launcher.
type launcherTable struct {
	neutral, value []string
	eco            string
}

func packageLauncher(name string) (launcherTable, bool) {
	switch name {
	case "npx":
		return launcherTable{
			[]string{"-y", "--yes", "-q", "--quiet", "--silent", "--prefer-offline", "--prefer-online"},
			[]string{"-p", "--package", "-c", "--call", "--registry", "--cache", "--userconfig", "-w", "--workspace"},
			"npm",
		}, true
	case "pnpm-dlx":
		return launcherTable{[]string{"-s", "--silent", "--reporter=silent"}, []string{"--package", "--registry"}, "npm"}, true
	case "yarn-dlx":
		return launcherTable{[]string{"-q", "--quiet"}, []string{"-p", "--package"}, "npm"}, true
	case "bunx":
		return launcherTable{
			[]string{"--silent", "--verbose", "--bun"},
			[]string{"-p", "--package", "--cwd", "--env-file", "--minimum-release-age"},
			"npm",
		}, true
	case "uvx":
		return launcherTable{
			[]string{"-q", "--quiet", "-v", "--verbose", "--no-progress", "--offline", "--native-tls"},
			[]string{
				"--from", "--with", "--with-editable", "--with-requirements", "-p", "--python", "--index",
				"--index-url", "--extra-index-url", "--default-index", "-c", "--constraints",
			},
			"pypi",
		}, true
	case "pipx-run":
		return launcherTable{
			[]string{"-q", "--quiet", "-v", "--verbose", "--no-cache"},
			[]string{"--spec", "--python", "--pip-args", "--index-url"},
			"pypi",
		}, true
	case "dnx":
		return launcherTable{
			[]string{"-y", "--yes", "--interactive", "--disable-parallel", "--no-http-cache", "--ignore-failed-sources"},
			[]string{"--source", "--add-source", "--configfile", "--framework", "-a", "--arch", "-v", "--verbosity"},
			"nuget",
		}, true
	}
	return launcherTable{}, false
}

// identifyLauncher maps the command base name and leading sub-commands to a canonical launcher
// and the remaining tokens; "" and all arguments for a command that is not a launcher.
func identifyLauncher(base string, args []string) (string, []string) {
	lead := func(words ...string) bool {
		return len(args) >= len(words) && slices.Equal(args[:len(words)], words)
	}
	switch {
	case base == "npx", base == "bunx", base == "uvx", base == "dnx":
		return base, args
	case base == "npm" && (lead("exec") || lead("x")):
		return "npx", args[1:] // npx is the npm exec runner; one identity space
	case (base == "pnpm" || base == "yarn") && lead("dlx"):
		return base + "-dlx", args[1:]
	case base == "bun" && lead("x"):
		return "bunx", args[1:]
	case base == "uv" && lead("tool", "run"):
		return "uvx", args[2:]
	case base == "pipx" && lead("run"):
		return "pipx-run", args[1:]
	case base == "dotnet" && lead("tool", "exec"):
		return "dnx", args[2:]
	case (base == "docker" || base == "podman") && lead("run"):
		return base + "-run", args[1:]
	case (base == "docker" || base == "podman") && lead("container", "run"):
		return base + "-run", args[2:]
	}
	return "", args
}

// isYes reports whether a neutral option answers yes to the launcher's install prompt.
func isYes(opt string) bool { return opt == "-y" || opt == "--yes" }

func optString(flag string, val *string) string {
	if val == nil {
		return flag
	}
	return flag + "=" + *val
}

// resolvePackage splits the tokens after a package launcher (already reference-normalised) into
// launcher options, package and server arguments.
func resolvePackage(name string, t launcherTable, toks []string) resolved {
	var r resolved
	var npmPkgs, positional []string
	var from *string
	for i := 0; i < len(toks); {
		a := toks[i]
		if a == "--" {
			positional = toks[i+1:]
			break
		}
		if !strings.HasPrefix(a, "-") || len(a) == 1 {
			positional = toks[i:]
			break
		}
		flag, v, hasVal := strings.Cut(a, "=")
		i++
		if slices.Contains(t.neutral, flag) || slices.Contains(t.neutral, a) {
			r.autoYes = r.autoYes || isYes(a)
			continue
		}
		var val *string
		if hasVal {
			val = &v
		} else if slices.Contains(t.value, flag) {
			next := ""
			if i < len(toks) {
				next = toks[i]
			}
			val = &next
			i++
		}
		switch {
		// Only a launcher whose table lists the flag takes it as a package (pnpm dlx has no -p).
		case t.eco == "npm" && (flag == "-p" || flag == "--package") && slices.Contains(t.value, flag):
			p := ""
			if val != nil {
				p = *val
			}
			npmPkgs = append(npmPkgs, p)
		case (name == "uvx" && flag == "--from") || (name == "pipx-run" && flag == "--spec"):
			from = val
		case name == "uvx" && (flag == "-p" || flag == "--python"):
			r.opts = append(r.opts, optString("--python", val))
		default:
			r.opts = append(r.opts, optString(flag, val))
		}
	}
	spec := ""
	if len(positional) > 0 {
		spec, r.args = positional[0], positional[1:]
	}
	switch t.eco {
	case "npm":
		if len(npmPkgs) > 0 {
			r.bin, spec = spec, npmPkgs[0]
			for _, extra := range npmPkgs[1:] {
				c, _ := npmCoordinate(extra)
				r.opts = append(r.opts, "--package="+c)
			}
		}
		if spec != "" {
			r.coord, r.pinned = npmCoordinate(spec)
		}
		if r.bin != "" && strings.HasPrefix(r.coord, "npm:") && r.bin == unscopedName(r.coord[len("npm:"):]) {
			r.bin = ""
		}
	case "pypi":
		if from != nil {
			r.bin, spec = spec, *from
		}
		if spec != "" {
			r.coord, r.pinned = pypiCoordinate(spec)
		}
		if r.bin != "" && r.coord != "" {
			_, c, _ := strings.Cut(r.coord, ":")
			if pep503(r.bin) == c[:strcspn(c, "[@")] {
				r.bin = ""
			}
		}
	default: // nuget: launcher options may also follow the package token, up to "--"
		r.args = resolveNugetTail(t, r.args, &r)
		if spec != "" {
			r.coord, r.pinned = nugetCoordinate(spec)
		}
	}
	if r.coord == "" {
		r.pinned = boolPtr(false) // no package to pin is not "pinned does not apply"
	}
	// Explicit bin names bypass the argument redaction in stdio.
	r.bin = redactArgs([]string{r.bin})[0]
	return r
}

// resolveNugetTail drops neutral and collects value options after the package, up to "--".
func resolveNugetTail(t launcherTable, toks []string, r *resolved) []string {
	args := []string{}
	for j := 0; j < len(toks); j++ {
		a := toks[j]
		if a == "--" {
			return append(args, toks[j+1:]...)
		}
		flag, val, hasVal := strings.Cut(a, "=")
		switch {
		case slices.Contains(t.neutral, flag):
			r.autoYes = r.autoYes || isYes(a)
		case slices.Contains(t.value, flag):
			if !hasVal {
				val = ""
				if j+1 < len(toks) {
					val = toks[j+1]
				}
				j++
			}
			r.opts = append(r.opts, flag+"="+val)
		default:
			args = append(args, a)
		}
	}
	return args
}

// strcspn is the length of the prefix of s without any byte of chars.
func strcspn(s, chars string) int {
	if i := strings.IndexAny(s, chars); i >= 0 {
		return i
	}
	return len(s)
}

func dockerBool(flag string) bool {
	switch flag {
	case "-i", "--interactive", "-t", "--tty", "-d", "--detach", "--rm", "--init", "--privileged",
		"--read-only", "-P", "--publish-all", "-q", "--quiet", "--no-healthcheck", "--oom-kill-disable":
		return true
	}
	return false
}

func dockerNeutral(flag string) bool {
	switch flag {
	case "-i", "--interactive", "-t", "--tty", "--rm", "--init", "-q", "--quiet":
		return true
	}
	return false
}

var driveLetterRe = regexp.MustCompile(`^[A-Za-z]\n?$`)

// resolveDocker splits the tokens after docker run or podman run (already reference-normalised)
// into kept options, image coordinate and container arguments. There is no "--" handling: the
// reference implementation has none.
func resolveDocker(toks []string, c Context) resolved {
	var r resolved
	for i := 0; i < len(toks); {
		a := toks[i]
		if !strings.HasPrefix(a, "-") || len(a) == 1 {
			// R1 on the image token too: a misparsed KEY=secret never reaches pkg.
			r.coord, r.pinned = ociCoordinate(redactArgs([]string{a})[0])
			r.args = toks[i+1:]
			return r
		}
		next := func() string {
			i++
			if i < len(toks) {
				return toks[i]
			}
			return ""
		}
		var flag string
		var val *string
		if strings.HasPrefix(a, "--") {
			f, v, hasVal := strings.Cut(a, "=")
			flag = f
			switch {
			case hasVal:
				val = &v
			case !dockerBool(f):
				n := next()
				val = &n
			}
			i++
			if dockerNeutral(flag) {
				continue
			}
		} else {
			// Combined short flags as pflag reads them: leading booleans, then at most
			// one value flag whose value is the rest of the token or the next token.
			letters := a[1:]
			for letters != "" {
				l, size := utf8.DecodeRuneInString(letters)
				if !dockerBool("-" + string(l)) {
					break
				}
				if !dockerNeutral("-" + string(l)) {
					r.opts = append(r.opts, "-"+string(l))
				}
				letters = letters[size:]
			}
			if letters == "" {
				i++
				continue
			}
			_, size := utf8.DecodeRuneInString(letters)
			flag = "-" + letters[:size]
			v := letters[size:]
			if v == "" {
				v = next()
			}
			val = &v
			i++
		}
		r.opts = append(r.opts, dockerOption(flag, val, c))
	}
	r.pinned = boolPtr(false) // no image
	return r
}

// dockerOption is the canonical form of one kept docker option; val is nil for a boolean.
func dockerOption(flag string, val *string, c Context) string {
	if val == nil {
		return flag
	}
	v := *val
	switch flag {
	case "-e", "--env":
		k, _, hasVal := strings.Cut(v, "=")
		if v = k; hasVal {
			v += "=" + redacted
		}
		flag = "--env"
	case "-v", "--volume":
		flag = "--volume"
		src, rest, hasSep := strings.Cut(v, ":")
		if driveLetterRe.MatchString(src) && (strings.HasPrefix(rest, `\`) || strings.HasPrefix(rest, "/")) {
			var d2 string
			d2, rest, hasSep = strings.Cut(rest, ":") // Windows drive letter: C:\x:/y
			src += ":" + d2
		}
		v = normArg(src, c)
		if hasSep {
			v += ":" + rest
		}
	case "--env-file":
		v = normArg(v, c)
	case "--mount":
		parts := strings.Split(v, ",")
		for j, kv := range parts {
			if k, src, ok := strings.Cut(kv, "="); ok && (k == "source" || k == "src") {
				parts[j] = k + "=" + normArg(src, c)
			}
		}
		v = strings.Join(parts, ",")
	case "-w", "--workdir":
		flag = "--workdir"
	}
	return flag + "=" + v
}
