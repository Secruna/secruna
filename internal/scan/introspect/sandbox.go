// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Refusal is the explanation of ErrNoRuntime, for the user.
const Refusal = "--allow-exec needs a container runtime to start stdio MCP servers in, and neither docker nor podman was found on PATH; " +
	"no server was started. Install docker or podman, or run without --allow-exec"

// RefusalExitCode is the exit code of a command that ends with ErrNoRuntime or
// ErrUntrustedRuntime.
const RefusalExitCode = 2

// The errors of RunStdio. With each of them, nothing was started.
var (
	// ErrNoRuntime: --allow-exec was given and there is no container runtime. Its text is Refusal.
	ErrNoRuntime = errors.New(Refusal)
	// ErrSandboxNetwork: --sandbox-network has a value other than none or bridge.
	ErrSandboxNetwork = errors.New("introspect: --sandbox-network takes none or bridge")
	// ErrNoTimer: StdioOptions.Timeout is nil. The time limits have no default timer.
	ErrNoTimer = errors.New("introspect: StdioOptions.Timeout is required")
	// ErrNoRoots: StdioOptions.Roots is empty or holds a path that is not absolute.
	ErrNoRoots = errors.New("introspect: StdioOptions.Roots must hold the absolute path of every scanned root")
	// ErrUntrustedRuntime: the runtime that PATH finds is a file of a scanned tree, or cannot be
	// shown not to be one. The command ends with RefusalExitCode.
	ErrUntrustedRuntime = errors.New("--allow-exec does not start the docker or podman found on PATH: it is inside a scanned directory, " +
		"or its location cannot be checked; no server was started. Remove that directory from PATH, or run without --allow-exec")
)

// Host is how RunStdio reaches the machine. This package starts no program by itself: every
// program goes through the Host that the caller supplies, and RunStdio asks it only for the
// container runtime.
type Host interface {
	// LookPath returns the absolute path of the program name found on PATH. RunStdio refuses a
	// path inside StdioOptions.Roots; whether another user can write to the program is for the
	// Host to check.
	LookPath(name string) (string, error)
	// Start runs the program at path with args, without a shell. The result writes to the
	// program's standard input and reads its standard output; Close ends the program and
	// makes a pending Read return. RunStdio limits the size of the standard output only: the
	// Host discards the standard error, which holds text of the server, and neither keeps nor
	// reports it.
	Start(ctx context.Context, path string, args []string) (io.ReadWriteCloser, error)
	// Run runs the program at path with args, without a shell, and waits for its end.
	Run(ctx context.Context, path string, args []string) error
}

// findRuntime returns the path of docker, else of podman. The first one found is the runtime:
// when it may be a file of a scanned tree the other is not tried, so that the user learns of it.
func findRuntime(h Host, roots []string) (path string, podman bool, err error) {
	if h == nil {
		return "", false, ErrNoRuntime
	}
	for _, name := range []string{"docker", "podman"} {
		p, err := h.LookPath(name)
		if err != nil || p == "" {
			continue
		}
		// a runtime that does not exist cannot be started; its path is still compared
		target, err := filepath.EvalSymlinks(p)
		if errors.Is(err, fs.ErrNotExist) {
			target, err = p, nil
		}
		if err != nil || !rooted(p) || insideRoot(p, roots) || insideRoot(target, roots) {
			return "", false, ErrUntrustedRuntime
		}

		return p, name == "podman", nil
	}

	return "", false, ErrNoRuntime
}

// rooted reports whether p does not depend on the working directory. A path that starts with a
// separator counts on every system.
func rooted(p string) bool {
	return p != "" && (filepath.IsAbs(p) || os.IsPathSeparator(p[0]))
}

// insideRoot reports whether path is a scanned root or below one, by name or because a
// directory above it is the same directory as the root (a link, or a name in another letter
// case). What cannot be read counts as inside; what does not exist is compared by name only.
func insideRoot(path string, roots []string) bool {
	for _, root := range roots {
		scanned, err := os.Stat(root)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return true
		}
		for dir := filepath.Clean(path); ; dir = filepath.Dir(dir) {
			if dir == filepath.Clean(root) {
				return true
			}
			info, err := os.Stat(dir)
			if err != nil && !errors.Is(err, fs.ErrNotExist) || err == nil && scanned != nil && os.SameFile(info, scanned) {
				return true
			}
			if dir == filepath.Dir(dir) {
				break
			}
		}
	}

	return false
}

// sandboxArgs returns the arguments of the container runtime (scan-engine §8.6): the
// documented hardening, the name that the kill needs, the image and the command. Nothing of a
// configuration is among the options.
func sandboxArgs(podman bool, name, network, image string, command []string) []string {
	args := []string{"run"}
	if podman {
		// podman copies the proxy variables of its own environment into a container, and with
		// env_host in containers.conf its whole environment.
		args = append(args, "--http-proxy=false", "--env-host=false")
	}
	args = append(args,
		"--rm", "-i", "--network", network, "--read-only", "--tmpfs", "/tmp:rw,size=256m", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--pids-limit", "256", "--memory", "512m", "--cpus", "1", "--user", "65532:65532",
		"--env", "HOME=/tmp")
	if !podman {
		// The docker client adds the proxies of its config.json, which may carry credentials, to
		// every container, except a name that the command line sets: set each one empty.
		for _, n := range []string{"HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY"} {
			args = append(args, "--env", n+"=", "--env", strings.ToLower(n)+"=")
		}
	}
	args = append(args, "--name", name, image)

	return append(args, command...)
}

// runner returns the command line of a package launcher inside its image, nil for a command
// that is not a package launcher.
func runner(launcher string) []string {
	switch launcher {
	case "npx":
		return []string{"npx", "--yes"}
	case "pnpm-dlx":
		return []string{"pnpm", "dlx"}
	case "yarn-dlx":
		return []string{"yarn", "dlx"}
	case "bunx":
		return []string{"bunx"}
	case "uvx", "pipx-run": // both run in the uv image
		return []string{"uvx"}
	case "dnx":
		return []string{"dnx", "--yes"}
	}

	return nil
}

// pinnedImages reads the entries of the data list introspect_images, "<launcher> <image>",
// and returns the image of each package launcher. An entry is used only when its image
// reference ends with a sha256 digest; any other entry gives no image, so that the launcher
// is reported unavailable.
func pinnedImages(entries []string) map[string]string {
	images := map[string]string{}
	for _, e := range entries {
		launcher, image, _ := strings.Cut(e, " ")
		digest := image[strings.LastIndex(image, "@")+1:]
		hex := strings.TrimPrefix(digest, "sha256:")
		if runner(launcher) == nil || !imageRef(image) || len(hex) != 64 || hex == digest || strings.Trim(hex, "0123456789abcdef") != "" {
			continue
		}
		images[launcher] = image
	}

	return images
}

// imageRef reports whether s can stand where the runtime expects an image: it starts with a
// letter or a digit and holds only characters of an image reference, so that the runtime
// never reads it as an option.
func imageRef(s string) bool {
	alnum := func(c rune) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }
	if s == "" || !alnum(rune(s[0])) {
		return false
	}

	return !strings.ContainsFunc(s, func(c rune) bool { return !alnum(c) && !strings.ContainsRune("._/:@-", c) })
}

// launchObject is the canonical stdio object of pkg/mcpid, as far as the sandbox reads it.
// Its strings are normalised and redacted: a path below the home directory or the repository
// starts with <home> or <workspace>, and a credential is the word <redacted>.
type launchObject struct {
	T            string   `json:"t"`
	Cmd          string   `json:"cmd"`
	LauncherArgs []string `json:"launcher_args"`
	Pkg          string   `json:"pkg"`
	Bin          string   `json:"bin"`
	Args         []string `json:"args"`
}

// plan decides how a server is started in a container: the image, the command inside it and
// the network. A server that cannot run there without something of the host has a detail
// instead, and then nothing is started for it. For docker-run and podman-run the image is the
// server's own, every configured option is dropped and the network is none: there is nothing
// to download. A package launcher runs in its pinned image, and only with the bridge network.
func plan(canonical []byte, images map[string]string, bridge bool) (image string, command []string, network, detail string) {
	var o launchObject
	if json.Unmarshal(canonical, &o) != nil || o.T != "stdio" {
		return "", nil, "", DetailUnsupported
	}
	container := o.Cmd == "docker-run" || o.Cmd == "podman-run"
	run := runner(o.Cmd)
	redacted := func(s string) bool { return strings.Contains(s, "<redacted>") }
	switch {
	case !container && run == nil:
		return "", nil, "", DetailHostProgram
	case slices.ContainsFunc(o.Args, redacted) || redacted(o.Bin) || redacted(o.Pkg):
		return "", nil, "", DetailRedacted
	case slices.ContainsFunc(o.Args, func(a string) bool { return hostPath(a, container) }):
		return "", nil, "", DetailHostPath
	}
	eco, spec, _ := strings.Cut(o.Pkg, ":")
	if container {
		if eco != "oci" || !imageRef(spec) {
			return "", nil, "", DetailUnsupported
		}

		return spec, o.Args, "none", ""
	}
	registry := eco == "npm" || eco == "pypi" || eco == "nuget"
	switch {
	case eco == "npm-file" || registry && hostPath(spec, false):
		return "", nil, "", DetailLocal
	case !registry || spec == "" || strings.HasPrefix(spec, "-") || o.Bin != "" || len(o.LauncherArgs) > 0:
		return "", nil, "", DetailUnsupported
	case images[o.Cmd] == "":
		return "", nil, "", DetailNoImage
	case !bridge:
		return "", nil, "", DetailNeedsNetwork
	}
	if name, version, ok := strings.Cut(spec, "@"); eco == "pypi" && ok {
		switch { // the coordinate name@version, written as a requirement again
		case version == "" || version == "latest":
			spec = name
		case version[0] >= '0' && version[0] <= '9':
			spec = name + "==" + version
		case strings.ContainsRune("<>=!~", rune(version[0])):
			spec = name + version
		default: // a URL or a word: joined to the name it would be another package
			return "", nil, "", DetailUnsupported
		}
	}
	run = append(run, spec)
	if o.Cmd == "dnx" && len(o.Args) > 0 {
		run = append(run, "--") // dnx reads its own options after the package too
	}

	return images[o.Cmd], append(run, o.Args...), "bridge", ""
}

// pathStart matches the start of a path of the host: absolute, relative with a leading dot, a
// Windows drive or share, or a file URL.
var pathStart = regexp.MustCompile(`^(?:/|\.\.?(?:[/\\=:,;"]|$)|[A-Za-z]:[/\\]|\\\\|(?i:file):)`)

// endsWithScheme reports whether s, the text before a "://", ends with the scheme of a URL. The
// name of an option ("--dir") is none, since a scheme starts with a letter.
func endsWithScheme(s string) bool {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	scheme := s[len(strings.TrimRight(s, letters+"0123456789+.-")):]

	return scheme != "" && strings.Contains(letters, scheme[:1])
}

// hostPath reports whether an argument names a path of the host: at its start, after one of
// = : , ; " or joined to a one-letter option ("-d/x"). In a container of the server's own image
// an absolute or relative path is a path of the image, so only the home directory and the
// repository count there. A relative name without a leading dot ("data") cannot be told from
// any other word and is not detected; the container has no host directory in which it, or a
// path that is missed, could be found.
func hostPath(arg string, container bool) bool {
	if strings.Contains(arg, "<home>") || strings.Contains(arg, "<workspace>") {
		return true
	}
	if !container && len(arg) > 2 && arg[0] == '-' && arg[1] != '-' && arg[2] == '/' {
		return true
	}
	for i := range len(arg) {
		if i > 0 && !strings.ContainsRune(`=:,;"`, rune(arg[i-1])) {
			continue
		}
		s := arg[i:]
		if i > 0 && arg[i-1] == ':' && strings.HasPrefix(s, "//") && endsWithScheme(arg[:i-1]) {
			continue // the "//" of a URL
		}
		// "~=" is an operator of a Python version range
		if strings.HasPrefix(s, "~") && !strings.HasPrefix(s, "~=") || !container && pathStart.MatchString(s) {
			return true
		}
	}

	return false
}
