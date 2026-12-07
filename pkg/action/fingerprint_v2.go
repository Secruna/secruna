// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/schema"
)

// Bindings are the content bindings of fingerprint version 2: the record type of pkg/schema.
type Bindings = schema.Bindings

// ErrBindings is wrapped by every error for bindings that are not those of conventions §4.2
// or that apply and cannot be computed. A caller creates or consumes no approval then. The
// message never carries a file content, a variable value or a URL.
var ErrBindings = errors.New("action: the bindings of the version-2 fingerprint are malformed or cannot be computed")

// Limits of the file bindings (conventions §4.2) and of the files read for the git bindings.
const (
	MaxBoundFileSize = 1 << 20 // a larger file is not hashed: file.unbound
	MaxBoundFiles    = 8       // more files are not hashed: file.unbound

	maxPackedRefsBytes = 8 << 20
)

// BindingEnvNames returns the fixed list of environment variables that env.sha256 covers
// (conventions §4.2): the variables that select the account, cluster, registry or host a
// command acts on.
func BindingEnvNames() []string {
	return []string{
		"AWS_PROFILE", "AWS_REGION", "AWS_ROLE_ARN", "KUBECONFIG", "KUBECTL_CONTEXT", "GOOGLE_CLOUD_PROJECT",
		"ARM_SUBSCRIPTION_ID", "NPM_CONFIG_REGISTRY", "DOCKER_HOST", "GH_HOST",
	}
}

// membersV2 is the canonical object of fingerprint version 2: the members of version 1 with
// v 2, and bindings.
type membersV2 struct {
	members

	Bindings Bindings `json:"bindings"`
}

// FingerprintV2 returns the version-2 action fingerprint of conventions §4.2, which binds an
// approver-routed request to one exact action and to the state behind it: the SHA-256 of the
// JCS form of the version-1 members with v 2 and the member bindings. It returns no
// fingerprint and an error that wraps ErrBindings when b is not well-formed: env.sha256 is
// required, the digests and the commit id have their shape, file.sha256 holds at most
// MaxBoundFiles entries sorted by path and excludes file.unbound.
func FingerprintV2(a Action, b Bindings) (string, error) {
	b, err := checkBindings(b)
	if err != nil {
		return "", err
	}

	m := membersOf(a)
	m.V = 2

	doc, err := canon.Marshal(membersV2{members: m, Bindings: b})
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrBindings, err)
	}

	return render(doc), nil
}

// BindingsSHA256 returns "sha256:" and the hexadecimal SHA-256 of the JCS form of b: the
// member bindings_sha256 that the device sends when it consumes a grant, and that the server
// compares with the digest of the bindings it stored. Errors are those of FingerprintV2.
func BindingsSHA256(b Bindings) (string, error) {
	b, err := checkBindings(b)
	if err != nil {
		return "", err
	}

	doc, err := canon.Marshal(b)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrBindings, err)
	}

	return render(doc), nil
}

// checkBindings returns b with an empty file list made absent, or an error for bindings
// that conventions §4.2 does not allow.
func checkBindings(b Bindings) (Bindings, error) {
	bad := func(what string) (Bindings, error) { return Bindings{}, fmt.Errorf("%w: %s", ErrBindings, what) }

	if len(b.FileSHA256) == 0 {
		b.FileSHA256 = nil
	}

	switch {
	case !isDigest(b.EnvSHA256):
		return bad("env.sha256")
	case b.GitHead != "" && !isHex(b.GitHead, 40), b.GitHead == "" && b.GitRemoteURL != "", len(b.GitRemoteURL) > maxRemoteBytes:
		return bad("git.head, git.remote_url")
	case b.FileUnbound != nil && (!*b.FileUnbound || b.FileSHA256 != nil), len(b.FileSHA256) > MaxBoundFiles:
		return bad("file.sha256, file.unbound")
	case b.MCPToolHash != "" && (!isDigest(b.MCPToolHash) || b.MCPLaunchID == ""), len(b.MCPLaunchID) > maxRemoteBytes:
		return bad("mcp.launch_id, mcp.tool_hash")
	}

	for i, f := range b.FileSHA256 {
		if f.Path == "" || len(f.Path) > maxRemoteBytes || !isDigest(f.SHA256) || (i > 0 && b.FileSHA256[i-1].Path >= f.Path) {
			return bad("file.sha256")
		}
	}

	return b, nil
}

func isDigest(s string) bool {
	hex, ok := strings.CutPrefix(s, "sha256:")

	return ok && isHex(hex, 64)
}

func isHex(s string, n int) bool {
	return len(s) == n && !strings.ContainsFunc(s, func(r rune) bool { return (r < '0' || r > '9') && (r < 'a' || r > 'f') })
}

// EnvSHA256 returns the binding env.sha256 of conventions §4.2 for the environment env: the
// digest of the JCS object that maps each set variable of BindingEnvNames to its value, and
// the sorted names of those variables for the approval card. A variable with an empty value
// counts as not set. The values are hashed and not returned.
func EnvSHA256(env func(string) string) (digest string, names []string, err error) {
	set := map[string]string{}

	for _, name := range BindingEnvNames() {
		if v := env(name); v != "" {
			set[name] = v
		}
	}

	doc, err := canon.Marshal(set)
	if err != nil {
		return "", nil, fmt.Errorf("%w: env.sha256", ErrBindings)
	}

	return render(doc), slices.AppendSeq([]string{}, slices.Values(slices.Sorted(maps.Keys(set)))), nil
}

// ChangedBindings returns the sorted names of the members that differ between two sets of
// bindings: what the device records and shows when the fingerprint computed at consumption
// is not the one of the request.
func ChangedBindings(before, after Bindings) []string {
	unbound := func(b Bindings) bool { return b.FileUnbound != nil && *b.FileUnbound }

	var out []string

	for _, m := range []struct {
		name    string
		differs bool
	}{
		{"env.sha256", before.EnvSHA256 != after.EnvSHA256},
		{"file.sha256", !slices.Equal(before.FileSHA256, after.FileSHA256)},
		{"file.unbound", unbound(before) != unbound(after)},
		{"git.head", before.GitHead != after.GitHead},
		{"git.remote_url", before.GitRemoteURL != after.GitRemoteURL},
		{"mcp.launch_id", before.MCPLaunchID != after.MCPLaunchID},
		{"mcp.tool_hash", before.MCPToolHash != after.MCPToolHash},
	} {
		if m.differs {
			out = append(out, m.name)
		}
	}

	return out
}

// ComputeBindings returns the bindings of a as the device sees them now (conventions §4.2):
// env.sha256 always; the commit of HEAD and the URL of the remote for git push and for a
// segment of class publish in a work tree; the digests of the executable and of the first
// path argument of each segment when they are regular files inside the workspace, or
// file.unbound; the launch id of a local MCP server. It reads the git directory and the
// bound files, runs no process, and is meant for the approver path only: once when the
// request is created and again when the grant is consumed. It returns no bindings and an
// error that wraps ErrBindings when a git binding applies and cannot be read.
//
// Limits: a program found through PATH is not bound; only the first publishing segment in a
// work tree gives the git bindings; mcp.tool_hash is not computed (no inventory is read); a
// command line that was not parsed gives file.unbound.
func ComputeBindings(a Action, env func(string) string) (Bindings, error) {
	var b Bindings

	digest, _, err := EnvSHA256(env)
	if err != nil {
		return Bindings{}, err
	}

	b.EnvSHA256 = digest

	if a.MCP != nil && strings.HasPrefix(a.MCP.ServerIdentity, "sl1:") {
		b.MCPLaunchID = a.MCP.ServerIdentity
	}

	if a.Shell != nil {
		if err := bindShell(a, &b); err != nil {
			return Bindings{}, err
		}
	}

	return b, nil
}

// bindShell adds the git and file bindings of the segments of a shell command.
func bindShell(a Action, b *Bindings) error {
	sh := a.Shell

	var flat []classify.Effective

	effs, err := classify.Unwrap(sh.Command)
	for e := range walkEffective(effs) { // the order in which Normalise appends the segments
		flat = append(flat, e)
	}

	if err != nil || sh.Truncated != nil || sh.ParseError != "" || len(flat) != len(sh.Segments) {
		if sh.Class == classPublish {
			return fmt.Errorf("%w: a publishing command that was not parsed", ErrBindings)
		}

		b.FileUnbound = new(true)

		return nil
	}

	files, unbound := map[string]string{}, a.PathsUnresolved

	for i, e := range flat {
		seg := sh.Segments[i]

		push := e.Program == "git" && seg.Subcommand == "push"
		if (push || seg.Class == classPublish) && b.GitHead == "" {
			if err := bindGit(a, seg.CWD, e.Args, push, b); err != nil {
				return err
			}
		}

		words := []string{}
		if strings.ContainsRune(e.Word, '/') {
			words = append(words, e.Word)
		}

		if i := slices.IndexFunc(e.Args, func(w string) bool { return !strings.HasPrefix(w, "-") }); i >= 0 {
			words = append(words, e.Args[i])
		}

		for _, w := range words {
			unbound = bindFile(a.WorkspaceRoots, seg.CWD, w, files) || unbound
		}
	}

	switch {
	case unbound || len(files) > MaxBoundFiles:
		b.FileUnbound = new(true)
	case len(files) > 0:
		for _, path := range slices.Sorted(maps.Keys(files)) {
			b.FileSHA256 = append(b.FileSHA256, schema.FileBinding{Path: path, SHA256: files[path]})
		}
	}

	return nil
}

// walkEffective yields segments and their nested segments, each before its nested ones.
func walkEffective(effs []classify.Effective) func(yield func(classify.Effective) bool) {
	return func(yield func(classify.Effective) bool) {
		var walk func([]classify.Effective) bool

		walk = func(list []classify.Effective) bool {
			for _, e := range list {
				if !yield(e) || !walk(e.Inner) {
					return false
				}
			}

			return true
		}

		walk(effs)
	}
}

// bindFile adds the digest of word to files when it names a regular file inside a workspace
// root, by its path relative to that root. It reports true when the file would be bound and
// cannot be: it is larger than MaxBoundFileSize or cannot be read.
func bindFile(roots []string, dir, word string, files map[string]string) (unbound bool) {
	path := filepath.FromSlash(word)
	if !filepath.IsAbs(path) {
		if !filepath.IsAbs(dir) {
			return false
		}

		path = filepath.Join(dir, path)
	}

	path = filepath.Clean(path)

	for _, root := range roots {
		rel, err := filepath.Rel(filepath.FromSlash(root), path)
		if err != nil || rel == "." || !filepath.IsLocal(rel) {
			continue
		}

		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() {
			return false
		}

		data, ok := readCapped(path, MaxBoundFileSize)
		if !ok {
			return true
		}

		files[filepath.ToSlash(rel)] = render(data)

		return false
	}

	return false
}

// bindGit sets git.head and git.remote_url when dir is inside a work tree. args are the words
// after git for a push, which may name the remote. An unreadable commit is an error; so is an
// unreadable remote of a push, while another publishing command is bound to the commit alone.
func bindGit(a Action, dir string, args []string, push bool, b *Bindings) error {
	if a.PathsUnresolved {
		return fmt.Errorf("%w: the directory of a publishing command is not known", ErrBindings)
	}

	gitDir, commonDir, ok := gitDirs(dir)
	if !ok {
		return nil
	}

	head, branch, ok := readHead(gitDir, commonDir)
	if !ok {
		return fmt.Errorf("%w: git.head", ErrBindings)
	}

	named := ""

	if push {
		rest := args[slices.Index(args, "push")+1:]
		if i := slices.IndexFunc(rest, func(w string) bool { return !strings.HasPrefix(w, "-") }); i >= 0 {
			named = rest[i]
		}
	}

	config, _ := readCapped(filepath.Join(commonDir, "config"), maxGitConfigBytes)

	remote, ok := bindingRemote(config, branch, named)
	if !ok && push {
		return fmt.Errorf("%w: git.remote_url", ErrBindings)
	}

	b.GitHead, b.GitRemoteURL = head, remote

	return nil
}

// gitDirs returns the git directory and the common directory of the work tree that holds
// the absolute directory dir.
func gitDirs(dir string) (gitDir, commonDir string, ok bool) {
	if !filepath.IsAbs(dir) {
		return "", "", false
	}

	dir = filepath.Clean(dir)
	for range maxRepoLevels + 1 {
		dotGit := filepath.Join(dir, ".git")
		if fi, err := os.Stat(dotGit); err == nil {
			gitDir = dotGit

			if !fi.IsDir() { // a linked work tree or a submodule: "gitdir: <path>"
				data, _ := readCapped(dotGit, maxGitFileBytes)

				target, found := strings.CutPrefix(firstLine(data), "gitdir:")
				if target = strings.TrimSpace(target); !found || target == "" {
					return "", "", false
				}

				gitDir = resolvePath(dir, target)
			}

			commonDir = gitDir
			if data, found := readCapped(filepath.Join(gitDir, "commondir"), maxGitFileBytes); found && firstLine(data) != "" {
				commonDir = resolvePath(gitDir, firstLine(data))
			}

			return gitDir, commonDir, true
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}

		dir = parent
	}

	return "", "", false
}

// readHead returns the commit of HEAD (40 hexadecimal characters) and its branch, "" for a
// detached HEAD. The ref is read from its file, else from packed-refs. A symbolic ref that
// names another symbolic ref, an unborn branch and a commit id of another length are not read.
func readHead(gitDir, commonDir string) (commit, branch string, ok bool) {
	data, _ := readCapped(filepath.Join(gitDir, "HEAD"), maxGitFileBytes)

	ref, symbolic := strings.CutPrefix(firstLine(data), "ref:")
	if !symbolic {
		return firstLine(data), "", isHex(firstLine(data), 40)
	}

	ref = strings.TrimSpace(ref)
	if !strings.HasPrefix(ref, "refs/") || !filepath.IsLocal(filepath.FromSlash(ref)) || strings.ContainsFunc(ref, unicode.IsControl) {
		return "", "", false
	}

	branch = strings.TrimPrefix(ref, "refs/heads/")

	for _, base := range []string{gitDir, commonDir} {
		if _, err := os.Stat(filepath.Join(base, filepath.FromSlash(ref))); err == nil {
			data, _ := readCapped(filepath.Join(base, filepath.FromSlash(ref)), maxGitFileBytes)

			return firstLine(data), branch, isHex(firstLine(data), 40)
		}
	}

	packed, _ := readCapped(filepath.Join(commonDir, "packed-refs"), maxPackedRefsBytes)
	for line := range strings.Lines(string(packed)) {
		if id, name, found := strings.Cut(strings.TrimSpace(line), " "); found && name == ref {
			return id, branch, isHex(id, 40)
		}
	}

	return "", "", false
}

// bindingRemote returns the binding git.remote_url from a git config: the URL of the remote
// that a push names (a remote name, or a URL), else of the upstream remote of branch, else of
// origin, after the insteadOf rewrite.
func bindingRemote(config []byte, branch, named string) (string, bool) {
	cfg := parseGitConfig(config)

	name := named
	if name == "" {
		name = cmp.Or(branchRemote(config, branch), "origin")
	}

	raw := ""
	if i, ok := cfg.byName[name]; ok {
		raw = cfg.remotes[i].url
	} else if named != "" && strings.ContainsAny(named, ":/") {
		raw = named
	}

	var best gitRewrite

	for _, rw := range cfg.rewrites {
		if strings.HasPrefix(raw, rw.prefix) && len(rw.prefix) > len(best.prefix) {
			best = rw
		}
	}

	if best.prefix != "" {
		raw = best.base + raw[len(best.prefix):]
	}

	return bindingRemoteURL(raw)
}

// branchRemote returns branch.<branch>.remote of a git config, or "".
func branchRemote(config []byte, branch string) string {
	s := strings.TrimPrefix(string(config), "\xef\xbb\xbf")
	section, sub, remote := "", "", ""

	for i := 0; i < len(s) && branch != ""; {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			i++
		case '#', ';':
			i = lineEnd(s, i)
		case '[':
			section, sub, i = parseHeader(s, i)
		default:
			var key, value string

			if key, value, i = parseEntry(s, i); section == "branch" && sub == branch && key == "remote" {
				remote = value
			}
		}
	}

	return remote
}

// bindingRemoteURL returns the normalised URL of a remote: an scp-like address becomes an
// ssh URL, the scheme and the host are lower case, and the user name is kept only for ssh.
// A password, and the user of any other scheme, are dropped, so the binding holds no
// credential of the URL. A local path is returned as it is.
func bindingRemoteURL(raw string) (string, bool) {
	if raw == "" || len(raw) > maxRemoteBytes || !utf8.ValidString(raw) || strings.ContainsFunc(raw, unicode.IsControl) {
		return "", false
	}

	if !strings.Contains(raw, "://") {
		head, _, _ := strings.Cut(raw, "/")

		at := strings.LastIndex(head, "@") + 1

		host, path, scp := strings.Cut(raw[at:], ":")
		if !scp || strings.Contains(host, "/") || len(host) < 2 { // a local path; one letter is a Windows drive
			return raw, true
		}

		u := url.URL{Scheme: "ssh", Host: strings.ToLower(host), Path: "/" + strings.TrimPrefix(path, "/")}
		if at > 1 {
			u.User = url.User(raw[:at-1])
		}

		return u.String(), true
	}

	u, err := url.Parse(raw)
	if err == nil && u.Scheme == "file" {
		return raw, true
	}

	if err != nil || u.Host == "" {
		return "", false
	}

	u.Scheme, u.Host, u.RawQuery, u.Fragment = strings.ToLower(u.Scheme), strings.ToLower(u.Host), "", ""
	if u.User != nil && u.Scheme == "ssh" {
		u.User = url.User(u.User.Username())
	} else {
		u.User = nil
	}

	return u.String(), true
}
