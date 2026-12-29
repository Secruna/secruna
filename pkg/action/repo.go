// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/schema"
)

// Repo is the repository of an action: the record type of pkg/schema.
type Repo = schema.Repo

// The values of Repo.Remote that are not a host and a path (guard-classification §5).
const (
	// RemoteNone is the remote of a directory that is not inside a repository.
	RemoteNone = "<none>"
	// RemoteLocal is the remote of a repository without a usable remote: none configured, a
	// local path, a file URL, or a config or URL that cannot be read as host and path.
	RemoteLocal = "<local>"
)

// Limits of guard-classification §5 and of the schema action-v1.
const (
	maxRepoLevels     = 64        // parent directories searched for .git
	maxGitConfigBytes = 256 << 10 // config
	maxGitFileBytes   = 4 << 10   // .git file, commondir, HEAD
	maxBranchBytes    = 256       // repo.branch
	maxRemoteBytes    = 2048      // a remote URL
	maxCachedRepos    = 1024      // working directories that repoCache holds
)

// repoIdentities holds the identity per cleaned working directory. A full cache takes no new
// directory: its identity is read again on every call.
type repoIdentities struct {
	mu    sync.Mutex
	byDir map[string]Repo
}

// repoCache holds the identities for the life of the process.
var repoCache repoIdentities //nolint:gochecknoglobals // the per-process cache that guard-classification §5 requires

// RepoIdentity returns the repository that holds the absolute directory cwd, read from the
// .git directory without running git (guard-classification §5). Remote is host/path,
// RemoteLocal or RemoteNone and never carries userinfo; Root is the directory that holds
// .git, absent outside a repository, with symbolic links resolved and the letter case kept, so
// that it opens on a case-sensitive volume; Branch is absent for a detached HEAD. The result is
// cached per process for the first maxCachedRepos directories: a later change of the
// repository is not seen. Only the config of the repository is read: an insteadOf rewrite of
// the user's global or the system config is not applied.
func RepoIdentity(cwd string) Repo { return repoCache.get(filepath.Clean(cwd)) }

// get returns the identity of the cleaned directory dir. Concurrent first calls may each read
// the repository; all return the identity that was stored first.
func (c *repoIdentities) get(dir string) Repo { return c.getOn(dir, realFS()) }

// getOn is get with the file system that is asked for links and for .git.
func (c *repoIdentities) getOn(dir string, host hostFS) Repo {
	c.mu.Lock()
	r, ok := c.byDir[dir]
	c.mu.Unlock()

	if ok {
		return r
	}

	r = repoIdentityOn(dir, host)

	c.mu.Lock()
	defer c.mu.Unlock()

	if first, ok := c.byDir[dir]; ok {
		return first
	}

	if c.byDir == nil {
		c.byDir = map[string]Repo{}
	}

	if len(c.byDir) < maxCachedRepos {
		c.byDir[dir] = r
	}

	return r
}

// repoIdentity is RepoIdentity without the cache. The walk starts in the directory that cwd
// leads to, as git does: the parents of a link are not those of its target. A cwd whose links
// cannot be resolved names no repository.
func repoIdentity(cwd string) Repo { return repoIdentityOn(cwd, realFS()) }

// repoIdentityOn is repoIdentity with the file system that is asked for links and for .git. A
// directory that is known not to exist holds no .git and is not asked for one.
func repoIdentityOn(cwd string, host hostFS) Repo {
	if !filepath.IsAbs(cwd) {
		return Repo{Remote: RemoteNone}
	}

	dir, missing, ok := physicalDir(filepath.Clean(cwd), host)
	if !ok {
		return Repo{Remote: RemoteNone}
	}

	for range maxRepoLevels + 1 {
		dotGit := filepath.Join(dir, ".git")
		if absent := missing != "" && (dir == missing || strings.HasPrefix(dir, missing+string(filepath.Separator))); !absent {
			if _, err := host.lstat(dotGit); !noSuchFile(err) {
				if fi, err := os.Stat(dotGit); err == nil {
					return readRepo(dir, dotGit, fi.IsDir())
				}
			}
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}

		dir = parent
	}

	return Repo{Remote: RemoteNone}
}

// physicalDir resolves the symbolic links of the clean absolute directory dir (§4.2 step 8). A
// tail that does not exist and a network path stay as they are. missing is the last name that was
// found not to exist, "" for none.
func physicalDir(dir string, host hostFS) (physical, missing string, ok bool) {
	windows := runtime.GOOS == goosWindows

	s, unc := slashed(dir, windows)
	if unc {
		return dir, "", true
	}

	root, rest, _ := splitRoot(s, false)
	noting := host
	noting.lstat = func(name string) (bool, error) {
		isLink, err := host.lstat(name)
		if noSuchFile(err) {
			missing = filepath.FromSlash(name)
		}

		return isLink, err
	}

	root, segs, info := resolveLinks(root, strings.Split(rest, "/"), windows, noting)
	if info.Unresolved {
		return "", "", false
	}

	return filepath.FromSlash(root + strings.Join(segs, "/")), missing, true
}

// noSuchFile reports whether err says that a name does not exist.
func noSuchFile(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// readRepo reads the repository whose work tree is root. A commondir, config or remote URL
// that cannot be read leaves the remote at RemoteLocal and keeps the branch of HEAD. The
// branch is absent only when the .git file cannot be resolved, or HEAD is unreadable,
// detached or names no branch that repo.branch can hold.
func readRepo(root, dotGit string, isDir bool) Repo {
	repo := Repo{Remote: RemoteLocal, Root: slashedRoot(root)}

	gitDir := dotGit
	if !isDir { // a linked work tree or a submodule: "gitdir: <path>"
		data, _ := readCapped(dotGit, maxGitFileBytes)

		target, ok := strings.CutPrefix(firstLine(data), "gitdir:")
		if target = strings.TrimSpace(target); !ok || target == "" {
			return repo
		}

		gitDir = resolvePath(root, target)
	}

	repo.Branch = readBranch(gitDir)

	commonDir := gitDir
	if data, ok := readCapped(filepath.Join(gitDir, "commondir"), maxGitFileBytes); ok && firstLine(data) != "" {
		commonDir = resolvePath(gitDir, firstLine(data))
	}

	if data, ok := readCapped(filepath.Join(commonDir, "config"), maxGitConfigBytes); ok {
		repo.Remote = normaliseRemote(parseGitConfig(data).remoteURL())
	}

	return repo
}

// readBranch returns the branch that <gitDir>/HEAD names, or "" for a detached HEAD and for
// a name that repo.branch cannot hold. A leading dot is no branch name in git: a repository
// with the reftable format holds the placeholder refs/heads/.invalid, and its branch is not read.
func readBranch(gitDir string) string {
	data, _ := readCapped(filepath.Join(gitDir, "HEAD"), maxGitFileBytes)

	ref, ok := strings.CutPrefix(firstLine(data), "ref:")
	if !ok {
		return ""
	}

	branch, ok := strings.CutPrefix(strings.TrimSpace(ref), "refs/heads/")
	if !ok || strings.HasPrefix(branch, ".") || len(branch) > maxBranchBytes || !utf8.ValidString(branch) || strings.ContainsFunc(branch, unicode.IsControl) {
		return ""
	}

	return branch
}

func resolvePath(base, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}

	return filepath.Join(base, p)
}

func firstLine(data []byte) string {
	line, _, _ := strings.Cut(string(data), "\n")

	return strings.TrimSpace(line)
}

// readCapped reads a regular file of at most limit bytes. A larger file is not read in part.
func readCapped(path string, limit int) ([]byte, bool) {
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}

	return readRegular(path, limit)
}

// readRegular is readCapped without the check before the open. The open never blocks and the
// opened file is checked, so a FIFO that replaces the file after the first check is refused.
func readRegular(path string, limit int) ([]byte, bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: a fixed git file name under the git directory of the working directory
	if err != nil {
		return nil, false
	}

	defer func() { _ = f.Close() }()

	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}

	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, false
	}

	return data, true
}

// gitConfig is what the identity needs of a git config: the remotes in file order and the
// insteadOf rewrites.
type gitConfig struct {
	remotes  []gitRemote
	byName   map[string]int // remote name → index in remotes
	rewrites []gitRewrite
}

type gitRemote struct{ name, url string }

// gitRewrite is one `[url "<base>"] insteadOf = <prefix>`.
type gitRewrite struct{ base, prefix string }

// parseGitConfig is a minimal reader of the git config format. It never fails: a line it
// cannot read is ignored, and so are [include] and [includeIf], which are not followed
// (guard-classification §5 step 3).
func parseGitConfig(data []byte) gitConfig {
	s := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	cfg := gitConfig{byName: map[string]int{}}
	section, sub := "", ""

	for i := 0; i < len(s); {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			i++
		case '#', ';':
			i = lineEnd(s, i)
		case '[':
			section, sub, i = parseHeader(s, i)
		default:
			var key, value string

			key, value, i = parseEntry(s, i)
			cfg.set(section, sub, key, value)
		}
	}

	return cfg
}

// lineEnd returns the index after the line that holds s[i].
func lineEnd(s string, i int) int {
	if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
		return i + n + 1
	}

	return len(s)
}

// parseHeader reads `[section]`, `[section "sub"]` or `[section.sub]` at s[i] and returns
// the index after `]`. A broken header gives an empty section and skips its line.
func parseHeader(s string, i int) (section, sub string, next int) {
	end := lineEnd(s, i)
	line := s[i+1 : end]

	n := strings.IndexAny(line, " \t\"]")
	if n < 0 {
		return "", "", end
	}

	section, sub, _ = strings.Cut(strings.ToLower(line[:n]), ".")
	line = strings.TrimLeft(line[n:], " \t")

	if strings.HasPrefix(line, `"`) {
		var b strings.Builder

		j := 1
		for ; j < len(line) && line[j] != '"' && line[j] != '\n'; j++ {
			if line[j] == '\\' && j+1 < len(line) {
				j++
			}

			b.WriteByte(line[j])
		}

		if j >= len(line) || line[j] != '"' {
			return "", "", end
		}

		sub, line = b.String(), strings.TrimLeft(line[j+1:], " \t")
	}

	if !strings.HasPrefix(line, "]") {
		return "", "", end
	}

	return section, sub, end - len(line) + 1
}

// parseEntry reads `key`, `key =` or `key = value` at s[i] and returns the lower-cased key
// and the index after the entry.
func parseEntry(s string, i int) (key, value string, next int) {
	start := i
	for i < len(s) && (s[i] == '-' || s[i] >= '0' && s[i] <= '9' || s[i]|0x20 >= 'a' && s[i]|0x20 <= 'z') {
		i++
	}

	key = strings.ToLower(s[start:i])
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}

	if key == "" || i >= len(s) || s[i] != '=' {
		return key, "", lineEnd(s, start)
	}

	value, next = parseValue(s, i+1)

	return key, value, next
}

// parseValue reads a value up to the end of its line: quotes are removed, `\"`, `\\`, `\n`,
// `\t` and `\b` are unescaped, a backslash before the line end continues the value on the
// next line, a `#` or `;` outside quotes starts a comment, and white space around the value
// is dropped.
func parseValue(s string, i int) (string, int) {
	var b strings.Builder

	quoted := false
	keep := 0 // length of b without the trailing white space

	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}

	for i < len(s) {
		c := s[i]
		i++

		switch {
		case c == '\n':
			return b.String()[:keep], i
		case c == '\\' && i < len(s):
			e := s[i]
			i++

			switch e {
			case '\n':
				continue
			case '\r':
				if i < len(s) && s[i] == '\n' {
					i++

					continue
				}
			case 'n':
				e = '\n'
			case 't':
				e = '\t'
			case 'b':
				e = '\b'
			}

			b.WriteByte(e)
			keep = b.Len()
		case c == '"':
			quoted = !quoted
			keep = b.Len()
		case !quoted && (c == '#' || c == ';'):
			return b.String()[:keep], lineEnd(s, i-1)
		default:
			b.WriteByte(c)

			if quoted || c != ' ' && c != '\t' && c != '\r' {
				keep = b.Len()
			}
		}
	}

	return b.String()[:keep], i
}

// set records one entry: the first url of a remote, where an empty url resets the list as in
// git, and every insteadOf of a url section.
func (c *gitConfig) set(section, sub, key, value string) {
	switch {
	case section == "remote" && sub != "" && key != "":
		idx, ok := c.byName[sub]
		if !ok {
			idx = len(c.remotes)
			c.byName[sub] = idx
			c.remotes = append(c.remotes, gitRemote{name: sub})
		}

		if key == "url" && (value == "" || c.remotes[idx].url == "") {
			c.remotes[idx].url = value
		}
	case section == "url" && key == "insteadof" && value != "":
		c.rewrites = append(c.rewrites, gitRewrite{base: sub, prefix: value})
	}
}

// remoteURL returns the url of the chosen remote after the insteadOf rewrite with the
// longest matching prefix: origin, else the only remote, else the first in file order. It
// returns "" without a remote and for a remote without url.
func (c gitConfig) remoteURL() string {
	if len(c.remotes) == 0 {
		return ""
	}

	url := c.remotes[c.byName["origin"]].url // without an origin: index 0, the first remote

	var best gitRewrite
	for _, rw := range c.rewrites {
		if strings.HasPrefix(url, rw.prefix) && len(rw.prefix) > len(best.prefix) {
			best = rw
		}
	}

	if best.prefix != "" {
		url = best.base + url[len(best.prefix):]
	}

	return url
}

// normaliseRemote maps a remote URL to host/path, or to RemoteLocal when it is a local path,
// a file URL or anything that does not give a host and a path of the characters that
// repo.remote of action-v1 allows (guard-classification §5 step 6). Userinfo is dropped,
// so the result holds no credential of the URL.
func normaliseRemote(raw string) string {
	if len(raw) > maxRemoteBytes {
		return RemoteLocal
	}

	var host, port, path string

	if scheme, rest, ok := strings.Cut(raw, "://"); ok {
		defaultPort, known := schemePort(scheme)
		if !known {
			return RemoteLocal
		}

		host, path, _ = strings.Cut(rest, "/")
		host = host[strings.LastIndex(host, "@")+1:]

		if path, ok = unescapePath(path); !ok {
			return RemoteLocal
		}

		host, port, _ = strings.Cut(host, ":")
		if port == defaultPort {
			port = ""
		}
	} else { // scp-like [user@]host:path, or a local path
		head, _, _ := strings.Cut(raw, "/")

		host, path, ok = strings.Cut(raw[strings.LastIndex(head, "@")+1:], ":")
		if !ok || strings.Contains(host, "/") || len(host) < 2 { // one letter: a Windows drive
			return RemoteLocal
		}
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".") // the root dot of a full name (§7.1)
	path = strings.Trim(path, "/")
	trimmed := strings.HasSuffix(path, ".git")
	path = strings.TrimSuffix(path, ".git")

	if strings.HasPrefix(path, "~") {
		_, path, _ = strings.Cut(path, "/")
	}

	path = strings.TrimPrefix(path, "scm/")

	switch host {
	case "ssh.dev.azure.com", "vs-ssh.visualstudio.com":
		if rest, ok := strings.CutPrefix(path, "v3/"); ok {
			host, path = "dev.azure.com", rest
		}
	case "dev.azure.com":
		path = strings.Replace(path, "/_git/", "/", 1)
	}

	switch host {
	case "github.com", "gitlab.com", "bitbucket.org", "dev.azure.com":
		// The path is case-insensitive here, and so is its one trailing .git (App.GIT).
		path = strings.ToLower(path)
		if !trimmed {
			path = strings.TrimSuffix(path, ".git")
		}
	}

	if !validHostPath(host, port, path) {
		return RemoteLocal
	}

	if port != "" {
		host += ":" + port
	}

	return host + "/" + path
}

// unescapePath decodes the percent escapes of a URL path. An escaped slash is refused: servers
// differ in whether it separates two segments.
func unescapePath(path string) (string, bool) {
	if strings.Contains(strings.ToLower(path), "%2f") {
		return "", false
	}

	plain, err := url.PathUnescape(path)

	return plain, err == nil
}

// schemePort returns the default port of a URL scheme that names a remote host.
func schemePort(scheme string) (port string, known bool) {
	switch strings.ToLower(scheme) {
	case "ssh", "git+ssh":
		return "22", true
	case "git":
		return "9418", true
	case "http":
		return "80", true
	case "https":
		return "443", true
	}

	return "", false
}

// validHostPath reports whether host, port and path have the form that repo.remote of
// action-v1 accepts, host has no empty label and no path segment is `.` or `..`.
func validHostPath(host, port, path string) bool {
	if host == "" || strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" || strings.Trim(port, "0123456789") != "" {
		return false
	}

	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}

	for seg := range strings.SplitSeq(path, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsFunc(seg, func(r rune) bool {
			return r > unicode.MaxASCII || !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._~-", r)
		}) {
			return false
		}
	}

	return true
}

// slashedRoot is root with forward slashes and a lower-case drive letter, the form of abs_path in
// secruna.action/v1 ('c:/'), so a repository on a Windows drive yields a valid repo member. The
// form is the same on every operating system; a UNC root keeps its "//server/share" form.
func slashedRoot(root string) string {
	s := filepath.ToSlash(root)
	if hasDrive(s) {
		s = strings.ToLower(s[:1]) + s[1:]
	}

	return s
}
