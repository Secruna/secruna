// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/event"
)

// ErrRemoveRolledBack means a remove step failed, every file changed by the remove got its pre-remove bytes back
// and the manifest was not changed (guard-runtime §11.3 step 4).
var ErrRemoveRolledBack = errors.New("remove failed; every changed file was restored")

// RemoveOptions are the inputs of Remove. Home is $SECRUNA_HOME, or the system directory at system scope; Clients
// and Scope select the installs (empty: every one); ProjectRoot, when set, limits the project installs to those of that
// repository; Mirror, when set, receives a copy of the manifest with mode 0644
// (the root-owned system manifest); Now is required; Roots gives the expected configuration roots of an install,
// inside one of which every file must resolve (nil or none: refused); Log nil logs nothing; fault is the test seam
// before each step, and owner the one of a file's owner (nil: fileOwner).
type RemoveOptions struct {
	Home        string
	Clients     []string
	Scope       string
	ProjectRoot string
	Mirror      string
	Now         func() time.Time
	Roots       func(Install) []string
	Log         func(context.Context, event.Removed) error
	owner       func(fs.FileInfo) (int, bool)
	fault       func(step, path string) error
}

// RemoveResult is the remove summary: the printed text, the number of installs removed, whether every file was
// restored byte for byte, and the new applied.json.
type RemoveResult struct {
	Output        string
	Removed       int
	ByteIdentical bool
	Manifest      []byte
}

// SystemHome is the directory of the system-scope state and manifest (policy-language B.11).
func SystemHome(goos string) string { return systemDir(goos) }

// SystemRoots is the configuration root of a client's install at system scope: its managed directory of
// policy-language B.2. An unknown client or operating system has none, so its files are refused.
func SystemRoots(client, goos string) []string {
	dir := map[string]string{
		"claude-code": claudeFileTier(goos),
		"cursor":      map[string]string{"darwin": "/Library/Application Support/Cursor", "linux": "/etc/cursor", "windows": `C:\ProgramData\Cursor`}[goos],
		"codex":       map[bool]string{true: codexSystemDir(goos)}[slices.Contains([]string{"darwin", "linux", "windows"}, goos)],
	}[client]
	if dir == "" {
		return nil
	}
	return []string{dir}
}

// systemState refuses state that someone other than root (or this process) may change: at system scope the manifest
// and the backups decide what root restores into system configuration (SEC-33).
func systemState(home, state string, owner func(fs.FileInfo) (int, bool)) error {
	for _, d := range []string{home, state, filepath.Join(state, "backups")} {
		if _, err := os.Lstat(d); errors.Is(err, fs.ErrNotExist) && d != home && d != state {
			continue
		}
		if err := safeDir(d, owner); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrRefused, d, err)
		}
	}
	info, err := os.Lstat(filepath.Join(state, "applied.json"))
	if err == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0) {
		err = errors.New("not a regular file, or writable by group or others")
	}
	if err == nil {
		if uid, ok := owner(info); !ok || uid != 0 && uid != os.Geteuid() {
			err = errors.New("not owned by root")
		}
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: state/applied.json: %w", ErrRefused, err)
	}
	return nil
}

// rmOp is one file a remove changed: its pre-remove bytes and mode, for the restore of step 4.
type rmOp struct {
	path    string
	pre     []byte
	mode    fs.FileMode
	changed bool
	check   func(dir string) error
}

// recheck repeats the path check directly before the file is replaced or deleted (§11.1 step 7.6), and refuses a
// file that is no longer what remove read (step 7.5): a concurrent edit is never overwritten.
func (op *rmOp) recheck() error {
	if err := op.check(filepath.Dir(op.path)); err != nil {
		return err
	}
	if now, _, err := readNoFollow(op.path); err != nil || !bytes.Equal(now, op.pre) {
		return fmt.Errorf("%w: %s changed while Guard removed it; try again", ErrRefused, op.path)
	}
	return nil
}

// replace writes next with mode over the file: temporary file, fsync, recheck, rename, directory fsync. From the
// rename on the file counts as changed, so that a later failure restores it.
func (op *rmOp) replace(next []byte, mode fs.FileMode, fault func(step, path string) error) error {
	tmp, err := writeTemp(op.path, next, mode)
	if err != nil {
		return err
	}
	if err = fault(stepRename, op.path); err == nil {
		err = op.recheck()
	}
	if err == nil {
		err = os.Rename(tmp, op.path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	op.changed = true
	return syncDir(filepath.Dir(op.path))
}

// remove deletes the file after recheck.
func (op *rmOp) remove(fault func(step, path string) error) error {
	err := fault(stepRename, op.path)
	if err == nil {
		err = op.recheck()
	}
	if err == nil {
		err = os.Remove(op.path)
	}
	if err != nil {
		return err
	}
	op.changed = true
	return syncDir(filepath.Dir(op.path))
}

// Remove runs guard-runtime §11.3: under state/apply.lock, for every selected install and its files in reverse
// order, an unchanged file is deleted (created by apply) or restored from its backup with its original mode; an
// edited file loses only Guard's owned members. Every result is validated with the client's parser; any failure
// restores the pre-remove bytes of every file and wraps ErrRemoveRolledBack. Then backups are deleted, the
// installs leave the manifest (revision + 1) and guard.removed is logged per scope.
func Remove(ctx context.Context, opt RemoveOptions) (RemoveResult, error) {
	if !filepath.IsAbs(opt.Home) || opt.Now == nil {
		return RemoveResult{}, fmt.Errorf("%w: incomplete remove input", ErrRefused)
	}
	if opt.fault == nil {
		opt.fault = func(string, string) error { return nil }
	}
	if opt.owner == nil {
		opt.owner = fileOwner
	}
	state := filepath.Join(opt.Home, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		return RemoveResult{}, fmt.Errorf("%w: state directory: %w", ErrRefused, err)
	}
	lock, err := fslock.Acquire(ctx, filepath.Join(state, "apply.lock"), fslock.Options{Budget: 10 * time.Second})
	if err != nil {
		return RemoveResult{}, fmt.Errorf("%w: another apply or remove holds state/apply.lock: %w", ErrRefused, err)
	}
	defer func() { _ = lock.Release() }()
	m, err := loadManifest(filepath.Join(state, "applied.json"))
	if err != nil {
		return RemoveResult{}, err
	}
	var gone, kept []Install
	for _, in := range m.Installs {
		if (len(opt.Clients) == 0 || slices.Contains(opt.Clients, in.Client)) && (opt.Scope == "" || opt.Scope == in.Scope) &&
			(opt.ProjectRoot == "" || in.Scope != "project" || sameProject(in.ProjectRoot, opt.ProjectRoot)) {
			gone = append(gone, in)
		} else {
			kept = append(kept, in)
		}
	}
	if len(gone) == 0 {
		return RemoveResult{Output: "No Guard install matches; nothing was removed.\n"}, nil
	}
	if slices.ContainsFunc(gone, func(in Install) bool { return in.Scope == "system" }) {
		if err := systemState(opt.Home, state, opt.owner); err != nil {
			return RemoveResult{}, err
		}
	}
	var out strings.Builder
	var done []*rmOp
	identical := map[string]bool{} // scope -> every file of it restored byte for byte
	for _, in := range slices.Backward(gone) {
		if _, ok := identical[in.Scope]; !ok {
			identical[in.Scope] = true
		}
		for _, f := range slices.Backward(in.Files) {
			var roots []string
			if opt.Roots != nil {
				roots = opt.Roots(in)
			}
			same, err := removeFile(ctx, opt, f, filepath.Join(state, "backups"), inRoot(roots, in.Scope == "system", opt.owner), &done, &out)
			if err != nil {
				return RemoveResult{}, restoreRemoved(done, fmt.Errorf("%s: %w", f.Path, err))
			}
			identical[in.Scope] = identical[in.Scope] && same
		}
	}
	m.Installs, m.Revision, m.UpdatedAt = kept, m.Revision+1, opt.Now().UTC().Format(timeLayout)
	if m.Installs == nil {
		m.Installs = []Install{}
	}
	data, err := m.encode()
	if err == nil {
		err = opt.fault(stepRename, "applied.json")
	}
	if err == nil { // a mirror that cannot be written puts the earlier manifest back: it describes the restored files
		err = writeManifest(filepath.Join(state, "applied.json"), data, func(step, path string) error {
			if err := opt.fault(step, path); err != nil || opt.Mirror == "" {
				return err
			}
			return atomicWrite(opt.Mirror, data, 0o644)
		})
	}
	if err != nil {
		return RemoveResult{}, restoreRemoved(done, fmt.Errorf("manifest: %w", err))
	}
	all := true
	for _, in := range gone {
		for _, f := range in.Files {
			if f.BackupPath != "" {
				_ = os.Remove(f.BackupPath)
			}
		}
		_ = os.Remove(filepath.Join(state, "backups", in.InstallID)) // only when empty
		all = all && identical[in.Scope]
	}
	fmt.Fprintf(&out, "Removed: %d install(s); manifest revision %d; byte-identical: %t.\n", len(gone), m.Revision, all)
	if opt.Log != nil && logRemoved(ctx, opt.Log, gone, identical) != nil {
		out.WriteString("warning: guard.removed could not be logged\n")
	}
	return RemoveResult{Output: out.String(), Removed: len(gone), ByteIdentical: all, Manifest: data}, nil
}

// sameProject reports whether an install's recorded repository is root, by path or, when one of them goes through a
// link, by directory. An install without a recorded repository belongs to none.
func sameProject(recorded, root string) bool {
	if recorded == "" || root == "" {
		return false
	}
	if filepath.Clean(recorded) == filepath.Clean(root) {
		return true
	}
	a, errA := os.Stat(recorded)
	b, errB := os.Stat(root)
	return errA == nil && errB == nil && os.SameFile(a, b)
}

// logRemoved logs one guard.removed per scope, with the sorted distinct clients of that scope.
func logRemoved(ctx context.Context, log func(context.Context, event.Removed) error, gone []Install, identical map[string]bool) error {
	scopes := map[string][]string{}
	for _, in := range gone {
		scopes[in.Scope] = append(scopes[in.Scope], in.Client)
	}
	var errs []error
	for _, s := range slices.Sorted(func(yield func(string) bool) {
		for k := range scopes {
			if !yield(k) {
				return
			}
		}
	}) {
		clients := slices.Clone(scopes[s])
		slices.Sort(clients)
		errs = append(errs, log(ctx, event.Removed{Clients: slices.Compact(clients), Scope: s, ByteIdentical: identical[s]}))
	}
	return errors.Join(errs...)
}

// removeFile runs §11.3 steps 2 to 4 for one file and reports whether the result is byte-identical to the original.
// A recorded path that is now a symbolic link is refused: apply records the resolved target (SEC-33); check runs
// the path checks of §11.1 step 7.1 on the file's directory before anything is read or written; a backup is read
// only from below backups.
func removeFile(ctx context.Context, opt RemoveOptions, f File, backups string, check func(string) error, done *[]*rmOp, out *strings.Builder) (bool, error) {
	info, err := os.Lstat(f.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(out, "%s: absent; nothing to remove\n", f.Path)
		if f.Created {
			removeDirs(f.CreatedDirs, check)
		}
		return f.Created, nil
	case err != nil:
		return false, err
	case info.Mode()&fs.ModeSymlink != 0:
		return false, fmt.Errorf("%w: %s is now a symbolic link; Guard does not write through it", ErrRefused, f.Path)
	case !info.Mode().IsRegular():
		return false, fmt.Errorf("%w: %s is not a regular file", ErrRefused, f.Path)
	}
	if err := check(filepath.Dir(f.Path)); err != nil {
		return false, err
	}
	cur, info, err := readNoFollow(f.Path)
	if err != nil {
		return false, err
	}
	sum := "sha256:" + sha256Hex(cur)
	op := &rmOp{path: f.Path, pre: cur, mode: info.Mode().Perm(), check: check}
	var next []byte
	mode, same := op.mode, true
	switch {
	case !f.Created && sum == f.OriginalSHA256: // apply wrote nothing to this file
		fmt.Fprintf(out, "%s: unchanged by Guard\n", f.Path)
		return true, nil
	case sum == f.WrittenSHA256 && f.Created:
		*done = append(*done, op)
		if err := op.remove(opt.fault); err != nil {
			return false, fmt.Errorf("delete: %w", err)
		}
		removeDirs(f.CreatedDirs, check)
		fmt.Fprintf(out, "%s: deleted (apply created it)\n", f.Path)
		return true, nil
	case sum == f.WrittenSHA256:
		rel, rerr := filepath.Rel(backups, f.BackupPath)
		if rerr == nil && filepath.IsLocal(rel) {
			next, err = readLimited(f.BackupPath)
		}
		if rerr != nil || !filepath.IsLocal(rel) || err != nil || "sha256:"+sha256Hex(next) != f.OriginalSHA256 {
			return false, fmt.Errorf("%w: the backup %s is missing or does not match the original", ErrRefused, f.BackupPath)
		}
		m, perr := strconv.ParseUint(f.OriginalMode, 8, 32)
		if perr != nil {
			return false, fmt.Errorf("%w: original_mode %q", ErrRefused, f.OriginalMode)
		}
		mode = fs.FileMode(m).Perm()
		fmt.Fprintf(out, "%s: restored byte-identical from the backup\n", f.Path)
	default:
		if next, err = stripOwned(ctx, f, cur); err != nil {
			return false, err
		}
		same = false
		fmt.Fprintf(out, "%s: restored Guard's changes only; the file was edited after apply, so it differs from the original\n", f.Path)
	}
	*done = append(*done, op)
	if err := op.replace(next, mode, opt.fault); err != nil {
		return false, fmt.Errorf("write: %w", err)
	}
	got, _, err := readNoFollow(f.Path)
	if err = firstErr(err, opt.fault(stepValidate, f.Path), validateFormat(ctx, f.Format, got)); err != nil {
		return false, fmt.Errorf("validation after remove: %w", err)
	}
	return same, nil
}

// inRoot returns the path check of §11.1 step 7.1 for remove (SEC-33): a directory, with every link
// resolved, lies inside one of roots (also resolved, but never itself a link); at system scope every directory
// from that root down to the file is owned by root or by this process and not writable by group or others. At user
// and project scope a directory reached through a link below the root belongs to the invoking user. Anything else
// refuses.
func inRoot(roots []string, system bool, owner func(fs.FileInfo) (int, bool)) func(string) error {
	return func(path string) error {
		dir, err := filepath.EvalSymlinks(path)
		if err != nil {
			return fmt.Errorf("%w: %s: the directory cannot be resolved", ErrRefused, path)
		}
		for _, root := range roots {
			// Resolving a replaced root would make its external target the trusted boundary.
			info, err := os.Lstat(filepath.Clean(root))
			if err != nil || !info.IsDir() {
				continue
			}
			r, rerr := filepath.EvalSymlinks(root)
			rel, relErr := filepath.Rel(r, dir)
			if root == "" || rerr != nil || relErr != nil || !filepath.IsLocal(rel) {
				continue
			}
			for d := dir; system; d = filepath.Dir(d) {
				if err := safeDir(d, owner); err != nil {
					return fmt.Errorf("%w: %s: %w", ErrRefused, d, err)
				}
				if d == r || d == filepath.Dir(d) {
					break
				}
			}
			// The recorded path is below the root as given or as resolved; any other relative path followed a link.
			given, _ := filepath.Rel(root, path)
			resolved, _ := filepath.Rel(r, path)
			if !system && given != rel && resolved != rel {
				info, err := os.Lstat(dir)
				if err != nil {
					return fmt.Errorf("%w: %s: the directory cannot be read", ErrRefused, dir)
				}
				if uid, ok := owner(info); !ok || uid != os.Geteuid() {
					return fmt.Errorf("%w: %s is reached through a symbolic link and is not owned by you; Guard does not write through it", ErrRefused, dir)
				}
			}
			return nil
		}
		return fmt.Errorf("%w: %s resolves to %s, outside the configuration root; Guard does not write through it", ErrRefused, path, dir)
	}
}

// validateFormat parses data with the parser of the client's format (§11.1 step 7.4); other formats have none here.
func validateFormat(ctx context.Context, format string, data []byte) error {
	switch format {
	case "json", "jsonc":
		return validate(ctx, data)
	case "toml":
		var doc map[string]any
		return toml.Unmarshal(bytes.TrimPrefix(data, []byte(bom)), &doc)
	}
	return fmt.Errorf("%w: format %q has no parser in this build", ErrRefused, format)
}

// removeDirs removes the directories apply created for a file, deepest first, when each is still an empty real
// directory inside the configuration root; anything else stays.
func removeDirs(dirs []string, check func(string) error) {
	for _, d := range slices.Backward(dirs) {
		if info, err := os.Lstat(d); err == nil && info.IsDir() && check(d) == nil {
			_ = os.Remove(d) // only an empty directory is removed
		}
	}
}

// restoreRemoved puts back the pre-remove bytes of every file the remove changed, in reverse order, and wraps cause
// in ErrRemoveRolledBack (§11.3 step 4).
func restoreRemoved(done []*rmOp, cause error) error {
	var failed []error
	for _, op := range slices.Backward(done) {
		if !op.changed {
			continue
		}
		// The directory may have been replaced since the first check; a restore never writes through a link out.
		err := os.MkdirAll(filepath.Dir(op.path), 0o755) //nolint:gosec // G301: client configuration directories are user-readable.
		if err == nil {
			err = op.check(filepath.Dir(op.path))
		}
		if err == nil {
			err = atomicWrite(op.path, op.pre, op.mode)
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", op.path, err))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("remove failed and a file could not be restored: %w; restore failed: %w", cause, errors.Join(failed...))
	}
	return fmt.Errorf("%w: %w", ErrRemoveRolledBack, cause)
}

// stripOwned removes Guard's elements from a file edited after apply (§11.3 step 3): TOML marker blocks, or the
// owned JSON members and array elements with byte splices that keep every other byte. An edited rules file is refused:
// Guard wrote it as a whole, so nothing tells its lines from the user's.
func stripOwned(ctx context.Context, f File, data []byte) ([]byte, error) {
	body, hasBOM := bytes.CutPrefix(data, []byte(bom))
	switch f.Strategy {
	case "merge_toml":
		lines, ok := removeBlocks(strings.SplitAfter(string(body), "\n"))
		if !ok {
			return nil, fmt.Errorf("%w: %s: unbalanced Guard marker", ErrRefused, f.Path)
		}
		next := []byte(strings.Join(lines, ""))
		if hasBOM {
			next = append([]byte(bom), next...)
		}
		return next, nil
	case "merge_json", "owned_file":
		if f.Format == "starlark" {
			return nil, fmt.Errorf("%w: %s was edited after apply, and Guard cannot tell its rules from yours; move your own rules to another file, delete this one and run the remove again", ErrRefused, f.Path)
		}
	default:
		return nil, fmt.Errorf("%w: %s: strategy %s cannot be removed from an edited file in this build", ErrRefused, f.Path, f.Strategy)
	}
	m := &merger{ctx: ctx, name: f.Path, body: bytes.Clone(body)}
	for _, o := range f.Owned {
		o.ValueSHA256 = strings.TrimPrefix(o.ValueSHA256, "sha256:")
		m.prior = append(m.prior, o)
	}
	if err := m.reparse(); err != nil {
		return nil, err
	}
	var arrays, members []Owned
	for _, o := range m.prior {
		if o.Kind == "array_element" {
			arrays = append(arrays, o)
		} else if o.Kind == "member" && o.Prior == "absent" {
			members = append(members, o)
		}
	}
	for _, o := range arrays {
		if n := m.lookup(o.Pointer); n != nil && n.Kind == parse.KindArray {
			if err := m.removeOwned(o.Pointer); err != nil {
				return nil, err
			}
		}
	}
	slices.SortStableFunc(members, func(a, b Owned) int { // deepest first: scalars before the containers holding them
		return cmp.Or(cmp.Compare(strings.Count(b.Pointer, "/"), strings.Count(a.Pointer, "/")), strings.Compare(b.Pointer, a.Pointer))
	})
	for _, o := range members {
		n := m.lookup(o.Pointer)
		if n == nil {
			continue
		}
		_, jcs, err := m.canonical(n)
		// An emptied container that holds a comment is no longer Guard's alone: it stays with the user's comment.
		empty := hollow(n) && !bytes.ContainsRune(m.body[n.StartOffset:n.EndOffset], '/')
		if empty || err == nil && sha256Hex(jcs) == o.ValueSHA256 {
			if err := m.removeMember(o.Pointer); err != nil {
				return nil, err
			}
		}
	}
	if hasBOM {
		m.body = append([]byte(bom), m.body...)
	}
	return m.body, nil
}

// hollow reports whether a container holds nothing but hollow containers.
func hollow(n *parse.Node) bool {
	if n.Kind == parse.KindArray {
		return len(n.Elements) == 0
	}
	return n.Kind == parse.KindObject && !slices.ContainsFunc(n.Members, func(mem parse.Member) bool { return !hollow(mem.Value) })
}

// removeMember removes the object member at ptr with the separator before it, the inverse of insert. When that range
// holds a comment, only the member, one separating comma and, if the member had it to itself, its line go.
func (m *merger) removeMember(ptr string) error {
	i := strings.LastIndexByte(ptr, '/')
	parent := m.lookup(ptr[:i])
	name := strings.NewReplacer("~1", "/", "~0", "~").Replace(ptr[i+1:])
	if parent == nil || parent.Kind != parse.KindObject {
		return m.refuse(ptr + ": parent is not an object")
	}
	mems := parent.Members
	j := slices.IndexFunc(mems, func(mem parse.Member) bool { return mem.Name == name })
	if j < 0 {
		return nil
	}
	start, end := mems[j].NameStartOffset, mems[j].Value.EndOffset
	before, after := parent.StartOffset+1, parent.EndOffset-1 // the neighbours, or the braces
	if j > 0 {
		before = mems[j-1].Value.EndOffset
	}
	if j+1 < len(mems) {
		after = mems[j+1].NameStartOffset
	}
	from, to := before, end
	switch {
	case j == 0 && len(mems) > 1:
		from, to = start, after
	case j == 0:
		to = after
	}
	if !bytes.ContainsRune(m.body[from:start], '/') && !bytes.ContainsRune(m.body[end:to], '/') {
		return m.splice(from, to, "")
	}
	comma := commaIn(m.body, end, after)
	if comma < 0 {
		comma = commaIn(m.body, before, start)
	}
	from, to = start, end
	for from > before && (m.body[from-1] == ' ' || m.body[from-1] == '\t') {
		from--
	}
	if rest := bytes.TrimLeft(m.body[end:after], " \t,"); m.body[from-1] == '\n' && bytes.HasPrefix(bytes.TrimPrefix(rest, []byte("\r")), []byte("\n")) {
		to = end + bytes.IndexByte(m.body[end:after], '\n') + 1
	}
	kept := bytes.Clone(m.body[to:])
	if comma >= to {
		kept = slices.Delete(kept, comma-to, comma-to+1)
	}
	head := bytes.Clone(m.body[:from])
	if comma >= 0 && comma < from {
		head = slices.Delete(head, comma, comma+1)
	}
	m.body = slices.Concat(head, kept)
	return m.reparse()
}
