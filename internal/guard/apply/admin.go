// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/guard/compile"
)

// ErrNeedsAdmin is the refusal of --scope system without administrator rights; its text is exactly the message of
// guard-runtime §11.1 step 1, and the caller exits 2.
var ErrNeedsAdmin = errors.New("system scope needs administrator rights; re-run with sudo, or use --scope user")

// Identity is the process identity that system scope depends on; ProcessIdentity is the real one, tests inject theirs.
type Identity struct {
	GOOS       string
	Euid       int
	Elevated   func() bool // Windows: the token is elevated
	Getenv     func(string) string
	LookupUser func(name string) (*user.User, error)
}

// ProcessIdentity is the identity of this process; getenv is the caller's environment lookup (the CLI's, rule R9:
// only configuration packages read the environment), nil for none.
func ProcessIdentity(getenv func(string) string) Identity {
	return Identity{GOOS: runtime.GOOS, Euid: os.Geteuid(), Elevated: windowsElevated, Getenv: getenv, LookupUser: user.Lookup}
}

// windowsElevated opens the first physical drive, which only an elevated token may do.
func windowsElevated() bool {
	f, err := os.Open(`\\.\PHYSICALDRIVE0`)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// RequireAdmin returns ErrNeedsAdmin unless the effective user id is 0 (macOS, Linux) or the token is elevated (Windows).
func RequireAdmin(id Identity) error {
	if id.GOOS == "windows" {
		if id.Elevated != nil && id.Elevated() {
			return nil
		}
		return ErrNeedsAdmin
	}
	if id.Euid == 0 {
		return nil
	}
	return ErrNeedsAdmin
}

// Home is the resolved $SECRUNA_HOME and the account that owns it (UID -1: the caller's own, no chown).
type Home struct {
	Dir                     string
	UID, GID                int
	accountDir, accountName string
}

// ResolveHome resolves $SECRUNA_HOME. Under sudo (effective uid 0 and SUDO_USER set to another account) it is the
// invoking user's: SECRUNA_HOME when sudo kept it and it lies inside that user's home directory, else ~/.secruna
// from that user's account record, owned by them. Otherwise it is SECRUNA_HOME or $HOME/.secruna of the caller
// (%USERPROFILE%\.secruna on Windows). A relative or unresolvable home refuses.
func ResolveHome(id Identity) (Home, error) {
	getenv := id.Getenv
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	h, base := Home{UID: -1, GID: -1, accountName: getenv("USER")}, getenv("HOME")
	if id.GOOS == "windows" {
		base, h.accountName = getenv("USERPROFILE"), getenv("USERNAME")
	}
	if sudo := getenv("SUDO_USER"); id.GOOS != "windows" && id.Euid == 0 && sudo != "" && sudo != "root" {
		var u *user.User
		err := errors.New("no account lookup")
		if id.LookupUser != nil {
			u, err = id.LookupUser(sudo)
		}
		if err != nil || u == nil {
			return Home{}, fmt.Errorf("%w: the account of SUDO_USER cannot be resolved", ErrRefused)
		}
		uid, uerr := strconv.Atoi(u.Uid)
		gid, gerr := strconv.Atoi(u.Gid)
		if uerr != nil || gerr != nil {
			return Home{}, fmt.Errorf("%w: the account of SUDO_USER has no numeric uid and gid", ErrRefused)
		}
		h.UID, h.GID, base, h.accountName = uid, gid, u.HomeDir, sudo
	}
	h.accountDir = base
	h.Dir = getenv("SECRUNA_HOME")
	if h.Dir == "" && base != "" {
		h.Dir = filepath.Join(base, ".secruna")
	}
	if !filepath.IsAbs(h.Dir) {
		return Home{}, fmt.Errorf("%w: $SECRUNA_HOME is not an absolute path", ErrRefused)
	}
	h.Dir = filepath.Clean(h.Dir)
	// Root creates and chowns files below the home for the invoking account, so a kept SECRUNA_HOME must be inside
	// that account's own home directory.
	if rel, err := filepath.Rel(base, h.Dir); h.UID >= 0 && (err != nil || rel == "." || !filepath.IsLocal(rel)) {
		return Home{}, fmt.Errorf("%w: under sudo $SECRUNA_HOME must lie inside the home directory of SUDO_USER", ErrRefused)
	}
	return h, nil
}

// bindManaged uses the invoking account and its client-directory overrides, never
// the administrator's discovery defaults. Read adapters and the fixture root stay injected.
func (sys SystemOptions) bindManaged(home Home) (ManagedEnv, error) {
	env := sys.Managed
	if env.OS != sys.Identity.GOOS || !slices.Contains([]string{"linux", "darwin", "windows"}, env.OS) || env.Root != sys.Root {
		return ManagedEnv{}, fmt.Errorf("%w: managed environment does not match the system identity", ErrRefused)
	}
	if !filepath.IsAbs(home.accountDir) || home.accountName == "" || strings.ContainsAny(home.accountName, `/\\`) || home.accountName == ".." {
		return ManagedEnv{}, fmt.Errorf("%w: managed account cannot be resolved", ErrRefused)
	}
	env.User = home.accountName
	for _, d := range []struct {
		dst              *string
		variable, subdir string
	}{
		{&env.ClaudeDir, "CLAUDE_CONFIG_DIR", ".claude"},
		{&env.CursorDir, "CURSOR_CONFIG_DIR", ".cursor"},
		{&env.CodexHome, "CODEX_HOME", ".codex"},
	} {
		path := ""
		if sys.Identity.Getenv != nil {
			path = sys.Identity.Getenv(d.variable)
		}
		if path == "" {
			path = filepath.Join(home.accountDir, d.subdir)
		}
		if !filepath.IsAbs(path) {
			return ManagedEnv{}, fmt.Errorf("%w: client configuration directory is not absolute", ErrRefused)
		}
		*d.dst = env.logical(path)
	}
	return env, nil
}

// SystemOptions are the inputs of System. Root prefixes the system manifest directory (tests; "" on a real
// machine); EmitFragment is --emit-fragment; Managed locates the managed sources; Chown nil is os.Lchown.
type SystemOptions struct {
	Identity     Identity
	Root         string
	EmitFragment bool
	Managed      ManagedEnv
	CodexTables  []compile.TOMLTable
	Chown        func(path string, uid, gid int) error
}

// systemDir is the directory of the system manifest (policy-language B.11).
func systemDir(goos string) string {
	if goos == "windows" {
		return `C:\ProgramData\Secruna`
	}
	return "/etc/secruna"
}

// SystemStateRoot is the state root that system-scope registrations carry as --home (guard-runtime §2.1 rule 6): one
// managed file serves every user, and the hook keeps each user's state below <root>/users/<uid>.
func SystemStateRoot(goos string) string { return systemStateRoot(goos) }

func systemStateRoot(goos string) string {
	switch goos {
	case "darwin":
		return "/var/db/secruna"
	case "windows":
		return `C:\ProgramData\Secruna`
	}
	return "/var/lib/secruna"
}

// usersDir creates <Root><state root>/users, root-owned with mode 1733, so that the hook, running as each user,
// can create its own state directory there and no user can list or replace another's (B.11). An existing entry
// must be a directory, not a link. Windows needs an ACL instead, which this build does not set.
func (sys SystemOptions) usersDir(stateRoot string) error {
	if sys.Identity.GOOS == "windows" {
		return nil
	}
	dir := filepath.Join(sys.Root, stateRoot, "users")
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if err = os.MkdirAll(filepath.Dir(dir), 0o755); err == nil { //nolint:gosec // G301: the state root is traversable by every user by design (B.11).
			err = os.Mkdir(dir, 0o700)
		}
		if err == nil {
			info, err = os.Lstat(dir)
		}
	}
	if err != nil || !info.IsDir() {
		return fmt.Errorf("%w: the users directory of the system state root is not a directory", ErrRefused)
	}
	if err := firstErr(sys.Chown(dir, 0, 0), os.Chmod(dir, 0o733|fs.ModeSticky)); err != nil { // Mode 1733 lets each user create its own state directory (B.11).
		return fmt.Errorf("%w: the users directory of the system state root: %w", ErrRefused, err)
	}
	return nil
}

// System is apply --scope system (policy-language B.10, B.11): it requires administrator rights, resolves
// $SECRUNA_HOME for SUDO_USER, refuses a Claude Code drop-in that managed precedence would discard (V2) unless
// EmitFragment. With EmitFragment it prints the fragment of every client and writes it to
// state/managed-fragment/<client> of that home (nothing with DryRun) and nothing else. Otherwise it creates the users directory of the system state root, runs Apply with the
// transaction state below the system directory, writes the system manifest applied.json there, root-owned with mode
// 0644, and runs the post-write checks. Registrations must carry the system state root, never a personal home.
func System(ctx context.Context, sys SystemOptions, opt Options, plans []InstallPlan) (Result, error) {
	if err := RequireAdmin(sys.Identity); err != nil {
		return Result{}, err
	}
	home, err := ResolveHome(sys.Identity)
	if err != nil {
		return Result{}, err
	}
	sys.Managed, err = sys.bindManaged(home)
	if err != nil {
		return Result{}, err
	}
	if sys.Chown == nil {
		sys.Chown = os.Lchown
	}
	for _, p := range plans {
		if p.Scope != "system" {
			return Result{}, fmt.Errorf("%w: %s: an install of scope %q in a system apply", ErrRefused, p.Client, p.Scope)
		}
		if err := checkFloor(p, opt.AllowFailOpen, opt.DryRun); err != nil {
			return Result{}, err
		}
	}
	// The registrations carry the system state root, never the home of root or of the account that ran sudo.
	stateRoot := systemStateRoot(sys.Identity.GOOS)
	if opt.StateHome != stateRoot {
		return Result{}, fmt.Errorf("%w: a system install registers the system state root %s as --home", ErrRefused, stateRoot)
	}
	in := ManagedInput{Scope: "system", CodexTables: sys.CodexTables}
	for _, p := range plans {
		in.Clients = append(in.Clients, p.Client)
	}
	in.ClaudeInstalled = slices.Contains(in.Clients, "claude-code")
	var discarded []Check
	for _, c := range StaticChecks(ctx, sys.Managed, in) {
		if c.Gap == GapDiscarded {
			discarded = append(discarded, c)
		}
	}
	if len(discarded) > 0 && !sys.EmitFragment {
		var lines []string
		for _, c := range discarded {
			lines = append(lines, fmt.Sprintf("%s: %s (%s)", c.Client, c.Note, c.Gap))
		}
		return Result{}, fmt.Errorf("%w: %s; re-run with --emit-fragment and add the fragment to the active managed source (Claude Code: or set managedSourcesBehavior \"merge\" there)",
			ErrRefused, strings.Join(lines, "; "))
	}
	// --emit-fragment emits the fragment of every client of the apply, discarded or not, prints it and installs
	// nothing: the only file is the copy in the invoking user's home (B.10 V2), none with --dry-run.
	if sys.EmitFragment {
		var out strings.Builder
		for _, c := range discarded {
			fmt.Fprintf(&out, "%s: %s (%s)\n", c.Client, c.Note, c.Gap)
		}
		clients := slices.Compact(slices.Sorted(slices.Values(in.Clients)))
		type pendingFragment struct {
			client, name string
			data         []byte
		}
		var pending []pendingFragment
		var summary strings.Builder
		for _, client := range clients {
			name, data, err := fragment(ctx, client, plans, sys.CodexTables)
			if err != nil {
				return Result{}, err
			}
			pending = append(pending, pendingFragment{client, name, data})
			fmt.Fprintf(&summary, "Write %s fragment to %s\n", client, filepath.Join(home.Dir, "state", "managed-fragment", name))
		}
		if !opt.DryRun && opt.Confirm != nil && !opt.Confirm(summary.String()) {
			return Result{}, ErrNotConfirmed
		}
		for _, f := range pending {
			path := filepath.Join(home.Dir, "state", "managed-fragment", f.name)
			if opt.DryRun {
				fmt.Fprintf(&out, "Dry run: the %s fragment would be written to %s:\n%s", f.client, path, f.data)
				continue
			}
			if err := writeFragment(sys, home, f.name, f.data, opt.owner); err != nil {
				return Result{}, err
			}
			fmt.Fprintf(&out, "The %s fragment was written to %s; add it to the active managed source:\n%s", f.client, path, f.data)
		}
		if opt.DryRun {
			return Result{Output: out.String() + "Nothing was written.\n"}, nil
		}
		return Result{Output: out.String() + "Nothing else was written.\n"}, nil
	}
	dir := filepath.Join(sys.Root, systemDir(sys.Identity.GOOS))
	// §11.1 step 7.1: the system directory and its transaction state must be root's and not writable by others.
	owner := opt.owner
	if owner == nil {
		owner = fileOwner
	}
	for _, d := range []string{dir, filepath.Join(dir, "state")} {
		if _, err := os.Lstat(d); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := safeDir(d, owner); err != nil {
			return Result{}, fmt.Errorf("%w: %s: %w", ErrRefused, d, err)
		}
	}
	plans, ownershipCheck, err := systemMergePlans(ctx, dir, plans)
	if err != nil {
		return Result{}, err
	}
	confirm, fault := opt.Confirm, opt.fault
	var ownershipErr error
	opt.Confirm = func(summary string) bool {
		if confirm != nil && !confirm(summary) {
			return false
		}
		ownershipErr = ownershipCheck("")
		return ownershipErr == nil
	}
	opt.fault = func(step, path string) error {
		if fault != nil {
			if err := fault(step, path); err != nil {
				return err
			}
		}
		if step != stepValidate {
			return ownershipCheck(path)
		}
		return nil
	}
	if !opt.DryRun {
		if err := sys.usersDir(stateRoot); err != nil {
			return Result{}, err
		}
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: the system manifest is world-readable by design (B.11).
			return Result{}, fmt.Errorf("%w: system directory: %w", ErrRefused, err)
		}
	}
	opt.Home = dir
	res, err := Apply(ctx, opt, plans)
	if ownershipErr != nil {
		return res, ownershipErr
	}
	if err != nil || opt.DryRun {
		return res, err
	}
	manifest := filepath.Join(dir, "applied.json")
	err = atomicWrite(manifest, res.Manifest, 0o644)
	if err == nil && sys.Identity.Euid == 0 && sys.Identity.GOOS != "windows" {
		err = sys.Chown(manifest, 0, 0)
	}
	if err != nil {
		return res, fmt.Errorf("the files were applied, but the system manifest %s was not written: %w", manifest, err)
	}
	res.Output += "System manifest: " + filepath.ToSlash(filepath.Join(systemDir(sys.Identity.GOOS), "applied.json")) + " (mode 0644)\n"
	if opt.Log == nil {
		res.Output += "note: guard.applied is not logged for a system install\n"
	}
	// Post-write (B.10 step "verify"): a registration the client does not read, or a drop-in that managed
	// precedence now discards, leaves the install ineffective and fails the apply; other gaps are warnings.
	var failed []string
	for _, c := range append(RegistrationChecks(ctx, plans), StaticChecks(ctx, sys.Managed, in)...) {
		line := fmt.Sprintf("%s %s %s: %s", c.ID, c.Client, c.Gap, c.Note)
		switch c.Gap {
		case "":
		case GapModified, GapDiscarded:
			failed = append(failed, line)
		default:
			res.Output += "warning: " + line + "\n"
		}
	}
	if len(failed) > 0 {
		return res, fmt.Errorf("%w: the files were applied, but the post-write checks failed: %s", ErrRefused, strings.Join(failed, "; "))
	}
	return res, nil
}

// fragment is the --emit-fragment content of a client whose system install managed precedence discards: the Claude
// Code drop-in as JSON, the Codex requirements tables as TOML.
func fragment(ctx context.Context, client string, plans []InstallPlan, tables []compile.TOMLTable) (string, []byte, error) {
	if client == "codex" {
		if len(tables) == 0 {
			return "", nil, fmt.Errorf("%w: codex: no requirements to emit", ErrRefused)
		}
		return "codex.toml", CodexFragment(tables), nil
	}
	i := slices.IndexFunc(plans, func(p InstallPlan) bool { return p.Client == client })
	if i < 0 || len(plans[i].Files) == 0 {
		return "", nil, fmt.Errorf("%w: %s: no file to emit", ErrRefused, client)
	}
	m, err := MergeJSON(ctx, "managed fragment", []byte("{}\n"), plans[i].Files[0].Elements, nil)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return client + ".json", m.Data, nil
}

// systemMergePlans adapts JSON owned files to the merge transaction only after
// proving that each existing file was created by this install and is unchanged.
// The same proof is repeated after confirmation and at each pre-write step.
func systemMergePlans(ctx context.Context, dir string, plans []InstallPlan) ([]InstallPlan, func(string) error, error) {
	prior, err := loadManifest(filepath.Join(dir, "state", "applied.json"))
	if err != nil {
		return nil, nil, err
	}
	owned := map[string]*File{}
	var paths []string
	plans = slices.Clone(plans)
	for i, p := range plans {
		plans[i].Files = slices.Clone(p.Files)
		for j, f := range p.Files {
			if f.Strategy != "owned_file" {
				continue
			}
			paths = append(paths, f.Path)
			owned[f.Path] = nil
			if install := prior.find(p); install != nil {
				owned[f.Path] = install.file(f.Path)
			}
			plans[i].Files[j].Strategy = "merge_json"
		}
	}
	checkFile := func(path string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, ok := owned[path]
		if !ok {
			return nil
		}
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: owned file is not a readable regular file", ErrRefused)
		}
		data, err := readLimited(path)
		if err != nil || f == nil || !f.Created || f.WrittenSHA256 != "sha256:"+sha256Hex(data) {
			return fmt.Errorf("%w: owned file is foreign or modified", ErrRefused)
		}
		return nil
	}
	check := func(path string) error {
		if path != "" {
			return checkFile(path)
		}
		for _, p := range paths {
			if err := checkFile(p); err != nil {
				return err
			}
		}
		return nil
	}
	return plans, check, check("")
}

// writeFragment writes data to <home>/state/managed-fragment/<name>. The write goes through os.Root on the home's
// parent, so a symbolic link below it cannot redirect a root process outside it. When root writes for the invoking
// account, every existing directory on the way must be a directory owned by that account or by root; the
// directories and the file it creates belong to that account. The file is written to a new temporary name and
// renamed into place, so a link or a hard link at either name is replaced, never written through or chowned.
func writeFragment(sys SystemOptions, home Home, name string, data []byte, owner func(fs.FileInfo) (int, bool)) error {
	if owner == nil {
		owner = fileOwner
	}
	forAccount := home.UID >= 0 && sys.Identity.Euid == 0
	trusted := func(info fs.FileInfo, err error) error {
		if err != nil || !info.IsDir() {
			return errors.New("not a directory")
		}
		if uid, ok := owner(info); forAccount && (!ok || uid != 0 && uid != home.UID) {
			return errors.New("owned by neither SUDO_USER nor root")
		}
		return nil
	}
	parent := filepath.Dir(home.Dir)
	if err := trusted(os.Lstat(parent)); err != nil {
		return fmt.Errorf("%w: $SECRUNA_HOME: %w", ErrRefused, err)
	}
	r, err := os.OpenRoot(parent)
	if err != nil {
		return fmt.Errorf("%w: $SECRUNA_HOME: %w", ErrRefused, err)
	}
	defer func() { _ = r.Close() }()
	rel := []string{filepath.Base(home.Dir), "state", "managed-fragment"}
	for i := range rel {
		d := filepath.Join(rel[:i+1]...)
		_, err := r.Lstat(d)
		if errors.Is(err, fs.ErrNotExist) {
			err = r.Mkdir(d, 0o700)
			if err == nil && forAccount {
				err = r.Lchown(d, home.UID, home.GID)
			}
		}
		if err == nil {
			err = trusted(r.Lstat(d))
		}
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrRefused, d, err)
		}
	}
	file := filepath.Join(append(rel, name)...)
	tmp := file + ".tmp"
	if err := r.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: managed fragment: %w", ErrRefused, err)
	}
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%w: managed fragment: %w", ErrRefused, err)
	}
	_, err = f.Write(data)
	if err == nil && forAccount {
		err = f.Chown(home.UID, home.GID)
	}
	if err = firstErr(err, f.Close()); err == nil {
		err = r.Rename(tmp, file)
	}
	if err != nil {
		_ = r.Remove(tmp)
		return fmt.Errorf("%w: managed fragment: %w", ErrRefused, err)
	}
	return nil
}
