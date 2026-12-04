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
// invoking user's: SECRUNA_HOME when sudo kept it, else ~/.secruna from that user's account record, owned by them.
// Otherwise it is SECRUNA_HOME or $HOME/.secruna of the caller. A relative or unresolvable home refuses.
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
	Chown        func(path string, uid, gid int) error
}

// systemDir is the directory of the system manifest (policy-language B.11).
func systemDir(goos string) string {
	if goos == "windows" {
		return `C:\ProgramData\Secruna`
	}
	return "/etc/secruna"
}

// System is apply --scope system (policy-language B.10, B.11): it requires administrator rights, resolves
// $SECRUNA_HOME for SUDO_USER, refuses a Claude Code drop-in that managed precedence would discard (V2) unless
// EmitFragment, in which case it writes the drop-in content to state/managed-fragment/claude-code.json of that home
// and nothing else. Otherwise it runs Apply with the transaction state below the system directory, writes the
// system manifest applied.json there, root-owned with mode 0644, and prints the post-write checks as warnings.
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
	}
	claude := slices.IndexFunc(plans, func(p InstallPlan) bool { return p.Client == "claude-code" })
	if claude >= 0 {
		pre := StaticChecks(ctx, sys.Managed, ManagedInput{Clients: []string{"claude-code"}, Scope: "system"})
		if i := slices.IndexFunc(pre, func(c Check) bool { return c.ID == "V2" && c.Gap != "" }); i >= 0 {
			if !sys.EmitFragment {
				return Result{}, fmt.Errorf("%w: claude-code: %s (%s); re-run with --emit-fragment and add the fragment to that source, or set managedSourcesBehavior \"merge\" there",
					ErrRefused, pre[i].Note, pre[i].Gap)
			}
			path, err := writeFragment(ctx, sys, home, "claude-code.json", plans[claude])
			if err != nil {
				return Result{}, err
			}
			return Result{Output: fmt.Sprintf("claude-code: %s (%s)\nThe drop-in content was written to %s; add it to the active managed source. Nothing else was written.\n",
				pre[i].Note, pre[i].Gap, path)}, nil
		}
	}
	dir := filepath.Join(sys.Root, systemDir(sys.Identity.GOOS))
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
	post := RegistrationChecks(ctx, plans)
	if claude >= 0 {
		post = append(post, StaticChecks(ctx, sys.Managed, ManagedInput{Clients: []string{"claude-code"}, Scope: "system"})...)
	}
	for _, c := range post {
		if c.Gap != "" {
			res.Output += fmt.Sprintf("warning: %s %s %s: %s\n", c.ID, c.Client, c.Gap, c.Note)
		}
	}
	res.Output += "System manifest: " + filepath.ToSlash(filepath.Join(systemDir(sys.Identity.GOOS), "applied.json")) + " (mode 0644)\n"
	return res, nil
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

// writeFragment writes the drop-in content of plan to <home>/state/managed-fragment/<name>. The write goes through
// os.Root on the home's parent, so a symbolic link below it cannot redirect a root process outside it; directories
// and the file it creates belong to the home's owner.
func writeFragment(ctx context.Context, sys SystemOptions, home Home, name string, plan InstallPlan) (string, error) {
	if len(plan.Files) == 0 {
		return "", fmt.Errorf("%w: %s: no file to emit", ErrRefused, plan.Client)
	}
	m, err := MergeJSON(ctx, "managed fragment", []byte("{}\n"), plan.Files[0].Elements, nil)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrRefused, err)
	}
	r, err := os.OpenRoot(filepath.Dir(home.Dir))
	if err != nil {
		return "", fmt.Errorf("%w: $SECRUNA_HOME: %w", ErrRefused, err)
	}
	defer func() { _ = r.Close() }()
	rel := []string{filepath.Base(home.Dir), "state", "managed-fragment"}
	chown := func(p string) error {
		if home.UID < 0 || sys.Identity.Euid != 0 {
			return nil
		}
		return r.Lchown(p, home.UID, home.GID)
	}
	for i := range rel {
		d := filepath.Join(rel[:i+1]...)
		if _, err := r.Lstat(d); errors.Is(err, fs.ErrNotExist) {
			if err := firstErr(r.Mkdir(d, 0o700), chown(d)); err != nil {
				return "", fmt.Errorf("%w: %s: %w", ErrRefused, d, err)
			}
		}
	}
	file := filepath.Join(append(rel, name)...)
	if err := firstErr(r.WriteFile(file, m.Data, 0o600), chown(file)); err != nil {
		return "", fmt.Errorf("%w: managed fragment: %w", ErrRefused, err)
	}
	return filepath.Join(home.Dir, strings.TrimPrefix(file, rel[0]+string(filepath.Separator))), nil
}
