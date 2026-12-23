// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/policies"
)

// initRefusal is the refusal of the caller check of --force (guard-runtime §12.5).
const initRefusal = "secruna guard init --force must be run by a person in an interactive terminal, not by an agent."

// guardInitOptions are the flags of secruna guard init and what the command reads besides them.
type guardInitOptions struct {
	Template, Scope string
	Force           bool
	Home            string           // $SECRUNA_HOME
	Dir             string           // the working directory; --scope project looks upward for .git
	Now             func() time.Time // the UTC timestamp of the .bak copy
	Caller          tty.Inputs       // the "not an agent, interactive terminal" check of --force
	Fill            fillFunc         // writes a new file's content; nil is fillFile
}

// newGuardInit returns guard init [--template baseline|strict|unattended] [--scope
// user|project] [--force] (guard-runtime §11.4).
func newGuardInit(ctx context.Context, stdout, stderr io.Writer, code *int) *cobra.Command {
	opts := guardInitOptions{Now: time.Now}
	c := &cobra.Command{
		Use:   "init",
		Short: "Write a commented starter policy in observe mode; installs nothing and contacts nothing",
		Long: "Writes $SECRUNA_HOME/policy.yaml (--scope user) or <repository>/.secruna/policy.yaml (--scope project) from an\n" +
			"embedded template in observe mode, then validates it. An existing file is left as it is (exit 2) unless --force,\n" +
			"which keeps a copy <name>.bak-<UTC timestamp> and must be run by a person in an interactive terminal.",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			opts.Caller = callerOf(ctx, stdout).in
			home, err := guardHome(opts.Caller.Getenv)
			dir, derr := os.Getwd()
			if err != nil || derr != nil {
				*code = ExitInternal
				return nil
			}
			opts.Home, opts.Dir = home, dir
			*code = guardInit(ctx, opts, stdout, stderr)
			return nil
		},
	}
	c.Flags().StringVar(&opts.Template, "template", "baseline", "Template: baseline, strict or unattended")
	c.Flags().StringVar(&opts.Scope, "scope", "user", "Scope: user ($SECRUNA_HOME/policy.yaml) or project (<repository>/.secruna/policy.yaml)")
	c.Flags().BoolVar(&opts.Force, "force", false, "Replace an existing policy, keeping a .bak-<UTC timestamp> copy")
	return c
}

// guardInit is secruna guard init (guard-runtime §11.4): it writes the embedded template and
// prints the validation of the written file and the next steps. It writes no event, installs
// nothing and contacts nothing. Exit 2 for a usage error, an existing file without --force or a
// refused caller check; 3 when the file cannot be written; otherwise the exit code of validate.
func guardInit(ctx context.Context, opts guardInitOptions, stdout, stderr io.Writer) int {
	say := func(code int, format string, args ...any) int {
		_, _ = fmt.Fprintf(stderr, "secruna guard init: "+format+"\n", args...)
		return code
	}
	if !slices.Contains([]string{"baseline", "strict", "unattended"}, opts.Template) {
		return say(ExitUsage, "--template must be baseline, strict or unattended.")
	}
	path, layer, mode := filepath.Join(opts.Home, "policy.yaml"), policy.LayerUser, fs.FileMode(0o600)
	switch opts.Scope {
	case "user":
	case "project":
		root, ok := repoRoot(opts.Dir)
		if !ok {
			return say(ExitUsage, "--scope project needs a working directory inside a git repository.")
		}
		path, layer, mode = filepath.Join(root, ".secruna", "policy.yaml"), policy.LayerRepo, 0o644
	default:
		return say(ExitUsage, "--scope must be user or project.")
	}
	data, err := policies.Files.ReadFile(opts.Template + ".yaml")
	if err != nil || opts.Home == "" || opts.Now == nil {
		return say(ExitInternal, "the template cannot be read.")
	}
	fill := opts.Fill
	if fill == nil {
		fill = fillFile
	}
	if opts.Force { // the caller check comes first, whether or not there is a file to replace
		term, err := tty.Check(ctx, opts.Caller)
		if err != nil {
			return say(ExitUsage, initRefusal)
		}
		_ = term.Close()
	}
	shown := oneLine(path)
	exists := func() int {
		return say(ExitUsage, "%s exists and was left as it is. Use --force to replace it (a .bak copy is kept).", shown)
	}
	backup, replace := "", false
	switch _, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return say(ExitInternal, "%s cannot be inspected; nothing was written.", shown)
	case !opts.Force:
		return exists()
	default:
		backup, replace = path+".bak-"+opts.Now().UTC().Format("20060102T150405Z"), true
		if err := copyBackup(path, backup, mode, fill); err != nil {
			return say(ExitInternal, "%s cannot be backed up; nothing was written.", shown)
		}
	}
	if err := writeAtomicWith(path, data, mode, replace, fill); errors.Is(err, fs.ErrExist) {
		return exists() // created after the check above: never replaced without --force
	} else if err != nil {
		return say(ExitInternal, "%s cannot be written.", shown)
	}
	res := policy.Validate([]policy.Input{{Data: data, File: path, Layer: layer}}, policy.CheckOptions{
		Builtin: mustBuiltin(), Merge: policy.MergeOptions{RepoTrusted: true},
	})
	report, code := renderValidate([]policy.Input{{Data: data, File: path, Layer: layer}}, res, false)
	var b strings.Builder
	fmt.Fprintf(&b, "Wrote %s (template %s, mode observe).\n", shown, opts.Template)
	if backup != "" {
		fmt.Fprintf(&b, "The previous file is kept as %s.\n", oneLine(backup))
	}
	b.WriteString("\n" + report + "\nNext steps:\n")
	if layer == policy.LayerRepo {
		b.WriteString("  secruna guard trust             trust this repository policy (it is inert until trusted)\n")
	}
	b.WriteString("  secruna guard apply --dry-run   show what would change in each client's configuration\n" +
		"  secruna guard apply             install the hooks and native settings\n" +
		"  secruna guard status            check each client; switch to mode: enforce after reading secruna guard report\n")
	_, _ = io.WriteString(stdout, b.String())
	return code
}

// fillFunc writes data to the new file f, flushes it to disk and closes f.
type fillFunc func(f *os.File, data []byte) error

// fillFile is the fillFunc of every command.
func fillFile(f *os.File, data []byte) error {
	_, err := f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}

// copyBackup copies the regular file path to backup, which must not exist.
func copyBackup(path, backup string, mode fs.FileMode, fill fillFunc) error {
	data, ok, err := readPolicyFile(path)
	if err != nil || !ok {
		return errors.New("the existing policy is not a readable regular file")
	}
	f, err := os.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // G304: the designed backup path beside the policy.
	if err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	if fill(f, data) != nil {
		_ = os.Remove(backup)
		return errors.New("backup: write failed")
	}
	return nil
}

// writeAtomic writes data to path through a temporary file in the same directory, fsync and
// rename, with the given mode. Unless replace, the last step is a hard link, which fails with
// fs.ErrExist when path exists (also one created after the caller looked); on a file system
// without hard links it falls back to an exclusive create.
func writeAtomic(path string, data []byte, mode fs.FileMode, replace bool) error {
	return writeAtomicWith(path, data, mode, replace, fillFile)
}

// writeAtomicWith is writeAtomic with the content written by fill.
func writeAtomicWith(path string, data []byte, mode fs.FileMode, replace bool, fill fillFunc) error {
	dir, dirMode := filepath.Dir(path), fs.FileMode(0o700)
	if mode&0o004 != 0 {
		dirMode = 0o755 // a project policy is readable by everyone, like the repository
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		// Not wrapped: fs.ErrExist (a dangling link as directory) would read as an existing policy.
		return errors.New("policy directory: cannot be created")
	}
	tmp, err := os.CreateTemp(dir, ".policy-*.yaml")
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	merr := tmp.Chmod(mode)
	if ferr := fill(tmp, data); merr != nil || ferr != nil {
		return errors.New("policy: write failed")
	}
	if !replace {
		return linkNew(tmp.Name(), path, data, mode, fill)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	return nil
}

// linkNew makes path the written temporary file without replacing an existing path.
func linkNew(tmp, path string, data []byte, mode fs.FileMode, fill fillFunc) error {
	err := os.Link(tmp, path)
	if err == nil {
		return nil
	}
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("policy: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // G304: the designed policy path.
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if fill(f, data) != nil {
		_ = os.Remove(path)
		return errors.New("policy: write failed")
	}
	return nil
}
