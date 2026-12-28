// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	// sumsFile lists "<sha256>  <file>" for every output of a leg, in byte order.
	sumsFile = "SHA256SUMS"
	// today fixes the run date, so that legs that straddle midnight agree.
	today = "2026-01-01"
	// maxFileBytes bounds a fixture file and an output file; maxPackBytes a
	// decompressed pack.
	maxFileBytes = 1 << 20
	maxPackBytes = 64 << 20
	// maxDiffLines bounds the printed diff.
	maxDiffLines = 400
	// packChunks and chunkBytes size the step outputs of pack. GitHub counts
	// the outputs of a job in UTF-16, at most 1,048,576 bytes together, so the
	// chunks hold at most 480,000 characters (960,000 bytes).
	packChunks = 8
	chunkBytes = 60000
	// hashOnlyExt names the files a pack carries by hash only: the SARIF of a
	// fixture renders the same findings as its JSON, which the pack carries.
	hashOnlyExt = ".sarif"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var err error
	code := kit.ExitClean
	switch {
	case len(args) > 0 && args[0] == "scan":
		err = scanCommand(ctx, args[1:], stdout)
	case len(args) == 2 && args[0] == "pack":
		err = pack(args[1], stdout)
	case len(args) > 0 && args[0] == "compare":
		code, err = compareCommand(args[1:], stdout)
	case len(args) > 0 && args[0] == "common":
		err = commonCommand(args[1:], stdout)
	case len(args) == 1 && args[0] == "eol":
		code, err = eol(stdin, stdout)
	default:
		err = errors.New("usage: determinism scan -bin SECRUNA -work DIR -out DIR -min N [-root DIR] [-scopes LIST] | pack DIR | compare [-across-os | -scopes LIST] NAME=PATH NAME=PATH [NAME=PATH] | common [-root DIR] [-goos LIST] -out FILE LIST | eol < git-ls-files-eol")
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "determinism: %v\n", err)
		return kit.ExitCannotRun
	}
	return code
}

type fixture struct {
	dir, name, scope string
}

// allScopes are the scopes of the outputs, in the order of -scopes.
func allScopes() []string { return []string{"repo", "user", "all"} }

// parseScopes reads a comma-separated subset of allScopes.
func parseScopes(list string) (map[string]bool, error) {
	set := map[string]bool{}
	for _, s := range strings.Split(list, ",") {
		if !slices.Contains(allScopes(), s) || set[s] {
			return nil, fmt.Errorf("-scopes %q: want a comma-separated subset of repo,user,all", list)
		}
		set[s] = true
	}
	return set, nil
}

// scopeOf is the scope of an output file, read from its name: the .user and
// .all suffixes (fixtures cannot end in them, see fixtures), else repo.
func scopeOf(file string) string {
	name := strings.TrimSuffix(file, path.Ext(file))
	for _, s := range allScopes()[1:] {
		if strings.HasSuffix(name, "."+s) {
			return s
		}
	}
	return "repo"
}

// fixtures lists repo, user and combined scans for the tree/ and home/ inputs
// of every case directory under root. Scope suffixes keep their outputs
// distinct and sorted by name. A case directory without tree/ or home/ is an
// error, unless it is listed in skipped: only managed/ or drive/ inputs
// (system paths or a Windows drive that a scan of the built binary cannot
// reach; in-process tests cover them), or a PENDING marker of fixtures that
// are not in the repository yet.
func fixtures(root string) (scans map[string]fixture, names, skipped []string, err error) {
	dirs := map[string]string{}
	for _, pattern := range []string{"testdata/fixtures/corpus/*", "rules/*.tests/*"} {
		matches, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(pattern)))
		if err != nil {
			return nil, nil, nil, err
		}
		for _, dir := range matches {
			if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
				continue
			}
			name := path.Join(filepath.Base(filepath.Dir(dir)), filepath.Base(dir))
			if strings.HasPrefix(pattern, "rules/") {
				name = "rules/" + name
			}
			dirs[name] = dir
		}
	}
	scans = map[string]fixture{}
	expected := 0
	for _, name := range slices.Sorted(maps.Keys(dirs)) {
		// The scope of an output is read back from its name (scopeOf).
		if strings.HasSuffix(name, ".user") || strings.HasSuffix(name, ".all") {
			return nil, nil, nil, fmt.Errorf("fixture %s: a name ending in .user or .all collides with the scope outputs", name)
		}
		dir := dirs[name]
		tree, err1 := fixtureInput(dir, "tree")
		home, err2 := fixtureInput(dir, "home")
		managed, err3 := fixtureInput(dir, "managed")
		drive, err4 := fixtureInput(dir, "drive")
		if err := errors.Join(err1, err2, err3, err4); err != nil {
			return nil, nil, nil, err
		}
		_, pendErr := os.Stat(filepath.Join(dir, "PENDING"))
		switch {
		case tree || home:
		case managed || drive:
			skipped = append(skipped, name+" (system paths only)")
		case pendErr == nil:
			skipped = append(skipped, name+" (PENDING)")
		default:
			return nil, nil, nil, fmt.Errorf("%s: no tree/, home/, managed/ or drive/ input and no PENDING marker", name)
		}
		if tree {
			scans[name] = fixture{dir, name, "repo"}
			expected++
		}
		if home {
			scans[name+".user"] = fixture{dir, name, "user"}
			expected++
		}
		if tree && home {
			scans[name+".all"] = fixture{dir, name, "all"}
			expected++
		}
	}
	if len(scans) == 0 {
		return nil, nil, nil, fmt.Errorf("no fixture with a tree/ or home/ under %s", root)
	}
	if len(scans) != expected {
		return nil, nil, nil, errors.New("fixture names collide with .user or .all scope outputs")
	}
	if err := coversRules(root, scans); err != nil {
		return nil, nil, nil, err
	}
	names = slices.SortedFunc(maps.Keys(scans), func(a, b string) int { return strings.Compare(a+".json", b+".json") })
	return scans, names, skipped, nil
}

// coversRules returns an error that names every rule file rules/<id>.yaml
// without a scanned case in rules/<id>.tests. Unlike the floor of -min it
// follows the catalogue: a new rule needs no change of the workflows.
func coversRules(root string, scans map[string]fixture) error {
	files, err := filepath.Glob(filepath.Join(root, "rules", "*.yaml"))
	if err != nil {
		return err
	}
	covered := map[string]bool{}
	for _, fx := range scans {
		covered[path.Dir(fx.name)] = true
	}
	var missing []string
	for _, file := range files {
		id := strings.TrimSuffix(filepath.Base(file), ".yaml")
		if !covered["rules/"+id+".tests"] {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("rules without a scanned case: %s", strings.Join(missing, ", "))
	}
	return nil
}

func fixtureInput(dir, input string) (bool, error) {
	fi, err := os.Stat(filepath.Join(dir, input))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.IsDir() {
		return false, fmt.Errorf("%s: %s is not a directory", dir, input)
	}
	return true, nil
}

// scanCommand scans every fixture with the built binary and writes the
// results and SHA256SUMS to -out.
func scanCommand(ctx context.Context, args []string, stdout io.Writer) error {
	f := flag.NewFlagSet("scan", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	bin, root, work, out := f.String("bin", "", ""), f.String("root", ".", ""), f.String("work", "", ""), f.String("out", "", "")
	scopeList := f.String("scopes", strings.Join(allScopes(), ","), "")
	floor := f.Int("min", 0, "")
	if err := f.Parse(args); err != nil || *bin == "" || *work == "" || *out == "" || *floor < 0 || f.NArg() != 0 {
		return errors.New("scan needs -bin, -work, -out and -min N (N > 0)")
	}
	scopes, err := parseScopes(*scopeList)
	if err != nil {
		return err
	}
	// Only a scan of some scopes may omit the floor: compare -scopes checks
	// its files against those of a full leg.
	if *floor == 0 && len(scopes) == len(allScopes()) {
		return errors.New("a scan of every scope needs -min N (N > 0)")
	}
	dirs, names, skipped, err := fixtures(*root)
	if err != nil {
		return err
	}
	// A floor, so that a narrowed glob, a renamed corpus or a sparse checkout
	// cannot pass with a smaller set that every leg agrees on. It counts the
	// whole corpus, before -scopes.
	if len(names) < *floor {
		return fmt.Errorf("%d fixture scopes found, fewer than the floor of %d", len(names), *floor)
	}
	if len(skipped) > 0 {
		if _, err := fmt.Fprintf(stdout, "determinism: %d cases are not scanned: %s\n", len(skipped), strings.Join(skipped, ", ")); err != nil {
			return err
		}
	}
	names = slices.DeleteFunc(names, func(n string) bool { return !scopes[dirs[n].scope] })
	if len(names) == 0 {
		return fmt.Errorf("no fixture scope of -scopes %s under %s", *scopeList, *root)
	}
	absWork, err1 := filepath.Abs(*work)
	absOut, err2 := filepath.Abs(*out)
	absBin, err3 := filepath.Abs(*bin)
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	var sums strings.Builder
	var failed []error
	for _, name := range names {
		fx := dirs[name]
		repo := filepath.Join(absWork, filepath.FromSlash(name), "tree")
		home := filepath.Join(absWork, filepath.FromSlash(name), "home")
		if err := materialise(fx.dir, fx.name, repo, home); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		files := []string{name + ".json", name + ".sarif"}
		dst := filepath.Join(absOut, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		var stderr bytes.Buffer
		args := []string{
			"scan", "--scope", fx.scope, "--deterministic", "--today", today, "--fail-on", "none",
			"--output", "json=" + dst + ".json", "--output", "sarif=" + dst + ".sarif",
		}
		if fx.scope != "repo" {
			args = append(args, "--sarif-include-user")
		}
		if fx.scope != "user" {
			args = append(args, repo)
		}
		cmd := exec.CommandContext(ctx, absBin, args...)
		cmd.Dir, cmd.Env, cmd.Stderr = repo, scanEnv(home), &stderr
		if err := cmd.Run(); err != nil {
			failed = append(failed, fmt.Errorf("%s: secruna scan: %w: %s", name, err, truncate(strings.TrimSpace(stderr.String()), 500)))
			continue
		}
		for _, file := range files {
			data, err := readLimited(filepath.Join(absOut, filepath.FromSlash(file)))
			if err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
			sum := sha256.Sum256(data)
			fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), file)
		}
	}
	// Every fixture must scan: a failed scan is reported, never left out.
	if len(failed) > 0 {
		return fmt.Errorf("%d of %d fixture scopes did not scan:\n%w", len(failed), len(names), errors.Join(failed...))
	}
	if err := os.WriteFile(filepath.Join(absOut, sumsFile), []byte(sums.String()), 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "determinism: %d fixture scopes scanned, %d files in %s\n", len(names), 2*len(names), sumsFile)
	return err
}

// scanEnv removes relocation variables and selects the fixture home so that
// nothing of the runner's home reaches the result.
func scanEnv(home string) []string {
	drop := []string{"HOME", "USERPROFILE", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "CURSOR_CONFIG_DIR", "XDG_CONFIG_HOME", "ZDOTDIR", "APPDATA", "LOCALAPPDATA"}
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		return slices.ContainsFunc(drop, func(d string) bool { return strings.EqualFold(d, k) })
	})
	return append(env, "HOME="+home, "USERPROFILE="+home)
}

// copyInput restores dot- names and expands templates with checkout-independent
// seeds. An absent input creates an empty directory for the scan's cwd or home.
func copyInput(dir, name, input, dst string) error {
	exists, err := fixtureInput(dir, input)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return err
	}
	if !exists {
		return nil
	}
	tree := filepath.Join(dir, input)
	return filepath.WalkDir(tree, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s: not a regular file", p)
		}
		rel, err := filepath.Rel(tree, p)
		if err != nil {
			return err
		}
		data, err := readLimited(p)
		if err != nil {
			return err
		}
		data, _, err = ruletest.Expand(data, name+"/"+input+"/"+filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		return writeFile(filepath.Join(dst, undot(rel)), data)
	})
}

// materialise writes both fixture inputs and synthesizes the repository index.
func materialise(dir, name, repo, home string) error {
	if err := copyInput(dir, name, "tree", repo); err != nil {
		return err
	}
	if err := copyInput(dir, name, "home", home); err != nil {
		return err
	}
	files := gitindex.Files{Config: []byte("[core]\n\trepositoryformatversion = 0\n")}
	spec, err := readLimited(filepath.Join(dir, "tree.git-index.yaml"))
	switch {
	case err == nil:
		var s gitindex.Spec
		if s, err = gitindex.ParseSpec(spec); err == nil {
			files, err = gitindex.Synthesize(s)
		}
		if err != nil {
			return fmt.Errorf("tree.git-index.yaml: %w", err)
		}
		if err := writeFile(filepath.Join(repo, ".git", "index"), files.Index); err != nil {
			return err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	return writeFile(filepath.Join(repo, ".git", "config"), files.Config)
}

// undot restores a leading dot of every dot- path segment and the names of
// the instruction files stored as *.fixture.md.
func undot(rel string) string {
	segs := strings.Split(filepath.ToSlash(rel), "/")
	for i, s := range segs {
		if s == "CLAUDE.fixture.md" || s == "AGENTS.fixture.md" {
			segs[i] = strings.TrimSuffix(s, ".fixture.md") + ".md"
		} else if rest, ok := strings.CutPrefix(s, "dot-"); ok && rest != "" {
			segs[i] = "." + rest
		}
	}
	return filepath.FromSlash(path.Join(segs...))
}

func writeFile(name string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		return err
	}
	return os.WriteFile(name, data, 0o600)
}

func readLimited(name string) ([]byte, error) {
	if fi, err := os.Stat(name); err != nil || fi.Size() > maxFileBytes { //nolint:gosec // G703: fixture and result paths below the operator's -root, -out and leg flags
		if err == nil {
			err = fmt.Errorf("%s: larger than %d bytes", name, maxFileBytes)
		}
		return nil, err
	}
	return os.ReadFile(name) //nolint:gosec // G304: files of the fixture corpus and of the scan output.
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// leg is the output of one scan run: the recorded hashes and the files. A
// leg read from a pack has no content for its hashOnlyExt files.
type leg struct {
	name  string
	sums  map[string]string
	files map[string][]byte
}

// loadLeg reads a scan output directory or a pack file and verifies that
// every file listed in SHA256SUMS is present with its recorded hash.
func loadLeg(name, p string) (leg, error) {
	l := leg{name: name, sums: map[string]string{}, files: map[string][]byte{}}
	packed := false
	fi, err := os.Stat(p) //nolint:gosec // G703: a leg path given by the operator of this build tool
	switch {
	case err != nil:
		return l, err
	case fi.IsDir():
		data, err := readLimited(filepath.Join(p, sumsFile))
		if err != nil {
			return l, err
		}
		l.files[sumsFile] = data
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			_, file, _ := strings.Cut(line, "  ")
			if file == "" || !fs.ValidPath(file) {
				continue
			}
			if l.files[file], err = readLimited(filepath.Join(p, filepath.FromSlash(file))); err != nil {
				return l, err
			}
		}
	default:
		if l.files, err = unpack(p); err != nil {
			return l, fmt.Errorf("%s: %w", p, err)
		}
		packed = true
	}
	for _, line := range strings.Split(strings.TrimSpace(string(l.files[sumsFile])), "\n") {
		sum, file, ok := strings.Cut(line, "  ")
		if !ok || !fs.ValidPath(file) {
			return l, fmt.Errorf("%s: %s: malformed line %q", name, sumsFile, truncate(line, 100))
		}
		data, present := l.files[file]
		if !present && packed && strings.HasSuffix(file, hashOnlyExt) {
			// Compared by its recorded hash only (pack).
			l.sums[file] = sum
			continue
		}
		got := sha256.Sum256(data)
		if !present || hex.EncodeToString(got[:]) != sum {
			return l, fmt.Errorf("%s: %s is missing or does not match its recorded hash", name, file)
		}
		l.sums[file] = sum
	}
	return l, nil
}

// compareCommand parses the flags of compare. -across-os and -scopes exclude
// each other: the first compares legs of different operating systems, the
// second the outputs of the listed scopes of legs of one OS.
func compareCommand(args []string, stdout io.Writer) (int, error) {
	f := flag.NewFlagSet("compare", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	acrossOS := f.Bool("across-os", false, "")
	scopeList := f.String("scopes", "", "")
	if err := f.Parse(args); err != nil {
		return 0, err
	}
	scopes := map[string]bool{"repo": true, "user": true, "all": true}
	if *scopeList != "" {
		if *acrossOS {
			return 0, errors.New("compare: -across-os and -scopes exclude each other")
		}
		var err error
		if scopes, err = parseScopes(*scopeList); err != nil {
			return 0, err
		}
	}
	return compare(f.Args(), *acrossOS, scopes, stdout)
}

// compare loads every NAME=PATH leg, prints the hash table of the outputs of
// the given scopes and returns 1 at the first file that is missing in a leg or
// differs between legs. With acrossOS the legs come from different operating
// systems: every file must still be present in every leg, but only
// repository-scope results are compared; user- and all-scope results, whose
// not_assessed rows follow the discovery table of the scanning OS, are marked
// "per OS" and compared between runs on one OS (scan-engine §5.7, §13.2).
func compare(args []string, acrossOS bool, scopes map[string]bool, stdout io.Writer) (int, error) {
	if len(args) < 2 {
		return 0, errors.New("compare needs at least two legs NAME=PATH")
	}
	var legs []leg
	all := map[string]bool{}
	for _, a := range args {
		name, p, ok := strings.Cut(a, "=")
		if !ok || name == "" || p == "" {
			return 0, fmt.Errorf("leg %q is not NAME=PATH", a)
		}
		l, err := loadLeg(name, p)
		if err != nil {
			return 0, err
		}
		for file := range l.sums {
			if scopes[scopeOf(file)] {
				all[file] = true
			}
		}
		legs = append(legs, l)
	}
	files := make([]string, 0, len(all))
	for file := range all {
		files = append(files, file)
	}
	slices.Sort(files)
	if len(files) == 0 {
		return 0, errors.New("compare: no output of the requested scopes in any leg")
	}

	w := kit.NewPrinter(stdout)
	first, other, skipped := "", 0, 0
	w.Printf("%-60s", "file")
	for _, l := range legs {
		w.Printf(" %-64s", l.name)
	}
	w.Printf(" result\n")
	for _, file := range files {
		w.Printf("%-60s", file)
		result := "identical"
		onePerOS := acrossOS && scopeOf(file) != "repo"
		if onePerOS {
			result = "per OS"
		}
		for i, l := range legs {
			sum := cmp.Or(l.sums[file], "absent")
			w.Printf(" %-64s", sum)
			if sum == "absent" || !onePerOS && sum != legs[0].sums[file] {
				result = "DIFFERENT"
				if first == "" {
					first, other = file, i
				}
			}
		}
		if result == "per OS" {
			skipped++
		}
		w.Printf(" %s\n", result)
	}
	if first == "" {
		if skipped > 0 {
			w.Printf("determinism: %d files identical in %d legs; %d user- and all-scope files present in every leg, compared on each OS only\n", len(files)-skipped, len(legs), skipped)
			return 0, w.Err()
		}
		w.Printf("determinism: %d files identical in %d legs\n", len(files), len(legs))
		return 0, w.Err()
	}
	if other == 0 {
		other = 1
	}
	w.Printf("determinism: first difference: %s (fixture %s) between %s and %s\n", first,
		strings.TrimSuffix(first, path.Ext(first)), legs[0].name, legs[other].name)
	_, have0 := legs[0].files[first]
	_, haveOther := legs[other].files[first]
	if !have0 || !haveOther {
		w.Printf("determinism: %s is compared by hash only (a pack carries no %s content); scan the fixture on both systems to see the difference\n", first, hashOnlyExt)
		return kit.ExitViolation, w.Err()
	}
	w.Printf("%s", unifiedDiff(legs[0].name+"/"+first, legs[other].name+"/"+first, legs[0].files[first], legs[other].files[first]))
	return kit.ExitViolation, w.Err()
}

// pack writes the base64 of a gzip tar of SHA256SUMS and the files it lists,
// except the hashOnlyExt files whose hashes SHA256SUMS records, as GitHub step
// outputs pack_1 to pack_<packChunks>, at most chunkBytes each: the outputs of
// a job hold at most 1 MiB in UTF-16, and one environment variable of the
// comparing job at most 128 KiB on Linux. The comparing job concatenates them.
func pack(dir string, stdout io.Writer) error {
	l, err := loadLeg(dir, dir)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := base64.NewEncoder(base64.StdEncoding, &buf)
	zw := gzip.NewWriter(enc)
	tw := tar.NewWriter(zw)
	names := append([]string{sumsFile}, slices.Sorted(maps.Keys(l.sums))...)
	names = slices.DeleteFunc(names, func(n string) bool { return strings.HasSuffix(n, hashOnlyExt) })
	for _, name := range names {
		data := l.files[name]
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))}); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	if err := errors.Join(tw.Close(), zw.Close(), enc.Close()); err != nil {
		return err
	}
	encoded := buf.String()
	if len(encoded) > packChunks*chunkBytes {
		return fmt.Errorf("the pack has %d bytes, more than %d job outputs of %d bytes hold", len(encoded), packChunks, chunkBytes)
	}
	w := kit.NewPrinter(stdout)
	for i := range packChunks {
		w.Printf("pack_%d=%s\n", i+1, encoded[min(i*chunkBytes, len(encoded)):min((i+1)*chunkBytes, len(encoded))])
	}
	return w.Err()
}

// eol reads the output of `git ls-files --eol` ("i/<eol> w/<eol> attr/...\t<path>")
// and returns 1 when the working tree of a file has other line endings than its
// index entry: a checkout that converted (or lost) a fixture scans other bytes.
// An empty or malformed listing cannot run.
func eol(stdin io.Reader, stdout io.Writer) (int, error) {
	data, err := io.ReadAll(io.LimitReader(stdin, maxPackBytes))
	if err != nil {
		return 0, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if lines[0] == "" {
		return 0, errors.New("eol: empty listing")
	}
	w, changed := kit.NewPrinter(stdout), 0
	for _, line := range lines {
		meta, file, ok := strings.Cut(line, "\t")
		f := strings.Fields(meta)
		if !ok || file == "" || len(f) < 2 || !strings.HasPrefix(f[0], "i/") || !strings.HasPrefix(f[1], "w/") {
			return 0, fmt.Errorf("eol: malformed line %q", truncate(line, 100))
		}
		if f[0][2:] != f[1][2:] {
			changed++
			w.Printf("%s %s %s\n", f[0], f[1], file)
		}
	}
	if changed > 0 {
		w.Printf("determinism: %d of %d files have other line endings in the working tree than in the index\n", changed, len(lines))
		return kit.ExitViolation, w.Err()
	}
	w.Printf("determinism: %d files keep the line endings of the index\n", len(lines))
	return 0, w.Err()
}

// unpack reads a pack file into memory: at most the characters that pack
// writes (packChunks*chunkBytes), and at most maxPackBytes decompressed.
func unpack(p string) (_ map[string][]byte, err error) {
	f, err := os.Open(p) //nolint:gosec // G304: the pack file named by the CI job.
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	raw, err := io.ReadAll(io.LimitReader(f, packChunks*chunkBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > packChunks*chunkBytes {
		return nil, fmt.Errorf("the pack file is larger than %d bytes", packChunks*chunkBytes)
	}
	zr, err := gzip.NewReader(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(bytes.TrimSpace(raw))))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(io.LimitReader(zr, maxPackBytes))
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if !fs.ValidPath(h.Name) || h.Size > maxFileBytes {
			return nil, errors.New("pack entry with an invalid name or too large")
		}
		if files[h.Name], err = io.ReadAll(tr); err != nil {
			return nil, err
		}
	}
	return files, nil
}
