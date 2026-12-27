// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// FixLabel is the pull-request label that waives the cooling-off period for
// an update that fixes a vulnerability (sdl.md §4, "update cool-down").
const FixLabel = "vulnerability-fix"

// CoolingOffPeriod is the minimum age of a module version (sdl.md §4).
const CoolingOffPeriod = 7 * 24 * time.Hour

var errNoRootImporter = errors.New("pnpm-lock.yaml has no importer \".\"")

// exactVersion matches one semantic version, not a range.
var exactVersion = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// Module is one requirement of a go.mod file.
type Module struct{ Path, Version string }

// Info is the answer of the module proxy for one version (the body of
// <proxy>/<module>/@v/<version>.info, or "go list -m -json").
type Info struct {
	Version string
	Time    time.Time
}

// Lookup returns the proxy information of one module version.
type Lookup func(ctx context.Context, module Module) (Info, error)

// Finding is a refused module version; a waived one does not fail the check.
type Finding struct {
	Module Module
	Reason string
	Waived bool
}

// Replace is one replace directive; New.Version is empty when the target is
// a directory, and Old.Version is empty when every version is replaced.
type Replace struct{ Old, New Module }

// GoMod is what the checks read from a go.mod file.
type GoMod struct {
	Require []Module
	Replace []Replace
}

// goModVerbs are the directives of the go.mod reference; any other is refused.
func goModVerbs() []string {
	return []string{"module", "go", "toolchain", "godebug", "require", "exclude", "replace", "retract", "tool", "ignore"}
}

// ParseGoModFile reads the require and replace directives of a go.mod file.
// Like the Go lexer it reads "(" and ")" as tokens of their own, so that
// "require(" opens a block. An unknown directive, a one-line block or an
// unterminated block is an error, never skipped.
func ParseGoModFile(content []byte) (GoMod, error) {
	var (
		mod   GoMod
		block string
	)

	spacer := strings.NewReplacer("(", " ( ", ")", " ) ")

	for number, line := range strings.Split(string(content), "\n") {
		fields := strings.Fields(spacer.Replace(strings.SplitN(line, "//", 2)[0]))
		verb := block

		switch {
		case len(fields) == 0:
			continue
		case block != "" && fields[0] == ")" && len(fields) == 1:
			block = ""

			continue
		case block != "":
		case !slices.Contains(goModVerbs(), fields[0]):
			return GoMod{}, fmt.Errorf("go.mod line %d: unknown directive", number+1)
		case len(fields) == 2 && fields[1] == "(":
			block = fields[0]

			continue
		default:
			verb, fields = fields[0], fields[1:]
		}

		if slices.Contains(fields, "(") || slices.Contains(fields, ")") {
			return GoMod{}, fmt.Errorf("go.mod line %d: a parenthesis outside the form \"verb (\" ... \")\"", number+1)
		}

		var err error

		switch verb {
		case "require":
			if len(fields) != 2 || strings.HasPrefix(fields[0], "-") {
				err = errors.New("a requirement is a module path and a version")
			} else {
				mod.Require = append(mod.Require, Module{Path: strings.Trim(fields[0], `"`), Version: fields[1]})
			}
		case "replace":
			var replace Replace
			if replace, err = parseReplace(fields); err == nil {
				mod.Replace = append(mod.Replace, replace)
			}
		}

		if err != nil {
			return GoMod{}, fmt.Errorf("go.mod line %d: %w", number+1, err)
		}
	}

	if block != "" {
		return GoMod{}, fmt.Errorf("go.mod: the block %q is not closed", block)
	}

	sortModules(mod.Require)

	return mod, nil
}

// parseReplace reads "old [version] => new [version]"; a target without a
// version must be a directory, and a directory has no version.
func parseReplace(fields []string) (Replace, error) {
	arrow := slices.Index(fields, "=>")
	if arrow < 1 || arrow > 2 || len(fields) < arrow+2 || len(fields) > arrow+3 {
		return Replace{}, errors.New("a replacement is \"module [version] => target [version]\"")
	}

	replace := Replace{Old: Module{Path: strings.Trim(fields[0], `"`)}, New: Module{Path: strings.Trim(fields[arrow+1], `"`)}}
	if arrow == 2 {
		replace.Old.Version = fields[1]
	}

	if len(fields) == arrow+3 {
		replace.New.Version = fields[arrow+2]
	}

	if isDirectory(replace.New.Path) == (replace.New.Version != "") {
		return Replace{}, errors.New("a replacement module needs a version, a replacement directory has none")
	}

	return replace, nil
}

func isDirectory(path string) bool {
	return path == "." || path == ".." || strings.HasPrefix(path, "./") || strings.HasPrefix(path, "../") || strings.HasPrefix(path, "/")
}

// Built returns, sorted, the module versions that the build downloads: each
// requirement that no replace directive matches, and the target of every
// versioned replace directive (also of one that matches nothing, to stay on
// the safe side). A directory target is code of the repository and is not
// listed.
func (m GoMod) Built() []Module {
	var list []Module

	for _, required := range m.Require {
		replaced := slices.ContainsFunc(m.Replace, func(r Replace) bool {
			return r.Old.Path == required.Path && (r.Old.Version == "" || r.Old.Version == required.Version)
		})

		if !replaced {
			list = append(list, required)
		}
	}

	for _, r := range m.Replace {
		if r.New.Version != "" && !slices.Contains(list, r.New) {
			list = append(list, r.New)
		}
	}

	sortModules(list)

	return list
}

func sortModules(list []Module) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Path != list[j].Path {
			return list[i].Path < list[j].Path
		}

		return list[i].Version < list[j].Version
	})
}

// CoolingOff returns the module versions of head that base does not have and
// that were published less than CoolingOffPeriod before now. A version whose
// publication time cannot be read is refused, and the label FixLabel does not
// waive that refusal.
func CoolingOff(ctx context.Context, base, head []Module, lookup Lookup, now time.Time, labels []string) []Finding {
	waive := slices.Contains(labels, FixLabel)

	var findings []Finding

	for _, module := range head {
		if slices.Contains(base, module) {
			continue
		}

		info, err := lookup(ctx, module)
		if err != nil || info.Version != module.Version || info.Time.IsZero() {
			findings = append(findings, Finding{Module: module, Reason: "publication time unknown (the proxy answer is missing or does not match)"})

			continue
		}

		if age := now.Sub(info.Time); age < CoolingOffPeriod {
			findings = append(findings, Finding{
				Module: module,
				Reason: fmt.Sprintf("published %s, %d days ago; the cooling-off period is 7 days", info.Time.UTC().Format(time.RFC3339), int(age/(24*time.Hour))),
				Waived: waive,
			})
		}
	}

	return findings
}

// npmRegistry is the registry that the pnpm lock files resolve from.
const npmRegistry = "https://registry.npmjs.org/"

// maxPackument bounds one registry answer; a larger one is refused.
const maxPackument = 64 << 20

// NpmRegistry is the Lookup of the npm cooling-off period: the publication
// time of a version from the "time" map of the package's registry document.
func NpmRegistry(ctx context.Context, module Module) (Info, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, npmRegistry+url.PathEscape(module.Path), nil)
	if err != nil {
		return Info{}, fmt.Errorf("registry request: %w", err)
	}

	request.Header.Set("Accept", "application/json")

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return Info{}, fmt.Errorf("registry: %w", err)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxPackument+1))
	err = errors.Join(err, response.Body.Close())

	switch {
	case err != nil:
		return Info{}, fmt.Errorf("registry: %w", err)
	case response.StatusCode != http.StatusOK:
		return Info{}, fmt.Errorf("registry: status %d", response.StatusCode)
	case len(body) > maxPackument:
		return Info{}, errors.New("registry: answer larger than 64 MiB")
	}

	return ParsePackument(body, module.Version)
}

// ParsePackument returns the publication time of version from a registry
// document; a missing or unreadable time is an error.
func ParsePackument(body []byte, version string) (Info, error) {
	var document struct {
		Time map[string]string `json:"time"`
	}

	if err := json.Unmarshal(body, &document); err != nil {
		return Info{}, fmt.Errorf("parse registry answer: %w", err)
	}

	published, err := time.Parse(time.RFC3339, document.Time[version])
	if err != nil {
		return Info{}, errors.New("the registry answer has no publication time for the version")
	}

	return Info{Version: version, Time: published}, nil
}

// topLevelKey matches a line of a pnpm lock file with a plain, unquoted key.
var topLevelKey = regexp.MustCompile(`^[A-Za-z]+:( |$)`)

// lockLine splits a trimmed "key: value" or "key:" line and drops quotes;
// every other line gives ok == false.
func lockLine(line string) (key, value string, ok bool) {
	key, ok = strings.CutSuffix(line, ":")
	if !ok {
		key, value, ok = strings.Cut(line, ": ")
	}

	return strings.Trim(key, `'"`), strings.Trim(value, `'"`), ok
}

// checkLayout refuses a pnpm lock file whose sections importers, packages and
// snapshots are not in the block layout that pnpm writes: two spaces per
// level, and "{}" as the only flow map where the checks read a level. YAML in
// another form would be read as an absent entry. What a package entry holds
// (level 4 and deeper) is not read, and not checked.
func checkLayout(lock []byte) error {
	var (
		top, section string
		previous     int
	)

	for number, raw := range strings.Split(string(lock), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if raw == "---" {
			top, previous = "", 0

			continue
		}

		key, value, ok := lockLine(line)
		empty := value == "" || value == "{}"
		indent := len(raw) - len(strings.TrimLeft(raw, " "))

		if indent == 0 {
			top, section = key, ""
			ok = ok && topLevelKey.MatchString(line)
		}

		read := top == "importers" || top == "packages" || top == "snapshots"

		switch {
		case indent == 0:
			ok = ok && (empty || !read)
		case !read || top == "packages" && indent >= 4 && previous >= 2:
			ok = true
		case indent%2 != 0 || indent > previous+2:
			ok = false
		case strings.HasPrefix(line, "- "):
			ok = indent >= 6
		case key == "<<" || strings.Contains(key, `\`):
			ok = false
		case indent == 2:
			ok = ok && empty
		case indent == 4:
			section = key
			ok = ok && (empty || !slices.Contains(lockSections(), key))
		case indent == 6 && top == "importers" && slices.Contains(lockSections(), section):
			ok = ok && value == ""
		}

		if !ok {
			return fmt.Errorf("pnpm-lock.yaml line %d: not in the block layout that pnpm writes", number+1)
		}

		previous = indent
	}

	return nil
}

// LockPackages returns, sorted, the name@version keys of the "packages"
// sections of every document of a pnpm lock file. A lock file without such a
// section or in another layout (checkLayout), or a key that is not
// name@version, is an error.
func LockPackages(lock []byte) ([]Module, error) {
	if err := checkLayout(lock); err != nil {
		return nil, err
	}

	var (
		list  []Module
		top   string
		found bool
	)

	for number, raw := range strings.Split(string(lock), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		switch indent := len(raw) - len(strings.TrimLeft(raw, " ")); {
		case indent == 0:
			top, _, _ = strings.Cut(line, ":")
			found = found || top == "packages"
		case indent == 2 && top == "packages":
			key, _, _ := lockLine(line)

			at := strings.LastIndex(key, "@")
			if at <= 0 || at == len(key)-1 {
				return nil, fmt.Errorf("pnpm-lock.yaml line %d: a package key is name@version", number+1)
			}

			list = append(list, Module{Path: key[:at], Version: key[at+1:]})
		}
	}

	if !found {
		return nil, errors.New("pnpm-lock.yaml has no packages section")
	}

	sortModules(list)

	return list, nil
}

// pnpmSettings is the pnpm settings file of the Azure DevOps extension: the
// required key -> value pairs that refuse install scripts and versions younger
// than the cooling-off period (10080 minutes), and the keys of a build
// allow-list, which must be absent (the build allow-lists nothing).
func pnpmSettings() (file string, required [][2]string, forbidden []string) {
	return "integrations/azure-devops/pnpm-workspace.yaml",
		[][2]string{{"ignoreScripts", "true"}, {"minimumReleaseAge", "10080"}},
		[]string{"onlyBuiltDependencies", "onlyBuiltDependenciesFile", "allowBuilds", "dangerouslyAllowAllBuilds"}
}

// settingValues returns every value of every top-level "key: value" line of a
// YAML settings file, in file order. Comments are dropped.
func settingValues(content []byte) map[string][]string {
	values := make(map[string][]string)

	for _, line := range strings.Split(string(content), "\n") {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "-") {
			continue
		}

		line, _, _ = strings.Cut(line, " #")

		if trimmed := strings.TrimSpace(line); trimmed == "" || trimmed[0] == '#' {
			continue
		}

		key, value, _ := strings.Cut(line, ":")
		key = strings.Trim(strings.TrimSpace(key), `'"`)
		values[key] = append(values[key], strings.Trim(strings.TrimSpace(value), `'"`))
	}

	return values
}

// MissingSettings returns, sorted, the problems of the pnpm settings: a
// required key that is absent or set to any other value anywhere in its file,
// and a build allow-list. A file that cannot be read misses all of its
// required keys.
func MissingSettings(read func(name string) ([]byte, error)) []string {
	var problems []string

	file, required, forbidden := pnpmSettings()
	content, err := read(file)
	values := settingValues(content)

	for _, setting := range required {
		if got := values[setting[0]]; err != nil || len(got) == 0 || slices.ContainsFunc(got, func(v string) bool { return v != setting[1] }) {
			problems = append(problems, fmt.Sprintf("%s: %q must be set to %q, and only to it", file, setting[0], setting[1]))
		}
	}

	for _, key := range forbidden {
		if _, ok := values[key]; ok {
			problems = append(problems, fmt.Sprintf("%s: %q allows install scripts; the build allow-lists nothing", file, key))
		}
	}

	sort.Strings(problems)

	return problems
}

// goProxy is the module proxy of the Makefile; GoList never falls back to the
// origin repository ("direct").
const goProxy = "https://proxy.golang.org"

// GoList is the Lookup of the command: "go list -m -json <path>@<version>"
// through the module proxy, whatever GOPROXY, GONOPROXY or GOPRIVATE the
// environment sets.
//
// Known limit: the time that the proxy answers is the commit time of the
// version, which the author of the module controls, not the time at which the
// proxy first saw it. A version tagged today on a backdated commit passes the
// cooling-off period; the review of the dependency change has to catch it.
func GoList(ctx context.Context, module Module) (Info, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	cmd, err := goListCommand(ctx, module)
	if err != nil {
		return Info{}, err
	}

	out, err := cmd.Output()
	if err != nil {
		return Info{}, fmt.Errorf("go list: %w", err)
	}

	return parseGoList(out)
}

// goListCommand returns the command of GoList; the last value of a key in
// Env is the one that the child process sees.
func goListCommand(ctx context.Context, module Module) (*exec.Cmd, error) {
	if strings.HasPrefix(module.Path, "-") || strings.HasPrefix(module.Version, "-") {
		return nil, errors.New("go list: a module path or version starts with \"-\"")
	}

	cmd := exec.CommandContext(ctx, "go", "list", "-m", "-json", "--", module.Path+"@"+module.Version)
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY="+goProxy, "GONOPROXY=", "GOPRIVATE=")

	return cmd, nil
}

// parseGoList reads the version and time of a "go list -m -json" answer; an
// answer without both is an error.
func parseGoList(out []byte) (Info, error) {
	var info Info
	if err := json.Unmarshal(out, &info); err != nil {
		return Info{}, fmt.Errorf("parse go list output: %w", err)
	}

	if info.Version == "" || info.Time.IsZero() {
		return Info{}, errors.New("go list: the answer has no version or no time")
	}

	return info, nil
}

// DriftGo returns the module versions that go.mod builds with (requirements
// after replace directives) and that go.sum lacks a checksum for: of the
// module's go.mod or of the module's content (the "h1:" line without
// "/go.mod"), and the versions that go.sum has two different checksums for.
// Only "h1:" checksums count. A line that is not "module version hash" is an
// error, as it is for the go command. Checksums that no build needs are not
// reported: only "go mod tidy" can tell.
func DriftGo(goMod, goSum []byte) ([]string, error) {
	mod, err := ParseGoModFile(goMod)
	if err != nil {
		return nil, err
	}

	var problems []string

	sums := make(map[string]string)

	for number, line := range strings.Split(string(goSum), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		if len(fields) != 3 {
			return nil, fmt.Errorf("go.sum line %d: a checksum line is \"module version hash\"", number+1)
		}

		if !strings.HasPrefix(fields[2], "h1:") {
			continue
		}

		id := fields[0] + " " + fields[1]
		if known := sums[id]; known != "" && known != fields[2] {
			problems = append(problems, fmt.Sprintf("%q: go.sum has two different checksums", fields[0]+"@"+fields[1]))
		}

		sums[id] = fields[2]
	}

	for _, module := range mod.Built() {
		var missing []string

		if sums[module.Path+" "+module.Version+"/go.mod"] == "" {
			missing = append(missing, "its go.mod")
		}

		if sums[module.Path+" "+module.Version] == "" {
			missing = append(missing, "its content")
		}

		if len(missing) > 0 {
			problems = append(problems, fmt.Sprintf("%q: go.sum has no checksum of %s", module.Path+"@"+module.Version, strings.Join(missing, " and ")))
		}
	}

	return problems, nil
}

// lockSections are the dependency sections of package.json and the lock file.
func lockSections() []string {
	return []string{"dependencies", "devDependencies", "optionalDependencies"}
}

// DriftPnpm compares the specifiers of package.json with those recorded for
// the root importer of the last document of pnpm-lock.yaml. The runtime of
// devEngines that pnpm downloads is recorded as a dev dependency. When the
// specifiers match, it checks what the lock file resolves (resolutionDrift).
func DriftPnpm(manifest, lock []byte) ([]string, error) {
	var pkg struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
		DevEngines           struct {
			Runtime struct{ Name, Version, OnFail string } `json:"runtime"`
		} `json:"devEngines"`
	}

	if err := json.Unmarshal(manifest, &pkg); err != nil {
		return nil, fmt.Errorf("parse package.json: %w", err)
	}

	want := map[string]map[string]string{
		"dependencies": pkg.Dependencies, "devDependencies": pkg.DevDependencies, "optionalDependencies": pkg.OptionalDependencies,
	}

	if runtime := pkg.DevEngines.Runtime; runtime.Name != "" && runtime.OnFail == "download" {
		if want["devDependencies"] == nil {
			want["devDependencies"] = map[string]string{}
		}

		want["devDependencies"][runtime.Name] = "runtime:" + runtime.Version
	}

	parsed, err := parseLock(lock)
	if err != nil {
		return nil, err
	}

	have := parsed.importer

	type problem struct{ name, text string }

	var problems []problem

	for _, section := range lockSections() {
		names := make(map[string]bool)
		for name := range want[section] {
			names[name] = true
		}

		for name := range have[section] {
			names[name] = true
		}

		for name := range names {
			if asked, recorded := want[section][name], have[section][name].specifier; asked != recorded {
				problems = append(problems, problem{name, fmt.Sprintf("%s %q: the manifest asks for %q, the lock file has %q", section, name, asked, recorded)})
			}
		}
	}

	sort.Slice(problems, func(i, j int) bool {
		if problems[i].name != problems[j].name {
			return problems[i].name < problems[j].name
		}

		return problems[i].text < problems[j].text
	})

	texts := make([]string, 0, len(problems))
	for _, p := range problems {
		texts = append(texts, p.text)
	}

	if len(texts) == 0 {
		texts = resolutionDrift(parsed)
	}

	return texts, nil
}

// resolutionDrift returns, sorted, where a lock file does not hold together:
// an exact specifier that resolves to another version, a resolved version
// without a snapshot, a snapshot without a package entry, and an importer
// other than the root, which no manifest is compared with. A version range is
// not evaluated.
func resolutionDrift(lock lockFile) []string {
	var problems []string

	for _, name := range lock.others {
		problems = append(problems, fmt.Sprintf("the importer %q is not compared with a manifest", name))
	}

	needed := make(map[string]bool)

	for section, entries := range lock.importer {
		for name, entry := range entries {
			needed[snapshotID(name, entry.version)] = true

			resolved, _, _ := strings.Cut(entry.version, "(")
			if exactSpecifier(entry.specifier) && strings.TrimPrefix(entry.specifier, "npm:") != resolved {
				problems = append(problems, fmt.Sprintf("%s %q: the manifest asks for %q, the lock file resolves %q", section, name, entry.specifier, entry.version))
			}
		}
	}

	for id, dependencies := range lock.snapshots {
		for _, dependency := range dependencies {
			needed[dependency] = true
		}

		if plain, _, _ := strings.Cut(id, "("); !lock.packages[plain] {
			problems = append(problems, fmt.Sprintf("the package %q is missing", plain))
		}
	}

	for id := range needed {
		if _, ok := lock.snapshots[id]; !ok {
			problems = append(problems, fmt.Sprintf("the snapshot %q is missing", id))
		}
	}

	sort.Strings(problems)

	return slices.Compact(problems)
}

// exactSpecifier tells whether a specifier names one version: "1.2.3",
// "runtime:1.2.3" or "npm:<package>@1.2.3".
func exactSpecifier(specifier string) bool {
	version := strings.TrimPrefix(specifier, "runtime:")
	if alias, ok := strings.CutPrefix(specifier, "npm:"); ok {
		version = alias[strings.LastIndex(alias, "@")+1:]
	}

	return exactVersion.MatchString(version)
}

type lockEntry struct{ specifier, version string }

// lockFile is what the checks read from a pnpm lock file: section ->
// package -> entry of the importer ".", the names of the other importers, the
// keys of "packages", and snapshot -> the snapshots of its dependencies.
type lockFile struct {
	importer  map[string]map[string]lockEntry
	others    []string
	packages  map[string]bool
	snapshots map[string][]string
}

// parseLock reads the last YAML document of a pnpm lock file. It reads only
// the block layout that pnpm writes, refuses any other (checkLayout), and
// fails when the importer "." is missing.
func parseLock(lock []byte) (lockFile, error) {
	if err := checkLayout(lock); err != nil {
		return lockFile{}, err
	}

	text := string(lock)
	if i := strings.LastIndex(text, "\n---\n"); i >= 0 {
		text = text[i+len("\n---\n"):]
	}

	parsed := lockFile{importer: make(map[string]map[string]lockEntry), packages: make(map[string]bool), snapshots: make(map[string][]string)}
	found := false

	var top, second, section, name string

	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, value, _ := lockLine(line)
		inRoot := top == "importers" && second == "."
		inSection := slices.Contains(lockSections(), section)

		switch indent := len(raw) - len(strings.TrimLeft(raw, " ")); {
		case indent == 0:
			top, second = key, ""
		case indent == 2:
			second, section = key, ""
			found = found || top == "importers" && key == "."

			switch {
			case top == "importers" && key != ".":
				parsed.others = append(parsed.others, key)
			case top == "packages":
				parsed.packages[key] = true
			case top == "snapshots":
				parsed.snapshots[key] = nil
			}
		case indent == 4:
			section = key
		case indent == 6 && top == "snapshots" && inSection:
			parsed.snapshots[second] = append(parsed.snapshots[second], snapshotID(key, value))
		case indent == 6:
			name = key
		case indent == 8 && inRoot && inSection:
			if parsed.importer[section] == nil {
				parsed.importer[section] = make(map[string]lockEntry)
			}

			entry := parsed.importer[section][name]
			switch key {
			case "specifier":
				entry.specifier = value
			case "version":
				entry.version = value
			}

			parsed.importer[section][name] = entry
		}
	}

	if !found {
		return lockFile{}, errNoRootImporter
	}

	return parsed, nil
}

// installHooks are the scripts that npm or pnpm runs on an install; the
// prepare group also runs when the package is installed from git.
func installHooks() []string {
	return []string{"install", "postinstall", "preinstall", "prepublish", "preprepare", "prepare", "postprepare", "pnpm:devPreinstall"}
}

// InstallScripts returns, sorted, the install lifecycle scripts that a
// package.json declares, and the pnpm build allow-lists in it ("pnpm.<key>").
// The repository's own packages must have none.
func InstallScripts(manifest []byte) ([]string, error) {
	var pkg struct {
		Scripts map[string]string          `json:"scripts"`
		Pnpm    map[string]json.RawMessage `json:"pnpm"`
	}

	if err := json.Unmarshal(manifest, &pkg); err != nil {
		return nil, fmt.Errorf("parse package.json: %w", err)
	}

	var found []string

	for _, name := range installHooks() {
		if _, ok := pkg.Scripts[name]; ok {
			found = append(found, name)
		}
	}

	for _, key := range []string{"onlyBuiltDependencies", "onlyBuiltDependenciesFile", "allowBuilds", "dangerouslyAllowAllBuilds"} {
		if _, ok := pkg.Pnpm[key]; ok {
			found = append(found, "pnpm."+key)
		}
	}

	sort.Strings(found)

	return found, nil
}
