// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// designTable is the documented first version of the table
// (guard-classification §6.7).
const designTable = "../../docs/examples/classification/classify-table.yaml"

func builtinTable(tb testing.TB) *Table {
	tb.Helper()
	tab, err := Builtin()
	if err != nil {
		tb.Fatalf("Builtin: %v", err)
	}
	return tab
}

// first returns the table's verdict for the first segment of command.
func first(t *testing.T, tab *Table, command string) EntryMatch {
	t.Helper()
	ms, err := tab.MatchCommand(command)
	if err != nil || len(ms) == 0 {
		t.Fatalf("MatchCommand(%q) = %d segments, error %v", command, len(ms), err)
	}
	return ms[0]
}

// TestTableFileEqualsTheDesignExample: the embedded file is the documented example, byte for byte.
func TestTableFileEqualsTheDesignExample(t *testing.T) {
	t.Parallel()
	want, err := os.ReadFile(filepath.FromSlash(designTable))
	if err != nil {
		t.Fatalf("read the design example: %v", err)
	}
	got, err := os.ReadFile("table.yaml")
	if err != nil {
		t.Fatalf("read table.yaml: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("pkg/classify/table.yaml differs from %s", designTable)
	}
}

// TestBuiltinLoadsOnce: the embedded table loads, and later calls return the
// same table without parsing or allocating.
func TestBuiltinLoadsOnce(t *testing.T) { // not parallel: testing.AllocsPerRun
	tab := builtinTable(t)
	if tab.Schema != TableSchema || tab.Version != 1 {
		t.Fatalf("schema, version = %q, %d", tab.Schema, tab.Version)
	}
	if len(tab.Programs) < 150 || len(tab.Wrappers) != 15 || len(tab.APIDestinations) != 30 || len(tab.ReadPrograms.Programs) < 100 {
		t.Fatalf("members: %d programs, %d wrappers, %d destinations, %d read programs",
			len(tab.Programs), len(tab.Wrappers), len(tab.APIDestinations), len(tab.ReadPrograms.Programs))
	}
	if again := builtinTable(t); again != tab {
		t.Fatal("Builtin returned a second table")
	}
	if n := testing.AllocsPerRun(100, func() { _, _ = Builtin() }); n != 0 {
		t.Fatalf("a later Builtin call allocates %v times; it must parse nothing", n)
	}
}

const tableHead = "schema: secruna.classify-table/v1\nversion: 1\n"

// TestLoadTableFailsClosed: a table that is not exactly a v1 table is an
// error and no table, never a table with the unreadable part left out.
func TestLoadTableFailsClosed(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"empty":                 "",
		"wrong schema":          "schema: secruna.classify-table/v2\nversion: 1\n",
		"no version":            "schema: secruna.classify-table/v1\n",
		"unknown member":        tableHead + "surprise: [a]\n",
		"unknown entry member":  tableHead + "programs:\n  - {program: x, entries: [{id: x.a, sub: [], class: read, klass: read}]}\n",
		"unknown when kind":     tableHead + "programs:\n  - {program: x, entries: [{id: x.a, sub: [], when: {some_option: [-a]}, class: read}]}\n",
		"unknown class":         tableHead + "programs:\n  - {program: x, entries: [{id: x.a, sub: [], class: harmless}]}\n",
		"missing class":         tableHead + "programs:\n  - {program: x, entries: [{id: x.a, sub: []}]}\n",
		"missing id":            tableHead + "programs:\n  - {program: x, entries: [{sub: [], class: read}]}\n",
		"duplicate id":          tableHead + "programs:\n  - {program: x, entries: [{id: x.a, sub: [], class: read}, {id: x.a, sub: [], class: local}]}\n",
		"duplicate program":     tableHead + "programs:\n  - {program: x}\n  - {program: x}\n",
		"unknown default":       tableHead + "programs:\n  - {program: x, default: fine}\n",
		"alias of nothing":      tableHead + "programs:\n  - {program: y, alias_of: x}\n",
		"alias of an alias":     tableHead + "programs:\n  - {program: x}\n  - {program: y, alias_of: x}\n  - {program: z, alias_of: y}\n",
		"alias with entries":    tableHead + "programs:\n  - {program: x}\n  - {program: y, alias_of: x, entries: []}\n",
		"wrong type":            tableHead + "deploy_words: deploy\n",
		"duplicate key":         tableHead + "version: 1\n",
		"duplicate flow key":    tableHead + "programs:\n  - {program: x, program: y}\n",
		"tab indentation":       tableHead + "shells:\n\tprograms: [sh]\n",
		"unclosed flow":         tableHead + "deploy_words: [a, b\n",
		"text after flow":       tableHead + "deploy_words: [a] b\n",
		"anchor":                tableHead + "deploy_words: &a [a]\n",
		"alias node":            tableHead + "deploy_words: *a\n",
		"block scalar":          tableHead + "deploy_words: |\n  a\n",
		"single quotes":         tableHead + "deploy_words: ['a']\n",
		"unknown escape":        tableHead + "deploy_words: [\"\\x41\"]\n",
		"second document":       tableHead + "---\nversion: 1\n",
		"stray indentation":     tableHead + "deploy_words: [a]\n    more: [b]\n",
		"sequence at top level": "- a\n- b\n",
		"invalid UTF-8":         tableHead + "deploy_words: [\"\xff\"]\n",
		"deep nesting":          tableHead + "deploy_words: " + strings.Repeat("[", 64) + strings.Repeat("]", 64) + "\n",
		"too large":             tableHead + "# " + strings.Repeat("x", 1<<20) + "\n",
	}
	for name, in := range cases {
		tab, err := LoadTable([]byte(in))
		if err == nil || tab != nil {
			t.Errorf("%s: LoadTable = %v, %v; want no table and an error", name, tab, err)
		}
		if err != nil && strings.Contains(in, "surprise") && strings.Contains(err.Error(), "surprise") {
			t.Errorf("%s: the error echoes the input: %v", name, err)
		}
	}
	if _, err := LoadTable([]byte(tableHead + "deploy_words: [a]  # a comment\n")); err != nil {
		t.Errorf("a minimal table: %v", err)
	}
}

// TestMatchEntrySelection covers the option forms, global options, cwd_option,
// alias_of, default and the sub-command patterns on the built-in table.
func TestMatchEntrySelection(t *testing.T) {
	t.Parallel()
	tab := builtinTable(t)
	cases := []struct {
		cmd   string
		want  EntryMatch
		point string
	}{
		{"git -C /work/repo push", EntryMatch{Program: "git", Subcommand: "push", Rule: "git.push", Class: ClassPublish, Tags: []string{"network"}, Cwd: "/work/repo"}, "D5: global option before the sub-command, cwd_option"},
		{"git log --output=x.txt", EntryMatch{Program: "git", Subcommand: "log", Rule: "git.read", Class: ClassLocal, Writes: []string{"x.txt"}}, "D3: --opt=value write option"},
		{"git log --output x.txt", EntryMatch{Program: "git", Subcommand: "log", Rule: "git.read", Class: ClassLocal, Writes: []string{"x.txt"}}, "separate option value"},
		{"git log -ox.txt", EntryMatch{Program: "git", Subcommand: "log", Rule: "git.read", Class: ClassLocal, Writes: []string{"x.txt"}}, "-ovalue"},
		{"git log -pox=y.txt", EntryMatch{Program: "git", Subcommand: "log", Rule: "git.read", Class: ClassLocal, Writes: []string{"x=y.txt"}}, "cluster before a write option; equals inside its value"},
		{"git grep -o pattern", EntryMatch{Program: "git", Subcommand: "grep", Rule: "git.read", Class: ClassRead}, "only_sub limits a write option"},
		{"git log --oneline", EntryMatch{Program: "git", Subcommand: "log", Rule: "git.read", Class: ClassRead}, "a|b alternatives"},
		{"git --no-pager -c user.name=x --git-dir=/r/.git diff", EntryMatch{Program: "git", Subcommand: "diff", Rule: "git.read", Class: ClassRead}, "global flag, value and --opt=value"},
		{"git -C/work/repo status", EntryMatch{Program: "git", Subcommand: "status", Rule: "git.read", Class: ClassRead, Cwd: "/work/repo"}, "global -ovalue"},
		{"git config --global --get user.name", EntryMatch{Program: "git", Subcommand: "config", Rule: "git.config-read", Class: ClassRead}, "first matching entry in file order"},
		{"git clean -xfd", EntryMatch{Program: "git", Subcommand: "clean", Rule: "git.clean-force", Class: ClassUnknown, Tags: []string{"destructive"}}, "clustered short flags"},
		{"git clean -ndx", EntryMatch{Program: "git", Subcommand: "clean", Rule: "git.clean-dry", Class: ClassRead}, "cluster without the flag"},
		{"git clean -- -f", EntryMatch{Program: "git", Subcommand: "clean", Rule: "git.clean-dry", Class: ClassRead}, "-- ends options"},
		{"git frobnicate", EntryMatch{Program: "git", Rule: "default:git", Class: ClassUnknown}, "default"},
		{"sudo git push --force", EntryMatch{Program: "git", Subcommand: "push", Rule: "git.push-force", Class: ClassPublish, Tags: []string{"network", "history_rewrite", "destructive"}}, "after unwrapping"},
		{"terraform -chdir=infra plan", EntryMatch{Program: "terraform", Subcommand: "plan", Rule: "terraform.read", Class: ClassRead, Cwd: "infra"}, "cwd_option with ="},
		{"terraform state list", EntryMatch{Program: "terraform", Subcommand: "state list", Rule: "terraform.read", Class: ClassRead}, "alternative of two words"},
		{"terraform plan -out plan.bin", EntryMatch{Program: "terraform", Subcommand: "plan", Rule: "terraform.read", Class: ClassLocal, Writes: []string{"plan.bin"}}, "write option of a read entry"},
		{"tofu apply", EntryMatch{Program: "tofu", Subcommand: "apply", Rule: "terraform.write", Class: ClassPublish, Tags: []string{"network"}}, "alias_of"},
		{"tofu frobnicate", EntryMatch{Program: "tofu", Rule: "default:terraform", Class: ClassUnknown}, "default through alias_of"},
		{"pnpm dlx cowsay", EntryMatch{Program: "pnpm", Subcommand: "dlx", Rule: "pnpm.dlx", Class: ClassUnknown, Tags: []string{"install", "network", "indirection"}}, "extra_entries"},
		{"pnpm exec tsc", EntryMatch{Program: "pnpm", Subcommand: "exec tsc", Rule: "pnpm.local", Class: ClassLocal}, "extra_entries come first"},
		{"pnpm publish", EntryMatch{Program: "pnpm", Subcommand: "publish", Rule: "npm.publish", Class: ClassPublish, Tags: []string{"network"}}, "entries of the alias target"},
		{"npx cowsay hello", EntryMatch{Program: "npx", Subcommand: "cowsay", Rule: "npx.any", Class: ClassUnknown, Tags: []string{"install", "network", "indirection"}}, "* any word"},
		{"aws --profile dev ec2 describe-instances", EntryMatch{Program: "aws", Subcommand: "ec2 describe-instances", Rule: "aws.read", Class: ClassRead, Tags: []string{"network"}}, "* then prefix-*"},
		{"aws s3 ls", EntryMatch{Program: "aws", Subcommand: "s3 ls", Rule: "aws.s3-read", Class: ClassRead, Tags: []string{"network"}}, "two patterns"},
		{"gh -R acme/repo issue create", EntryMatch{Program: "gh", Subcommand: "issue create", Rule: "gh.issue-create", Class: ClassOutbound, Tags: []string{"network"}}, "D5: gh global option"},
		{"kubectl -n prod get secrets", EntryMatch{Program: "kubectl", Subcommand: "get secrets", Rule: "kubectl.secret-read", Class: ClassUnknown, Tags: []string{"credential_access", "network"}}, "global value option"},
		{"docker compose up", EntryMatch{Program: "docker", Subcommand: "compose up", Rule: "docker.run", Class: ClassUnknown, Tags: []string{"indirection"}}, "alternative of two words"},
		{"pip --version", EntryMatch{Program: "pip", Rule: "pip.read", Class: ClassRead}, "an option as alternative"},
		{"claude -p hello --version", EntryMatch{Program: "claude", Rule: "claude.run", Class: ClassUnknown, Tags: []string{"indirection"}}, "an option alternative must come first"},
		{"mkfs.ext4 /dev/disk9", EntryMatch{Program: "mkfs.ext4", Rule: "mkfs.any", Class: ClassUnknown, Tags: []string{"destructive", "privilege"}}, "program pattern through alias_of"},
		{"rm -rf build", EntryMatch{Program: "rm", Rule: "rm.any", Class: ClassLocal, Tags: []string{"destructive"}}, "empty sub"},
		{"openssl frobnicate", EntryMatch{Program: "openssl", Class: ClassUnknown}, "no entry and no default"},
		{"frobnicate --read-only", EntryMatch{Program: "frobnicate", Class: ClassUnknown}, "program without entries"},
	}
	for _, c := range cases {
		if got := first(t, tab, c.cmd); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s (%s):\n got %+v\nwant %+v", c.cmd, c.point, got, c.want)
		}
	}
}

// TestMatchEntryWhenConditions has one command per kind of when condition of
// the table (guard-classification §6.7), and a neighbouring command that
// must not select the same entry.
func TestMatchEntryWhenConditions(t *testing.T) {
	t.Parallel()
	tab := builtinTable(t)
	cases := []struct {
		kind, cmd, want  string
		other, otherWant string
	}{
		{"any_option", "git reset --hard HEAD~1", "git.reset-hard", "git reset HEAD~1", "git.local"},
		{"only_options", "git branch -a --sort=-committerdate", "git.branch-list", "git branch feature", "git.branch"},
		{"no_option", "hdiutil attach image.dmg", "hdiutil.attach", "hdiutil attach -nobrowse image.dmg", "hdiutil.other"},
		{"any_option_prefix", "git gc --prune=now", "git.gc-prune", "git gc", "git.local"},
		{"any_option_cluster_has", "tar -czf out.tgz src", "tar.create", "tar -tf out.tgz", "tar.list"},
		{"any_option_cluster_has (first word)", "tar xzf in.tgz", "tar.extract", "tar tf in.tgz", "tar.list"},
		{"any_word", "git checkout -- file.txt", "git.checkout-discard", "git checkout main", "git.local"},
		{"any_word_prefix", "git push origin +main", "git.push-force", "git push origin main", "git.push"},
		{"only_words", "git remote get-url origin", "git.remote-read", "git remote add origin https://example.com/r.git", "git.remote-change"},
		{"only_words (none)", "git remote", "git.remote-read", "git remote prune origin", "git.remote-change"},
		{"no_word", "git reflog", "git.reflog-show", "git reflog expire --all", "git.reflog-expire"},
		{"last_sub_word", "az vm list --resource-group rg", "az.read", "az vm frobnicate --resource-group rg", "default:az"},
		{"last_sub_word (prefix)", "az vm list-sizes -l westeurope", "az.read", "az vm frobnicate -l westeurope", "default:az"},
		{"any_sub_word", "az storage blob upload --file a.txt", "az.write", "az storage blob frobnicate", "default:az"},
		{"option_value", "claude --permission-mode bypassPermissions", "claude.unguarded", "claude --permission-mode plan", "claude.run"},
		{"option_value (=)", "codex --sandbox=danger-full-access", "codex.unguarded", "codex --sandbox=read-only", "codex.run"},
		{"script_has_write_command", "sed -n 'w out.txt' in.txt", "sed.write-cmd", "sed -n '/own/p' in.txt", "sed.read"},
		{"script_matches", `awk 'BEGIN{system("id")}'`, "awk.system", "awk '{print $1}' a.txt", "awk.read"},
		{"sql_matches", "sqlite3 app.db 'DELETE FROM users'", "sqlite3.write", "sqlite3 app.db 'select 1'", "sqlite3.any"},
		{"any_arg_matches", "rsync -a build/ host.example.com:/srv/www", "rsync.remote", "rsync -a build/ /srv/www", "rsync.local"},
		{"no_args", "set", "set.dump", "set -e", "set.options"},
		{"any_word_matches", "pkill -f secruna-guard", "pkill.secruna", "pkill -f node", "pkill.any"},
		{"all_options_in", "npm ci --ignore-scripts", "npm.install-frozen", "npm ci --foreground-scripts", "npm.install"},
		{"require_option_or_sub", "npm install --offline", "npm.install-frozen", "npm install --no-audit", "npm.install"},
		{"require_option_or_sub (frozen_options)", "pnpm install --frozen-lockfile", "npm.install-frozen", "npm install --frozen-lockfile", "npm.install"},
		{"or_uri_param", "sqlite3 'file:app.db?mode=ro' 'select 1'", "sqlite3.readonly", "sqlite3 'file:app.db?mode=rw' 'select 1'", "sqlite3.any"},
	}
	kinds := map[string]bool{}
	for _, c := range cases {
		kinds[strings.Fields(c.kind)[0]] = true
		if got := first(t, tab, c.cmd).Rule; got != c.want {
			t.Errorf("%s: %s selects %q, want %q", c.kind, c.cmd, got, c.want)
		}
		if got := first(t, tab, c.other).Rule; got != c.otherWant {
			t.Errorf("%s: %s selects %q, want %q", c.kind, c.other, got, c.otherWant)
		}
	}
	if len(kinds) < 17 {
		t.Fatalf("%d kinds of when condition are covered, want at least 17", len(kinds))
	}
}

// TestFrozenInstallRejectsOperands keeps package installs out of the entry
// whose all_options_in restriction describes an option-only invocation.
func TestFrozenInstallRejectsOperands(t *testing.T) {
	t.Parallel()
	tab := builtinTable(t)
	for _, cmd := range []string{
		"npm install --prefer-offline acme",
		"npm install acme --prefer-offline",
		"npm install --prefer-offline -- acme",
		"pnpm install --frozen-lockfile acme",
	} {
		got := first(t, tab, cmd)
		if got.Rule != "npm.install" || !reflect.DeepEqual(got.Tags, []string{"install", "network"}) {
			t.Errorf("%s: rule/tags = %s/%v, want npm.install/[install network]", cmd, got.Rule, got.Tags)
		}
	}
	if got := first(t, tab, "npm install --prefer-offline").Rule; got != "npm.install-frozen" {
		t.Errorf("without operands: rule = %s, want npm.install-frozen", got)
	}
}

// TestRepeatedGitCwdOptions composes relative -C operands without resolving
// dot components, which could traverse symlinks differently on the device.
func TestRepeatedGitCwdOptions(t *testing.T) {
	t.Parallel()
	cases := []struct{ cmd, cwd string }{
		{"git -C a -C b push", "a/b"},
		{"git -C /work/repo -Cb push", "/work/repo/b"},
		{"git -C a -C /work/repo -C b push", "/work/repo/b"},
		{"git -C a -C '' push", "a"},
		{"git -C a -C ../b push", "a/../b"},
		{"git -C a/ -C ./b push", "a/./b"},
		{"terraform -chdir=a -chdir=b plan", "b"},
	}
	for _, c := range cases {
		if got := first(t, builtinTable(t), c.cmd).Cwd; got != c.cwd {
			t.Errorf("%s: cwd = %q, want %q", c.cmd, got, c.cwd)
		}
	}
}

// TestClusteredWriteOptionConsumesValue checks both the write target and
// the parsed operands that downstream path rules receive.
func TestClusteredWriteOptionConsumesValue(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"log", "-po", "x.txt"}, {"log", "-pox.txt"},
	} {
		got, _, parsed := builtinTable(t).matchEntry("git", args)
		if got.Class != ClassLocal || !reflect.DeepEqual(got.Writes, []string{"x.txt"}) || len(parsed.args) != 0 {
			t.Errorf("%v: class/writes/args = %s/%v/%v", args, got.Class, got.Writes, parsed.args)
		}
	}
}

// TestLoadTableChecksDeferredMembers covers the six groups retained as maps
// for downstream consumers.
func TestLoadTableChecksDeferredMembers(t *testing.T) {
	t.Parallel()
	cases := []string{
		"wrappers: [{program: nice, surprise: true}]",
		"wrappers: [{value_options: [-n]}]",
		"wrappers: [{program: nice, positional_skip: -1}]",
		"wrappers: [{program: nice, positional_skip: 1.5}]",
		"wrappers: [{program: nice, alone_class: harmless}]",
		"wrappers: [{program: nice, tags: [privilege, privilege]}]",
		"shells: {programs: [sh], command_option: -c, surprise: true}",
		"shells: {programs: [sh], command_option: true}",
		"shells: {programs: [sh]}",
		"shells: {programs: [sh], command_option: -c, tags: [network, network]}",
		"shells: {programs: [sh], command_option: -c, tags: [Network]}",
		"shells: {programs: [sh], command_option: -c, tags: [1]}",
		"interpreters: [{programs: [x], inline_options: [-c], surprise: true}]",
		"interpreters: [{programs: [x], inline_options: -c}]",
		"interpreters: [{programs: [x]}]",
		"indirection_programs: [{program: x, class: unknown, surprise: true}]",
		"indirection_programs: [{program: x, class: harmless}]",
		"indirection_programs: [{program: x}]",
		"indirection_programs: [{program: x, class: unknown, when: {surprise: true}}]",
		"dns_programs: {programs: [x], class: read, surprise: true}",
		"dns_programs: {programs: [x], class: read, hosts: 1}",
		"dns_programs: {programs: [x]}",
		"api_destinations: [{id: x, host: example.com, needs_write: true, surprise: true}]",
		"api_destinations: [{id: x, host: example.com, needs_write: true, path: 1}]",
		"api_destinations: [{id: x, host: example.com, needs_write: true, body_matches: false}]",
		"api_destinations: [{id: x, host: example.com}]",
		"api_destinations: [{id: x, needs_write: true}]",
		"api_destinations: [{id: Bad, word: x, needs_write: false}]",
	}
	for i, row := range cases {
		tab, err := LoadTable([]byte(tableHead + row + "\n"))
		if err == nil || tab != nil {
			t.Errorf("case %d: accepted malformed member", i)
		}
		if err != nil && strings.Contains(err.Error(), "surprise") {
			t.Errorf("case %d: error echoes input", i)
		}
	}
}

// TestValidateRejectsMistypedExpressions covers constructed tables too.
func TestValidateRejectsMistypedExpressions(t *testing.T) {
	t.Parallel()
	for _, member := range []string{"path", "body_matches"} {
		tab := &Table{APIDestinations: []map[string]any{{"id": "x", "host": "example.com", "needs_write": true, member: false}}}
		if err := tab.Validate(); err == nil {
			t.Errorf("Validate accepted non-string %s", member)
		}
	}
}

// TestMatchEntryFailsClosedOnCraftedWords covers three crafted forms:
// an option between sub-command words (§6.7: sub is matched against the
// first non-option words), an or_uri_param in the SQL text instead of the
// database operand, and a script given as an option value. Each command must
// select the protective entry, never the read entry after it.
func TestMatchEntryFailsClosedOnCraftedWords(t *testing.T) {
	t.Parallel()
	tab := builtinTable(t)
	cases := []struct {
		cmd, rule, sub string
		class          Class
	}{
		// Options between sub-command words.
		{"kubectl get --all-namespaces secrets", "kubectl.secret-read", "get secrets", ClassUnknown},
		{"kubectl get -n prod secrets", "kubectl.secret-read", "get secrets", ClassUnknown},
		{"kubectl get -o yaml secrets", "kubectl.secret-read", "get secrets", ClassUnknown},
		{"brew uninstall --force secruna", "brew.secruna", "uninstall secruna", ClassUnknown},
		{"brew uninstall -- secruna", "brew.secruna", "uninstall secruna", ClassUnknown},
		// A word that follows no option is a sub-command word or an operand.
		{"kubectl get pods secrets", "kubectl.read", "get", ClassRead},
		// A read entry matches consecutive words only.
		{"claude -p mcp list", "claude.run", "", ClassUnknown},
		// The URI parameter counts only in a file: database operand.
		{`sqlite3 app.db "DELETE FROM users; -- ?mode=ro"`, "sqlite3.write", "", ClassLocal},
		{"sqlite3 'app.db?mode=ro' 'DELETE FROM users'", "sqlite3.write", "", ClassLocal},
		{"sqlite3 'file:app.db?mode=ro&mode=rw' 'DELETE FROM users'", "sqlite3.write", "", ClassLocal},
		{"sqlite3 'file:app.db?%6Dode=rw&mode=ro' 'DELETE FROM users'", "sqlite3.write", "", ClassLocal},
		{"sqlite3 'file:app.db?x#&mode=ro' 'DELETE FROM users'", "sqlite3.write", "", ClassLocal},
		{"sqlite3 'file:app.db?immutable=1' 'DELETE FROM users'", "sqlite3.readonly", "", ClassRead},
		{"sqlite3 -readonly app.db 'DELETE FROM users'", "sqlite3.readonly", "", ClassRead},
		// Scripts given as option values.
		{`sed -n --expression="w out.txt" in.txt`, "sed.write-cmd", "", ClassLocal},
		{`sed -n -e"w out.txt" in.txt`, "sed.write-cmd", "", ClassLocal},
		{`sed -n -e 'w out.txt' in.txt`, "sed.write-cmd", "", ClassLocal},
		{`sed -ne"w out.txt" in.txt`, "sed.write-cmd", "", ClassLocal},
		{`sed -ne"w out=x.txt" in.txt`, "sed.write-cmd", "", ClassLocal},
		{`sed -ne 'w out.txt' in.txt`, "sed.write-cmd", "", ClassLocal},
		{`sed -ne '/own/p' in.txt`, "sed.read", "", ClassRead},
		{`sed -ne '/pin/p' in.txt`, "sed.read", "", ClassRead},
		{`sed -ne'/pin/p' in.txt`, "sed.read", "", ClassRead},
		{`sed -n -e '/own/p' in.txt`, "sed.read", "", ClassRead},
		{`awk --source='BEGIN{system("id")}'`, "awk.system", "", ClassUnknown},
		{`gawk --source='BEGIN{system("id")}'`, "awk.system", "", ClassUnknown},
		{`gawk -be'BEGIN{system("id")}'`, "awk.system", "", ClassUnknown},
		{`awk -e '{print $1}' a.txt`, "awk.read", "", ClassRead},
	}
	for _, c := range cases {
		got := first(t, tab, c.cmd)
		if got.Rule != c.rule || got.Class != c.class || got.Subcommand != c.sub {
			t.Errorf("%s: rule, class, sub = %q, %q, %q; want %q, %q, %q",
				c.cmd, got.Rule, got.Class, got.Subcommand, c.rule, c.class, c.sub)
		}
	}
}

// TestSubcommandOptions checks that declared values cannot become sub-command
// words, and that all classes skip intervening options while respecting --.
func TestSubcommandOptions(t *testing.T) {
	t.Parallel()
	tab := builtinTable(t)
	cases := []struct{ command, rule, sub string }{
		{"kubectl config --context dev view", "kubectl.config-read", "config view"},
		{"terraform state --verbose list", "terraform.read", "state list"},
		{"kubectl get -n secrets pods", "kubectl.read", "get"},
		{"kubectl get --namespace=dev pods secrets", "kubectl.read", "get"},
		{"kubectl get -- secrets", "kubectl.secret-read", "get secrets"},
		{"kubectl get -- -n secrets", "kubectl.read", "get"},
		{"brew uninstall -- --force secruna", "brew.install", "uninstall"},
	}
	for _, c := range cases {
		got := first(t, tab, c.command)
		if got.Rule != c.rule || got.Subcommand != c.sub {
			t.Errorf("%s: rule/sub = %q/%q, want %q/%q", c.command, got.Rule, got.Subcommand, c.rule, c.sub)
		}
	}
}

// TestMatchEntryOnACustomTable covers what the built-in table has no row for:
// cmd options, file order, and a regular expression that does not compile.
func TestMatchEntryOnACustomTable(t *testing.T) {
	t.Parallel()
	tab, err := LoadTable([]byte(tableHead + `programs:
  - program: cmd
    entries:
      - {id: cmd.run, sub: [], when: {any_option: [/c]}, class: unknown, tags: [indirection]}
      - {id: cmd.other, sub: [], class: local}
  - program: tool
    global_options: {value: [--profile], flag: [-q]}
    entries:
      - {id: tool.bad, sub: [check], when: {any_arg_matches: "("}, class: read}
      - {id: tool.first, sub: ["get-*"], class: read}
      - {id: tool.second, sub: ["get-*|put-*"], class: publish}
      - {id: tool.any, sub: ["*", "*"], class: local}
    default: read
`))
	if err != nil {
		t.Fatalf("LoadTable: %v", err)
	}
	cases := []struct {
		program string
		args    []string
		rule    string
		class   Class
	}{
		{"cmd", []string{"/c", "dir"}, "cmd.run", ClassUnknown},
		{"cmd", []string{"dir"}, "cmd.other", ClassLocal},
		{"tool", []string{"/c"}, "default:tool", ClassRead},
		{"tool", []string{"-q", "--profile", "get-x", "get-item"}, "tool.first", ClassRead},
		{"tool", []string{"put-item"}, "tool.second", ClassPublish},
		{"tool", []string{"a", "b"}, "tool.any", ClassLocal},
		{"tool", []string{"a"}, "default:tool", ClassRead},
		// A broken expression never falls through to a later, lower entry.
		{"tool", []string{"check", "x"}, "invalid:tool.bad", ClassUnknown},
	}
	for _, c := range cases {
		got := tab.MatchEntry(c.program, c.args)
		if got.Rule != c.rule || got.Class != c.class {
			t.Errorf("%s %q: rule, class = %q, %q; want %q, %q", c.program, c.args, got.Rule, got.Class, c.rule, c.class)
		}
	}
	if err := tab.Validate(); err == nil {
		t.Error("Validate accepts an expression that does not compile")
	}
}

// TestMatchCommandRecordsEverySegment: one verdict per segment, in source
// order; a command that does not parse is an error, not an empty verdict.
func TestMatchCommandRecordsEverySegment(t *testing.T) {
	t.Parallel()
	tab := builtinTable(t)
	ms, err := tab.MatchCommand("git status && sh -c 'git push' | tee out.log")
	if err != nil {
		t.Fatalf("MatchCommand: %v", err)
	}
	var rules []string
	for _, m := range ms {
		rules = append(rules, m.Program+"="+m.Rule)
	}
	if want := []string{"git=git.read", "sh=", "git=git.push", "tee=tee.any"}; !reflect.DeepEqual(rules, want) {
		t.Errorf("rules = %q, want %q", rules, want)
	}
	if ms, err := tab.MatchCommand("git push 'unterminated"); err == nil || ms != nil {
		t.Errorf("a syntax error gives %v, %v; want no verdict and an error", ms, err)
	}
}

// BenchmarkTableLoad measures the parse of the embedded table on first use
// and fails when its mean exceeds 1 ms (guard-classification §1 rule 2).
// The assertion applies at every b.N, including -benchtime=1x, and no slow
// sample is discarded. One untimed load comes first: it absorbs the one-time
// set-up of the process (encoding/json type caches, cold CPU caches), which
// is not table parsing. Each timed iteration parses a fresh table; cached
// Builtin calls are checked by TestBuiltinLoadsOnce.
func BenchmarkTableLoad(b *testing.B) {
	data, err := os.ReadFile("table.yaml")
	if err != nil {
		b.Fatalf("read table.yaml: %v", err)
	}
	if _, err := LoadTable(data); err != nil {
		b.Fatalf("LoadTable: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := LoadTable(data); err != nil {
			b.Fatalf("LoadTable: %v", err)
		}
	}
	b.StopTimer()
	if per := b.Elapsed() / time.Duration(b.N); per > time.Millisecond {
		b.Fatalf("LoadTable takes %v, the limit is 1ms", per)
	}
}

// FuzzLoadTable: LoadTable never panics, and what it accepts it accepts again.
func FuzzLoadTable(f *testing.F) {
	f.Add([]byte(tableHead))
	f.Add([]byte(tableHead + "programs:\n  - program: x\n    entries:\n      - {id: x.a, sub: [\"a|b\", \"*\"], when: {any_option: [-a]}, class: read}\n"))
	f.Add([]byte("a: [{b: \"c\\\\\", d: [1, true, ~]}]  # e\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		tab, err := LoadTable(data)
		if (tab == nil) == (err == nil) {
			t.Fatalf("LoadTable = %v, %v", tab, err)
		}
		if tab != nil {
			tab.MatchEntry("x", []string{"a", "-a", "--", "b"})
		}
	})
}
