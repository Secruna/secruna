// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package definer_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/definer"
	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// run runs the lint over a migrations directory and an allow-list file.
func run(t *testing.T, migrations, allowlist string) (int, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	code := definer.Main(context.Background(), []string{"-migrations", migrations, "-allowlist", allowlist}, &stdout, &stderr)

	return code, stdout.String() + stderr.String()
}

// fixture writes one migration and one allow-list into a fresh directory and
// returns their paths.
func fixture(t *testing.T, sql, allowlist string) (string, string) {
	t.Helper()

	dir := t.TempDir()
	migrations := filepath.Join(dir, "migrations")

	if err := os.MkdirAll(migrations, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(migrations, "00001_fixture.sql"), []byte(sql), 0o600); err != nil {
		t.Fatal(err)
	}

	list := filepath.Join(dir, "allowlist.yaml")
	if err := os.WriteFile(list, []byte(allowlist), 0o600); err != nil {
		t.Fatal(err)
	}

	return migrations, list
}

// allow returns an allow-list that reviews auth.f with the hash of one definition: the statement text without its
// semicolon and surrounding space.
func allow(def string) string { return allowHashes(digest(def)) }

func allowHashes(hashes ...string) string {
	return "functions:\n  - name: auth.f\n    note: Maps one credential hash to its organisation (TestBound).\n    sha256: [" + strings.Join(hashes, ", ") + "]\n"
}

func digest(def string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(def), ";"))))

	return hex.EncodeToString(sum[:])
}

const (
	pinned  = "CREATE FUNCTION auth.f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$ SELECT 1 $$;\n"
	nothing = "functions: []\n"
)

// The acceptance fixtures of SEC-52: an unlisted SECURITY DEFINER function
// and a listed one without SET search_path both fail; the clean fixture
// (comments, strings, a semicolon inside a dollar-quoted body, an invoker
// function, ALTER ... OWNER TO) passes.
func TestFixtures(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		dir  string
		code int
		want []string
	}{
		{"unlisted", kit.ExitViolation, []string{"00001_unlisted.sql:3: auth.token_lookup: SECURITY DEFINER function is not in the allow-list", "unqualified: api_tokens"}},
		{"no-search-path", kit.ExitViolation, []string{"00001_no_search_path.sql:3: auth.device_lookup: SECURITY DEFINER function does not pin search_path"}},
		{"clean", kit.ExitClean, []string{"definer: 1 migrations, 1 SECURITY DEFINER functions, 0 problems"}},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			t.Parallel()

			dir := filepath.Join("testdata", tc.dir)
			code, out := run(t, filepath.Join(dir, "migrations"), filepath.Join(dir, "allowlist.yaml"))

			if code != tc.code {
				t.Fatalf("exit code = %d, want %d:\n%s", code, tc.code, out)
			}

			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("output does not contain %q:\n%s", want, out)
				}
			}
		})
	}
}

// Every form the lint cannot verify fails: SECURITY DEFINER set or search_path
// changed later, definer text in another statement or in dynamic SQL, an
// unsafe path, a stale allow-list entry.
func TestViolations(t *testing.T) {
	t.Parallel()

	listed := allow(pinned)

	for name, tc := range map[string]struct{ sql, allowlist, want string }{
		"user path":        {strings.Replace(pinned, "public, pg_temp", `"$user", public, pg_temp`, 1), listed, "does not pin search_path"},
		"pg_temp not last": {strings.Replace(pinned, "public, pg_temp", "pg_temp, public", 1), listed, "does not pin search_path"},
		"path from caller": {strings.Replace(pinned, "SET search_path = public, pg_temp", "SET search_path FROM CURRENT", 1), listed, "does not pin search_path"},
		"alter to definer": {pinned + "ALTER FUNCTION auth.g() SECURITY DEFINER;\n", listed, "ALTER changes SECURITY DEFINER or search_path"},
		"alter path":       {pinned + "ALTER FUNCTION auth.f() RESET search_path;\n", listed, "ALTER changes SECURITY DEFINER or search_path"},
		"alter reset all":  {pinned + "ALTER FUNCTION auth.f() RESET ALL;\n", listed, "ALTER changes SECURITY DEFINER or search_path"},
		// Another setting before or beside it does not hide a reset of the path, nor does a function named reset; a name
		// the lint cannot read as a plain setting is refused.
		"alter reset two":      {pinned + "ALTER FUNCTION auth.f() RESET timezone RESET search_path;\n", listed, "ALTER changes SECURITY DEFINER or search_path"},
		"alter reset quoted":   {pinned + "ALTER FUNCTION auth.f() RESET \"search_path\";\n", listed, "ALTER changes SECURITY DEFINER or search_path"},
		"alter reset unicode":  {pinned + "ALTER FUNCTION auth.f() RESET U&\"search\\005fpath\";\n", listed, "ALTER changes SECURITY DEFINER or search_path"},
		"alter reset case":     {pinned + "ALTER FUNCTION auth.f() reset /* x */ Search_Path;\n", listed, "ALTER changes SECURITY DEFINER or search_path"},
		"function named reset": {pinned + "ALTER FUNCTION auth.reset RESET search_path;\n", listed, "ALTER changes SECURITY DEFINER or search_path"},
		"reset then definer":   {pinned + "ALTER FUNCTION auth.f() RESET timezone SECURITY DEFINER;\n", listed, "ALTER changes SECURITY DEFINER or search_path"},
		"dynamic sql":          {pinned + "DO $$ BEGIN EXECUTE 'CREATE FUNCTION auth.h() RETURNS int LANGUAGE sql SECURITY DEFINER AS ''SELECT 1'''; END $$;\n", listed, "SECURITY DEFINER outside a CREATE FUNCTION header"},
		"procedure":            {"CREATE PROCEDURE auth.p() LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$ SELECT 1 $$;\n", nothing, "auth.p: SECURITY DEFINER function is not in the allow-list"},
		"quoted name":          {strings.Replace(pinned, "auth.f", `"auth"."F"`, 1), listed, "auth.F: SECURITY DEFINER function is not in the allow-list"},
		"unqualified name":     {strings.Replace(pinned, "auth.f", "f", 1), "functions:\n  - name: auth.f\n    note: Maps one credential hash to its organisation (TestBound).\n", "f: SECURITY DEFINER function is not in the allow-list"},
		"stale entry":          {"CREATE TABLE public.t (id int);\n", listed, "allow-list entry auth.f names no SECURITY DEFINER function"},
		"string literal":       {pinned + "CREATE FUNCTION app.g() RETURNS void LANGUAGE plpgsql AS 'BEGIN EXECUTE ''CREATE FUNCTION app.h() RETURNS int SECURITY DEFINER AS $x$ SELECT 1 $x$''; END';\n", listed, "SECURITY DEFINER outside a CREATE FUNCTION header"},
		// A quoted list is one schema named "public, pg_temp": pg_temp is then not listed and is searched first.
		"single-quoted list": {strings.Replace(pinned, "public, pg_temp", "'public, pg_temp'", 1), listed, "does not pin search_path"},
		"double-quoted list": {strings.Replace(pinned, "public, pg_temp", `"public, pg_temp"`, 1), listed, "does not pin search_path"},
		// The last SET of a parameter wins; a quoted parameter name is the same parameter.
		"second path":         {strings.Replace(pinned, "pg_temp AS", `pg_temp SET search_path = "$user", public AS`, 1), listed, "does not pin search_path"},
		"second quoted path":  {strings.Replace(pinned, "pg_temp AS", `pg_temp SET "search_path" = public AS`, 1), listed, "does not pin search_path"},
		"quoted path name":    {strings.Replace(pinned, "SET search_path", `SET "SEARCH_PATH"`, 1), listed, "does not pin search_path"},
		"path from caller 2":  {strings.Replace(pinned, "pg_temp AS", "pg_temp SET search_path FROM CURRENT AS", 1), listed, "does not pin search_path"},
		"pg_temp only":        {strings.Replace(pinned, "public, pg_temp", "pg_temp", 1), listed, "does not pin search_path"},
		"other temp schema":   {strings.Replace(pinned, "public, pg_temp", "pg_temp_3, pg_temp", 1), listed, "does not pin search_path"},
		"alter quoted name":   {pinned + "ALTER FUNCTION auth.f() SET \"search_path\" = public;\n", listed, "ALTER changes SECURITY DEFINER or search_path"},
		"alter in do":         {pinned + "DO $$ BEGIN ALTER FUNCTION auth.f() SET search_path = public; END $$;\n", listed, "search_path in a quoted body or dynamic SQL cannot be checked"},
		"reset in dynamic":    {pinned + "DO $$ BEGIN EXECUTE 'ALTER FUNCTION auth.f() RESET search_path'; END $$;\n", listed, "search_path in a quoted body or dynamic SQL cannot be checked"},
		"set_config in body":  {strings.Replace(pinned, "SELECT 1", "SELECT set_config('search_path', 'public', true)", 1), listed, "search_path in a quoted body or dynamic SQL cannot be checked"},
		"definer in pieces":   {pinned + "DO $$ BEGIN EXECUTE format('CREATE FUNCTION auth.h() RETURNS int LANGUAGE sql SECURITY %s AS $b$ SELECT 1 $b$', 'DEFINER'); END $$;\n", listed, "SECURITY DEFINER outside a CREATE FUNCTION header"},
		"security concatened": {pinned + "DO $$ BEGIN EXECUTE 'CREATE FUNCTION auth.h() RETURNS int LANGUAGE sql SECURITY ' || 'DEF' || 'INER AS ''SELECT 1'''; END $$;\n", listed, "SECURITY DEFINER outside a CREATE FUNCTION header"},
		// A SET clause inside a string-literal body is not the function's setting.
		"path in literal body": {"CREATE FUNCTION auth.f() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SET search_path TO public, pg_temp';\n", listed, "does not pin search_path"},
		// A listed name is reviewed per definition: a new body, a later replacement or no hash is not reviewed.
		"changed body":   {strings.Replace(pinned, "SELECT 1", "SELECT 2", 1), listed, "auth.f: definition sha256 "},
		"replaced later": {pinned + strings.Replace(pinned, "CREATE", "CREATE OR REPLACE", 1), listed, "is not reviewed in the allow-list"},
		"no hash":        {pinned, "functions:\n  - name: auth.f\n    note: Maps one credential hash to its organisation (TestBound).\n", "is not reviewed in the allow-list"},
		// One to one: a hash that no migration defines is as wrong as a definition without a hash.
		"stale hash": {pinned, strings.Replace(listed, "sha256: [", "sha256: ["+strings.Repeat("0", 64)+", ", 1), "allow-list entry auth.f lists sha256 " + strings.Repeat("0", 64)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			code, out := lint(t, tc.sql, tc.allowlist)
			if code != kit.ExitViolation || !strings.Contains(out, tc.want) {
				t.Fatalf("exit code = %d, want %d and %q:\n%s", code, kit.ExitViolation, tc.want, out)
			}
		})
	}
}

// Forms the stricter rules must still accept: several schemas before pg_temp, another parameter after the path, a
// reset of another parameter, row-level security and SECURITY INVOKER in dynamic SQL.
func TestAccepted(t *testing.T) {
	t.Parallel()

	for name, sql := range map[string]string{
		"catalog first":   strings.Replace(pinned, "public, pg_temp AS", "pg_catalog, public, pg_temp SET timezone = 'UTC' AS", 1),
		"no spaces":       strings.Replace(pinned, "search_path = public, pg_temp", "search_path=public,pg_temp", 1),
		"reset another":   pinned + "ALTER FUNCTION auth.f() RESET timezone RESET app.note;\n",
		"row security":    pinned + "DO $$ BEGIN EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', 'public.t'); END $$;\n",
		"invoker dynamic": pinned + "DO $$ BEGIN EXECUTE 'CREATE FUNCTION app.h() RETURNS int LANGUAGE sql SECURITY INVOKER AS ''SELECT 1'''; END $$;\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if code, out := lint(t, sql, allow(strings.SplitN(sql, ";", 2)[0])); code != kit.ExitClean {
				t.Fatalf("exit code = %d, want %d:\n%s", code, kit.ExitClean, out)
			}
		})
	}
}

// The definition a database ends up with names every relation with its schema: the newest one of the Up sections,
// whatever was replaced before it and whatever a Down section restores. Text in comments and messages does not
// count; dynamic SQL and row types do.
func TestLiveDefinitionsAreQualified(t *testing.T) {
	t.Parallel()

	const (
		header = "CREATE OR REPLACE FUNCTION auth.f(p uuid, q text) RETURNS int LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS "
		old    = header + "$$ BEGIN RETURN (SELECT 1 FROM devices); END $$"
		fixed  = header + "$$ BEGIN RETURN (SELECT 1 FROM public.devices); END $$"
		names  = "auth.f: the definition in force names objects without a schema: "
	)

	body := func(text string) string { return header + "$$ " + text + " $$" }

	for name, tc := range map[string]struct {
		up, down []string
		want     string
	}{
		"replaced by a qualified one": {up: []string{old, fixed}},
		"other spelling of arguments": {up: []string{strings.Replace(old, "p uuid, q text", "p  uuid,q TEXT", 1), fixed}},
		"down restores the old one":   {up: []string{fixed}, down: []string{old}},
		"common table expression":     {up: []string{body("WITH d AS (DELETE FROM public.t RETURNING 1) SELECT count(*) FROM d")}},
		"catalogue relations":         {up: []string{body("SELECT 1 FROM pg_class c JOIN pg_catalog.pg_namespace n ON true")}},
		"message and comment":         {up: []string{body("RAISE EXCEPTION 'differs from the context'; -- read from devices\n")}},
		"extract from a variable":     {up: []string{body("RETURN extract(epoch FROM v_start) + EXTRACT (day FROM now())")}},
		"string functions":            {up: []string{body("RETURN substring(trim(both FROM p_code) FROM v_at) || overlay(q PLACING 'x' FROM v_at) || trim(LEADING '0' FROM q)")}},
		"row locks":                   {up: []string{body("FOR r IN SELECT 1 FROM public.t d, public.u e FOR UPDATE OF d, e LOOP NULL; END LOOP; PERFORM 1 FROM public.t FOR NO KEY UPDATE SKIP LOCKED; PERFORM 1 FROM public.t FOR UPDATE NOWAIT")}},
		"lateral":                     {up: []string{body("SELECT 1 FROM public.t t JOIN LATERAL (SELECT 1) x ON true CROSS JOIN LATERAL jsonb_each(t.v)")}},
		"cursor":                      {up: []string{body("BEGIN FETCH cur INTO r; FETCH NEXT FROM cur INTO r; FETCH FROM cur INTO r; MOVE RELATIVE -2 FROM cur; FETCH FORWARD 5 FROM cur")}},
		"query inside extract":        {up: []string{body("RETURN extract(epoch FROM (SELECT x FROM devices))")}, want: names + "devices"},
		"query inside substring":      {up: []string{body("RETURN substring((SELECT x FROM devices LIMIT 1) FROM v_at)")}, want: names + "devices"},
		"relation after a row lock":   {up: []string{body("PERFORM 1 FROM public.t FOR UPDATE; UPDATE devices SET x = 1")}, want: names + "devices"},
		"lateral does not hide":       {up: []string{body("SELECT 1 FROM public.t t JOIN LATERAL (SELECT 1 FROM devices) x ON true")}, want: names + "devices"},
		"fetch clause of a query":     {up: []string{body("SELECT x FROM public.t FETCH FIRST 1 ROW ONLY; DELETE FROM devices")}, want: names + "devices"},
		"column named like a cursor":  {up: []string{body("SELECT move FROM devices")}, want: names + "devices"},
		"parenthesis in a name":       {up: []string{body(`SELECT extract(day FROM "a(") FROM devices`)}, want: names + "devices"},
		"function named like one":     {up: []string{body("SELECT public.extract(x) FROM devices")}, want: names + "devices"},
		"not replaced":                {up: []string{old}, want: names + "devices"},
		"replaced by an unqualified":  {up: []string{fixed, old}, want: names + "devices"},
		"overload":                    {up: []string{old, strings.Replace(fixed, "p uuid, q text", "p uuid", 1)}, want: names + "devices"},
		"row type":                    {up: []string{body("DECLARE r devices%ROWTYPE; BEGIN END")}, want: names + "devices"},
		"delete, update and insert":   {up: []string{body("DELETE FROM a; UPDATE b SET x = 1; INSERT INTO c VALUES (1)")}, want: names + "a, b, c"},
		"insert with columns":         {up: []string{body("INSERT INTO a (x) SELECT y FROM g(1); INSERT INTO public.b (x) VALUES (1)")}, want: names + "a"},
		"dynamic insert":              {up: []string{body("EXECUTE 'INSERT INTO a (x) SELECT y FROM g(1)'")}, want: names + "a"},
		"dynamic sql":                 {up: []string{body("EXECUTE format('GRANT SELECT ON %I TO x', p); EXECUTE 'DELETE FROM a'")}, want: names + "%I, a"},
		"literal body":                {up: []string{strings.Replace(header, "plpgsql", "sql", 1) + "'SELECT 1'"}, want: "auth.f: the body is not dollar-quoted, so its objects cannot be checked"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var hashes []string

			sql := "-- +goose Up\n"

			for _, def := range tc.up {
				hashes, sql = append(hashes, digest(def)), sql+def+";\n"
			}

			sql += "-- +goose Down\n"

			for _, def := range tc.down {
				hashes, sql = append(hashes, digest(def)), sql+def+";\n"
			}

			code, out := lint(t, sql, allowHashes(hashes...))

			want := kit.ExitClean
			if tc.want != "" {
				want = kit.ExitViolation
			}

			if code != want || !strings.Contains(out, tc.want) {
				t.Fatalf("exit code = %d, want %d and %q:\n%s", code, want, tc.want, out)
			}
		})
	}

	// An entry with "unqualified: true" records an open finding: accepted and counted while it is true, stale once it
	// is not, and never a pass for a body that cannot be checked.
	literal := strings.Replace(header, "plpgsql", "sql", 1) + "'SELECT 1'"

	for def, want := range map[string]string{
		old:     " 0 problems, 1 marked unqualified",
		fixed:   "allow-list entry auth.f is marked unqualified, but the definition in force names every schema",
		literal: "auth.f: the body is not dollar-quoted, so its objects cannot be checked",
	} {
		code, out := lint(t, def+";\n", allowHashes(digest(def))+"    unqualified: true\n")
		if !strings.Contains(out, want) || (code == kit.ExitClean) != (def == old) {
			t.Errorf("marked entry: exit code = %d, want %q:\n%s", code, want, out)
		}
	}

	// DROP is not read: a dropped function stays checked, which reports too much and never too little.
	if code, out := lint(t, old+";\nDROP FUNCTION auth.f(uuid, text);\n", allowHashes(digest(old))); code != kit.ExitViolation {
		t.Errorf("dropped function: exit code = %d:\n%s", code, out)
	}
}

// lint runs the lint over one migration and one allow-list.
func lint(t *testing.T, sql, allowlist string) (int, string) {
	t.Helper()

	migrations, list := fixture(t, sql, allowlist)

	return run(t, migrations, list)
}

// A gate that cannot run has not passed: missing or malformed inputs and
// statements that cannot be split exit with code 2, never 0.
func TestCannotRun(t *testing.T) {
	t.Parallel()

	listed := allow(pinned)

	for name, tc := range map[string]struct{ sql, allowlist string }{
		"no note":            {pinned, "functions:\n  - name: auth.f\n"},
		"short note":         {pinned, "functions:\n  - name: auth.f\n    note: ok\n"},
		"note without test":  {pinned, "functions:\n  - name: auth.f\n    note: Reviewed; maps one credential hash to its organisation.\n"},
		"unknown field":      {pinned, listed + "    reviewer: Alice\n"},
		"duplicate entry":    {pinned, listed + "  - name: auth.f\n    note: Maps one credential hash to its organisation (TestBound).\n"},
		"unqualified entry":  {pinned, "functions:\n  - name: f\n    note: Maps one credential hash to its organisation (TestBound).\n"},
		"malformed hash":     {pinned, "functions:\n  - name: auth.f\n    note: Maps one credential hash to its organisation (TestBound).\n    sha256: [ABC]\n"},
		"not yaml":           {pinned, "functions: [\n"},
		"empty allow-list":   {pinned, ""},
		"unterminated body":  {"CREATE FUNCTION auth.f() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1;\n", listed},
		"unterminated quote": {"SELECT 'x;\n", nothing},
		"open comment":       {"/* SECURITY DEFINER;\n", nothing},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			code, out := lint(t, tc.sql, tc.allowlist)
			if code != kit.ExitCannotRun {
				t.Fatalf("exit code = %d, want %d:\n%s", code, kit.ExitCannotRun, out)
			}
		})
	}

	t.Run("missing inputs", func(t *testing.T) {
		t.Parallel()

		migrations, list := fixture(t, pinned, listed)
		empty := t.TempDir()

		for _, args := range [][]string{
			nil,
			{"-migrations", migrations},
			{"-allowlist", list},
			{"-migrations", filepath.Join(empty, "absent"), "-allowlist", list},
			{"-migrations", empty, "-allowlist", list},
			{"-migrations", migrations, "-allowlist", filepath.Join(empty, "absent.yaml")},
			{"-migrations", migrations, "-allowlist", list, "extra"},
		} {
			var stdout, stderr bytes.Buffer
			if code := definer.Main(context.Background(), args, &stdout, &stderr); code != kit.ExitCannotRun {
				t.Errorf("Main(%q) = %d, want %d", args, code, kit.ExitCannotRun)
			}
		}
	})

	t.Run("oversized migration", func(t *testing.T) {
		t.Parallel()

		code, out := lint(t, strings.Repeat("-- padding\n", 1<<19), nothing)
		if code != kit.ExitCannotRun || strings.Contains(out, "padding") {
			t.Fatalf("exit code = %d, want %d without echoing the input:\n%.200s", code, kit.ExitCannotRun, out)
		}
	})
}

// The report is sorted by file and line, whatever the order of the input.
func TestDeterministicReport(t *testing.T) {
	t.Parallel()

	migrations, list := fixture(t, strings.ReplaceAll(pinned, "auth.f", "auth.b")+strings.ReplaceAll(pinned, "auth.f", "auth.a"), nothing)
	if err := os.WriteFile(filepath.Join(migrations, "00000_first.sql"), []byte(strings.ReplaceAll(pinned, "auth.f", "auth.z")), 0o600); err != nil {
		t.Fatal(err)
	}

	first, out := run(t, migrations, list)
	_, again := run(t, migrations, list)

	if first != kit.ExitViolation || out != again {
		t.Fatalf("exit code %d; two runs differ:\n%s\n---\n%s", first, out, again)
	}

	z, b, a := strings.Index(out, "auth.z"), strings.Index(out, "auth.b"), strings.Index(out, "auth.a")
	if z < 0 || b < 0 || a < 0 || z > b || b > a {
		t.Fatalf("report not in file and line order:\n%s", out)
	}
}

// Every file under the migrations directory is read or reported: *.sql files in subdirectories are checked, and a
// symbolic link, an upper-case .SQL file or a Go migration fails because the lint cannot check it. Other files
// (a README) are not migrations.
func TestMigrationLayout(t *testing.T) {
	t.Parallel()

	const cannot = ": not a regular *.sql migration; the lint cannot check it"

	for name, tc := range map[string]struct {
		file, content, want string
		code                int
	}{
		"subdirectory": {"sub/00002_more.sql", strings.ReplaceAll(pinned, "auth.f", "auth.g"), "sub/00002_more.sql:1: auth.g: SECURITY DEFINER function is not in the allow-list", kit.ExitViolation},
		"upper case":   {"00002_more.SQL", pinned, "00002_more.SQL" + cannot, kit.ExitViolation},
		"go migration": {"00002_more.go", "package migrations\n", "00002_more.go" + cannot, kit.ExitViolation},
		"symlink":      {"00002_more.sql", "", "00002_more.sql" + cannot, kit.ExitViolation},
		"readme":       {"README.md", "Migrations.\n", "definer: 1 migrations, 1 SECURITY DEFINER functions, 0 problems", kit.ExitClean},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			migrations, list := fixture(t, pinned, allow(pinned))
			path := filepath.Join(migrations, filepath.FromSlash(tc.file))

			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}

			var err error
			if name == "symlink" {
				err = os.Symlink(filepath.Join(migrations, "00001_fixture.sql"), path)
			} else {
				err = os.WriteFile(path, []byte(tc.content), 0o600)
			}

			if err != nil {
				t.Fatal(err)
			}

			code, out := run(t, migrations, list)
			if code != tc.code || !strings.Contains(out, tc.want) {
				t.Fatalf("exit code = %d, want %d and %q:\n%s", code, tc.code, tc.want, out)
			}
		})
	}
}
