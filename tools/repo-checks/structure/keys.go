// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package structure

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Rule SEC-7 (requirement SEC-7 of the design notes, ADR 0012, ADR 0022): a release build embeds no test key
// and honours no test switch. The check inspects build-selected data and the compiled key-set accessors.

const (
	signPackage  = rootModule + "/pkg/sign"
	signDir      = "pkg/sign"
	testKeysTag  = "testkeys"          // the build tag of the files that embed the test keys
	testMarker   = "test"              // a key whose key id carries it, in any case, is a test key
	keySetSchema = "secruna.keyset/v1" // schemas/keyset-v1.schema.json
	maxKeyFile   = 1 << 20             // bytes read from one embedded file
	notAssessed  = "no key-set entries inspected; key set is not assessed"
)

// Build is the build whose embedded key sets rule SEC-7 checks.
type Build struct {
	Tags string // the build tags, comma-separated; empty: the build of a release
	Dev  bool   // a development build: its test keys are named and do not fail the rule
}

var (
	validTags     = regexp.MustCompile(`^[A-Za-z0-9_.]+(,[A-Za-z0-9_.]+)*$`)
	errNotAKeySet = errors.New("it is not readable as a key set (" + keySetSchema + ") or as the DSSE envelope of one")
)

// checkKeys applies rule SEC-7 to the graphs of the build: every file that non-test code under pkg/sign embeds is a
// key set, or the envelope of one, without a test key (a development build may have them), and no non-test
// package under pkg/sign, nor a package of the module that one reaches, imports os or syscall, the
// packages that read the environment. The standard library and third-party modules are not followed, so the rule
// says nothing about them. A tree without pkg/sign and a file that cannot be read as a key set are violations: the
// rule then knows no key.
func checkKeys(root string, build Build, graphs []*graph) result {
	var problems, testKeys, marked []string

	files, packages := map[string]bool{}, map[string]bool{}
	sources, otherEmbeds := map[string]bool{}, map[string]bool{}

	for _, g := range graphs {
		maps.Copy(files, g.embeds)
		maps.Copy(sources, g.files)
		maps.Copy(otherEmbeds, g.allEmbeds)

		for id := range g.imports {
			if !within(id, signPackage) || isTest(id) {
				continue
			}

			packages[pkgPath(id)] = true
		}

		for id := range reachedFromSign(g) {
			who := pkgPath(id)
			if !within(id, signPackage) {
				who += ", which " + signDir + " reaches,"
			}
			for _, to := range g.imports[id] {
				if p := pkgPath(to); p == "os" || p == "syscall" {
					problems = append(problems, fmt.Sprintf("%s imports %s: an environment variable could change the key set", who, p))
				}
			}
		}
	}

	if len(packages) == 0 {
		problems = append(problems, "no package of "+signPackage+" in the import graph, so the rule checked nothing,")
	}

	// Other packages can supply key sets to pkg/sign. Include recognisable key-set documents there too.
	for file := range otherEmbeds {
		if _, err := keyIDs(root, file); err == nil {
			files[file] = true
		}
	}
	literals, literalProblems := literalKeySets(root, sources)
	problems = append(problems, literalProblems...)

	keys := 0
	record := func(file string, entries []keyEntry) {
		keys += len(entries)
		for _, e := range entries {
			if isTestKey(e.kid) {
				testKeys = append(testKeys, fmt.Sprintf("test key %q in %s", e.kid, file))
				marked = append(marked, strconv.Quote(e.kid))
			} else if p := validityProblem(e, file); p != "" {
				problems = append(problems, p)
			}
		}
	}
	for _, file := range slices.Sorted(maps.Keys(files)) {
		entries, err := keyIDs(root, file)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: embedded under %s, and %v, so its keys are unknown", file, signDir, err))
			continue
		}
		record(file, entries)
	}
	for _, file := range slices.Sorted(maps.Keys(literals)) {
		record(file+" (source literal)", literals[file])
	}
	if keys == 0 && len(problems) == 0 {
		problems = append(problems, notAssessed)
	}

	label, named := "release key set", ""
	if build.Dev {
		label = "development key set"

		if len(marked) > 0 {
			named = " (" + strings.Join(marked, ", ") + ")"
		}
	} else {
		problems = append(problems, testKeys...)
	}

	if build.Tags != "" {
		label += " with tags " + build.Tags
	}

	count := fmt.Sprintf("%s: %d test keys%s among %d keys in %d embedded files", label, len(testKeys), named, keys, len(files))
	if len(literals) > 0 {
		count += fmt.Sprintf(" and %d source files", len(literals))
	}
	slices.Sort(problems)

	return result{
		id:   "SEC-7",
		text: count + "; a release build embeds no test key, and " + signDir + " and the packages of the module that it reaches import neither os nor syscall",
		ok: fmt.Sprintf("ok, %s; none of the %d packages under %s, nor a package of the module that they reach, imports os or syscall",
			count, len(packages), signDir),
		violations: slices.Compact(problems),
	}
}

// reachedFromSign returns the non-test packages under pkg/sign and every package of the tree that they reach
// through packages of the tree.
func reachedFromSign(g *graph) map[string]bool {
	reached := map[string]bool{}
	var queue []string
	visit := func(id string) {
		if !reached[id] {
			reached[id] = true
			queue = append(queue, id)
		}
	}
	for id := range g.imports {
		if within(id, signPackage) && !isTest(id) {
			visit(id)
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, to := range g.imports[id] {
			if inRoot(g, to) {
				visit(to)
			}
		}
	}
	return reached
}

// checkBuildKeys adds the evidence of the compiled accessors to checkKeys. An inventory without key-set entries
// passes only when the accessors were built and both return no document: the build then provably embeds no key
// (a release before its keys exist verifies no feed). Without that evidence it stays not assessed.
func checkBuildKeys(ctx context.Context, root string, build Build, graphs []*graph) result {
	r := checkKeys(root, build, graphs)
	empty := len(r.violations) == 1 && r.violations[0] == notAssessed
	if len(r.violations) != 0 && !empty {
		return r
	}
	for _, g := range graphs {
		if _, exists := g.imports[signPackage+"/keysets"]; exists {
			problems, none := compiledKeyProblems(ctx, root, build)
			switch {
			case empty && none:
				r.violations = nil
				r.ok += "; compiled key-set accessors return no key set"
			case !empty:
				r.violations = problems
				r.ok += "; compiled key-set accessors inspected"
			}
			break
		}
	}
	return r
}

// Compile the accessors from the inspected tree, rather than inspecting the gate's own linked key sets.
// The probe has the requested tags, bounded output and time, and cannot fetch dependencies. Its output is data.
// none reports that the probe ran and both accessors returned an empty document.
func compiledKeyProblems(ctx context.Context, root string, build Build) (problems []string, none bool) {
	failure := []string{"compiled key-set accessors could not be inspected; key set is not assessed"}
	dir, err := os.MkdirTemp("", "secruna-key-probe-")
	if err != nil {
		return failure, false
	}
	defer func() { _ = os.RemoveAll(dir) }()
	const source = `package main
import ("encoding/json"; "os"; "github.com/secruna/secruna/pkg/sign/keysets")
func main() { if json.NewEncoder(os.Stdout).Encode([2]string{keysets.FeedRoot(), keysets.FeedKeySet()}) != nil { os.Exit(1) } }
`
	file := filepath.Join(dir, "main.go")
	if err := os.WriteFile(file, []byte(source), 0o600); err != nil {
		return failure, false
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stdout, stderr := capped{max: 3 * maxKeyFile}, capped{max: maxKeyFile}
	cmd := exec.CommandContext(ctx, "go", "run", "-tags="+build.Tags, file)
	cmd.Dir, cmd.Stdout, cmd.Stderr = root, &stdout, &stderr
	cmd.Env = append(cmd.Environ(), "GOWORK=off", "GOPROXY=off", "GOSUMDB=off", "GOFLAGS=-mod=readonly",
		"GOENV=off", "GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if cmd.Run() != nil {
		return failure, false
	}
	var docs []string
	if json.Unmarshal(stdout.buf.Bytes(), &docs) != nil || len(docs) != 2 {
		return failure, false
	}
	if docs[0] == "" && docs[1] == "" {
		return []string{"compiled key-set accessors return no key set"}, true
	}
	for i, name := range []string{"FeedRoot", "FeedKeySet"} {
		entries, err := keyEntries([]byte(docs[i]))
		if err != nil || len(docs[i]) > maxKeyFile {
			problems = append(problems, "compiled keysets."+name+" returned no readable key set")
			continue
		}
		for _, e := range entries {
			switch {
			case !isTestKey(e.kid):
				if p := validityProblem(e, "compiled keysets."+name); p != "" {
					problems = append(problems, p)
				}
			case !build.Dev:
				problems = append(problems, fmt.Sprintf("test key %q returned by compiled keysets.%s", e.kid, name))
			}
		}
	}
	return problems, false
}

// The members of the documents that the rule reads (schemas/keyset-v1.schema.json).
func envelopeMembers() []string { return []string{"payloadType", "payload", "signatures"} }
func keySetMembers() []string   { return []string{"schema", "org_id", "issued_at", "note", "keys"} }
func keyMembers() []string {
	return []string{"kid", "alg", "purpose", "public_key", "not_before", "not_after", "revoked_at"}
}

// keyEntry is what the rule reads of one key of a key set.
type keyEntry struct {
	kid, purpose, notBefore, notAfter string
}

// isTestKey reports whether a key id carries the test marker, in any case.
func isTestKey(kid string) bool { return strings.Contains(strings.ToLower(kid), testMarker) }

// keyIDs returns the keys of an embedded file: a key set, or a DSSE envelope whose payload is one. The envelope
// is not verified: the rule asks which keys a build would carry, not whether they are certified. An error never
// carries content of the file.
func keyIDs(root, file string) ([]keyEntry, error) {
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(file)))
	if err != nil {
		return nil, errors.New("it cannot be opened")
	}

	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	_ = f.Close()

	if err != nil || len(data) > maxKeyFile {
		return nil, errNotAKeySet
	}
	return keyEntries(data)
}

// keyIDsIn returns the key ids of a key set or of the DSSE envelope of one.
func keyIDsIn(data []byte) ([]string, error) {
	entries, err := keyEntries(data)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, e.kid)
	}
	return ids, nil
}

// keyEntries reads a key set, or the DSSE envelope of one, at least as strictly as pkg/sign:
// member names are case-sensitive, a repeated or unknown member and data after the document are errors, and an
// envelope has no key-set member beside its payload. So the rule never sees other keys in the bytes than the
// verifier does; where the verifier is laxer, the rule refuses the file.
func keyEntries(data []byte) ([]keyEntry, error) {
	doc, err := strictObject(data, slices.Concat(envelopeMembers(), keySetMembers()))
	if err != nil {
		return nil, err
	}
	if raw, isEnvelope := doc["payload"]; isEnvelope {
		var text string
		if !only(doc, envelopeMembers()) || json.Unmarshal(raw, &text) != nil {
			return nil, errNotAKeySet
		}
		payload, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil, errNotAKeySet
		}
		if doc, err = strictObject(payload, append(keySetMembers(), "version")); err != nil {
			return nil, err
		}
		// CertifyFeedKeys accepts an optional version only in the feed key-set payload. Match splitVersion:
		// absence means zero; a present value must fit a non-negative int, and null is not zero.
		if raw, present := doc["version"]; present {
			var version int
			if string(raw) == "null" || json.Unmarshal(raw, &version) != nil || version < 0 {
				return nil, errNotAKeySet
			}
			delete(doc, "version")
		}
	}
	var (
		schema string
		items  []json.RawMessage
	)
	if !only(doc, keySetMembers()) || json.Unmarshal(doc["schema"], &schema) != nil || schema != keySetSchema ||
		json.Unmarshal(doc["keys"], &items) != nil || len(items) == 0 {
		return nil, errNotAKeySet
	}
	entries := make([]keyEntry, 0, len(items))
	for _, item := range items {
		key, err := strictObject(item, keyMembers())
		if err != nil {
			return nil, err
		}
		var e keyEntry
		for _, m := range []struct {
			name  string
			field *string
		}{{"kid", &e.kid}, {"purpose", &e.purpose}, {"not_before", &e.notBefore}, {"not_after", &e.notAfter}} {
			if raw, present := key[m.name]; present && json.Unmarshal(raw, m.field) != nil {
				return nil, errNotAKeySet
			}
		}
		if e.kid == "" {
			return nil, errNotAKeySet
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// strictObject reads exactly one JSON object whose members are among allowed, each at most once and in that case,
// and returns their values.
func strictObject(data []byte, allowed []string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errNotAKeySet
	}
	members := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		name, isName := t.(string)
		if _, repeated := members[name]; err != nil || !isName || repeated || !slices.Contains(allowed, name) {
			return nil, errNotAKeySet
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil, errNotAKeySet
		}
		members[name] = value
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, errNotAKeySet
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errNotAKeySet
	}
	return members, nil
}

// only reports whether every member of doc is among names.
func only(doc map[string]json.RawMessage, names []string) bool {
	for name := range doc {
		if !slices.Contains(names, name) {
			return false
		}
	}
	return true
}

// validityProblem applies the limits of ADR 0022 to a key that is not a test key: a feed signing
// key is valid for at most 400 days, a feed-root key for at most five years. A key of either purpose without a
// readable validity fails closed. Keys of other purposes have no limit here.
func validityProblem(e keyEntry, where string) string {
	var (
		limit func(time.Time) time.Time
		span  string
	)
	switch e.purpose {
	case "feed":
		limit, span = func(t time.Time) time.Time { return t.AddDate(0, 0, 400) }, "400 days"
	case "feed-root":
		limit, span = func(t time.Time) time.Time { return t.AddDate(5, 0, 0) }, "5 years"
	default:
		return ""
	}
	const layout = "2006-01-02T15:04:05.000Z" // the timestamp format of the key-set schema
	notBefore, errBefore := time.Parse(layout, e.notBefore)
	notAfter, errAfter := time.Parse(layout, e.notAfter)
	switch {
	case errBefore != nil || errAfter != nil || notAfter.Before(notBefore):
		return fmt.Sprintf("key %q of purpose %s in %s has no readable validity", e.kid, e.purpose, where)
	case notAfter.After(limit(notBefore)):
		return fmt.Sprintf("key %q of purpose %s in %s is valid for more than %s", e.kid, e.purpose, where, span)
	}
	return ""
}

// literalKeySets catches key-set documents stored directly in build-selected Go source. Diagnostics name
// the file and key id only; unrelated strings and test source are not treated as key-set documents.
func literalKeySets(root string, sources map[string]bool) (map[string][]keyEntry, []string) {
	docs := map[string][]keyEntry{}
	var problems []string
	for _, file := range slices.Sorted(maps.Keys(sources)) {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := os.Open(filepath.Join(root, filepath.FromSlash(file)))
		if err != nil {
			problems = append(problems, file+": cannot inspect key-set literals")
			continue
		}
		data, err := io.ReadAll(io.LimitReader(f, maxGoFile+1))
		_ = f.Close()
		if err != nil || len(data) > maxGoFile {
			problems = append(problems, file+": cannot inspect key-set literals")
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, data, 0)
		if err != nil {
			problems = append(problems, file+": cannot parse key-set literals")
			continue
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			literal, ok := n.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			value, err := strconv.Unquote(literal.Value)
			if err != nil {
				return false
			}
			entries, err := keyEntries([]byte(value))
			if err != nil {
				return false
			}
			docs[file] = append(docs[file], entries...)
			return false
		})
	}
	return docs, problems
}
