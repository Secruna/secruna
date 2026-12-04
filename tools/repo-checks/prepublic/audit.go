// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/headers"
	"github.com/secruna/secruna/tools/repo-checks/names"
	"github.com/secruna/secruna/tools/repo-checks/ownerids"
)

const (
	// largeBytes is the size above which a file of the history is listed.
	largeBytes = 1 << 20
	// maxScanBytes bounds a blob that is read into memory and the gitleaks
	// report. A larger blob is not scanned and the sections say so.
	maxScanBytes = 64 << 20
	// ownerOffset separates the ordinals of the two lists in one pass.
	ownerOffset = 1 << 20
	inHead      = "yes"
	notInHead   = "no"
	// EnvDocuments carries the list of document classes itself.
	EnvDocuments = "SECRUNA_PREPUBLIC_DOCUMENTS"
	// DefaultDocumentsPath is where that list lives on a developer machine,
	// relative to the home directory.
	DefaultDocumentsPath = ".config/secruna-dev/prepublic-documents.txt"
)

// docEntry is one line of the document list: a file name matched anywhere,
// or a directory (ending in "/") matched below any directory; lower case.
type docEntry struct{ class, name string }

// finding is one row of a section: no list term, no matched text, no secret.
type finding struct {
	commit string // a commit hash
	path   string // as show returns it
	line   int    // 0: the file or the path itself
	what   string
	head   string // inHead, notInHead, or "n/a" and "unknown"
}

// part is one of the seven sections of the report.
type part struct {
	title, looked string
	findings      []finding
	failure       string // why the section could not run: it is then not assessed
	listOnly      bool   // section 7: a list for review that fails nothing
}

func (s *part) fail(format string, args ...any) {
	if s.failure == "" {
		s.failure = fmt.Sprintf(format, args...)
	}
}

// auditor holds what the sections share.
type auditor struct {
	g                     git
	rev                   string
	hist                  *history
	nameTerms, ownerTerms []names.Term
	both                  []names.Term // the two lists, owner ordinals raised by ownerOffset
	listsOK               bool         // false: a list is missing, so no path can be compared with it
	documents             []docEntry
}

// auditRepository runs the seven sections and returns them with the history
// (nil when it could not be read). What cannot run is a failed section.
func auditRepository(ctx context.Context, opts options, d deps) ([]*part, *history) {
	a := auditor{g: git{root: opts.root, env: d.gitEnv}, rev: opts.rev}
	var nameErr, ownerErr, histErr error
	a.nameTerms, nameErr = loadList(opts.namesList, names.EnvList, names.DefaultListPath, d.lists)
	a.ownerTerms, ownerErr = loadList(opts.ownerList, ownerids.EnvList, ownerids.DefaultListPath, d.lists)
	docText, docErr := readList(opts.documentsList, EnvDocuments, DefaultDocumentsPath, d.lists)
	if docErr == nil {
		a.documents, docErr = parseDocuments(docText)
	}
	a.hist, histErr = loadHistory(ctx, a.g, opts.rev)
	a.listsOK = nameErr == nil && ownerErr == nil
	a.both = append(a.both, a.nameTerms...)
	for _, term := range a.ownerTerms {
		term.Ordinal += ownerOffset
		a.both = append(a.both, term)
	}
	inHistory := "every blob, every path and the metadata of every commit of " + opts.rev
	if opts.rev == allRevisions {
		inHistory += ", every ref name and the tagger and message of every annotated tag"
	}
	secrets := &part{title: "Secrets in the history (gitleaks)", looked: "gitleaks over the commits of " + opts.rev +
		" with its built-in default rules: no allow-list, no .gitleaksignore, inline gitleaks:allow comments ignored." +
		" Not covered: binary blobs are not scanned by gitleaks (they are listed in section 7), nor are ref names" +
		" and tag messages (sections 2 and 5 scan those for the lists only)"}
	nameSec := &part{title: "Deny-listed names in the history", looked: inHistory}
	headerSec := &part{title: "Licence headers", looked: "the source files of HEAD"}
	docsSec := &part{title: "Deny-listed names under docs/", looked: "every file under docs/ of HEAD"}
	ownerSec := &part{title: "Owner identifiers in the history", looked: inHistory}
	classSec := &part{title: "Private and hold documents in the history", looked: "every path of " + opts.rev}
	listSec := &part{title: "Large and binary files in the history", looked: "every blob of " + opts.rev, listOnly: true}
	if nameErr != nil {
		nameSec.fail("names deny-list: %v", nameErr)
		docsSec.fail("names deny-list: %v", nameErr)
	}
	if ownerErr != nil {
		ownerSec.fail("owner-identifier list: %v", ownerErr)
	}
	if docErr != nil {
		classSec.fail("document list: %v", docErr)
	}
	if histErr != nil {
		for _, s := range []*part{secrets, nameSec, headerSec, docsSec, ownerSec, classSec, listSec} {
			s.fail("the history could not be read: %v", histErr)
		}
	} else {
		a.secrets(ctx, secrets, d)
		a.walk(ctx, nameSec, ownerSec, classSec, listSec)
		a.tree(ctx, headerSec, docsSec)
	}
	return []*part{secrets, nameSec, headerSec, docsSec, ownerSec, classSec, listSec}, a.hist
}

// loadList finds a list as the names and the owner-identifier checks do: the
// flag, the environment variable when it is set, the file in the home
// directory. The error names no path below the home directory.
func loadList(file, envKey, defaultPath string, env names.Env) ([]names.Term, error) {
	content, err := readList(file, envKey, defaultPath, env)
	if err != nil {
		return nil, err
	}
	return names.Parse(content)
}

// readList returns the text of a list found as loadList describes.
func readList(file, envKey, defaultPath string, env names.Env) (string, error) {
	if content, isSet := env.LookupEnv(envKey); isSet && file == "" {
		return content, nil
	}
	if file == "" {
		home, err := env.HomeDir()
		if err != nil {
			return "", errors.New("list missing: no home directory")
		}
		file = filepath.Join(home, filepath.FromSlash(defaultPath))
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return "", errors.New("list missing: the file cannot be read (default ~/" + defaultPath + ")")
	}
	return string(data), nil
}

// parseDocuments reads lines "private <name>" or "hold <name>"; blank lines
// and lines starting with "#" are skipped. A name is a file name or a
// directory ending in "/", never a path to one file. An error names the line
// number only, and a list without an entry is an error.
func parseDocuments(text string) ([]docEntry, error) {
	var list []docEntry
	for number, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		class, name, _ := strings.Cut(line, " ")
		name = strings.ToLower(strings.TrimSpace(name))
		file := strings.TrimSuffix(name, "/")
		if (class != "private" && class != "hold") || file == "" || strings.HasPrefix(file, "/") ||
			(!strings.HasSuffix(name, "/") && strings.Contains(name, "/")) {
			return nil, fmt.Errorf("line %d is not %q or %q", number+1, "private <name>", "hold <name>")
		}
		list = append(list, docEntry{class: class + " class", name: name})
	}
	if len(list) == 0 {
		return nil, errors.New("the list has no entry")
	}
	return list, nil
}

// show returns the path as the report prints it: not at all when it matches
// a list term or when a list is missing. Content of the repository is data:
// what would break the table becomes "?".
func (a auditor) show(file string) string {
	switch {
	case !a.listsOK:
		return "(path withheld: a list is missing)"
	case len(names.Match(a.both, file)) > 0:
		return "(path withheld: it matches a list term)"
	default:
		return "`" + cell(file) + "`"
	}
}

func headColumn(in bool) string {
	if in {
		return inHead
	}
	return notInHead
}

// isHash reports whether text can be a commit hash and nothing else.
func isHash(text string) bool {
	return len(text) >= 7 && strings.Trim(text, "0123456789abcdef") == ""
}

// secrets is section 1. Of a gitleaks finding it reads the rule, the file,
// the line and the commit; the fields Secret and Match are never decoded.
func (a auditor) secrets(ctx context.Context, s *part, d deps) {
	report, err := d.gitleaks(ctx, a.g.root, a.rev)
	if err != nil {
		s.fail("gitleaks did not run: %v", err)
		return
	}
	var leaks []struct {
		RuleID, File, Commit string
		StartLine            int
	}
	if !bytes.HasPrefix(bytes.TrimSpace(report), []byte("[")) || json.Unmarshal(report, &leaks) != nil {
		s.fail("the gitleaks report is not a JSON list")
		return
	}
	for _, found := range leaks {
		if !isHash(found.Commit) || found.File == "" || found.RuleID == "" {
			s.fail("a gitleaks finding has no commit, file or rule")
			continue
		}
		// An unchanged blob proves presence; a changed blob cannot prove absence.
		head := "unknown"
		if blob, err := a.g.line(ctx, "rev-parse", "--verify", "--quiet", found.Commit+":"+found.File); err == nil && a.hist.headBlobs[blob] {
			head = inHead
		}
		s.findings = append(s.findings, finding{
			commit: found.Commit, path: a.show(found.File), line: found.StartLine, what: "rule " + found.RuleID, head: head,
		})
	}
}

// walk fills the sections that read the history: names, owner identifiers,
// document classes, and the list of large and binary files. A path and a
// blob are looked at once, at the oldest commit that holds them.
func (a auditor) walk(ctx context.Context, nameSec, ownerSec, classSec, listSec *part) {
	for _, c := range a.hist.commits {
		a.match(nameSec, ownerSec, strings.NewReader(c.meta), finding{commit: c.hash, path: "(commit metadata)", head: "n/a"})
	}
	// A pushed ref publishes its name and, for an annotated tag, the tagger
	// and the message. The name is a text of one line; a tag text is apart.
	for _, r := range a.hist.refs {
		at := finding{commit: r.object, path: "ref " + a.show(r.name), head: "n/a"}
		a.match(nameSec, ownerSec, strings.NewReader(r.name), at)
		if r.tag != "" {
			a.match(nameSec, ownerSec, strings.NewReader(r.tag), at)
		}
	}
	var blobs []string
	firstSeen, seenPath := map[string]entry{}, map[string]bool{}
	for _, e := range a.hist.entries {
		if _, seen := firstSeen[e.blob]; !seen && e.blob != "" {
			firstSeen[e.blob] = e
			blobs = append(blobs, e.blob)
		}
		if seenPath[e.path] {
			continue
		}
		seenPath[e.path] = true
		at := finding{commit: e.commit, path: a.show(e.path), head: headColumn(a.hist.headPaths[e.path])}
		if e.blob == "" {
			at.what = "submodule: a commit of another repository, its content is not scanned"
			listSec.findings = append(listSec.findings, at)
		}
		for _, ordinal := range names.Match(a.both, e.path) {
			if ordinal > ownerOffset {
				at.what = fmt.Sprintf("file name: owner identifier #%d (blob %.12s)", ordinal-ownerOffset, e.blob)
				ownerSec.findings = append(ownerSec.findings, at)
			} else {
				at.what = fmt.Sprintf("file name: deny-list term #%d (blob %.12s)", ordinal, e.blob)
				nameSec.findings = append(nameSec.findings, at)
			}
		}
		if at.what = a.documentClass(e.path); at.what != "" {
			classSec.findings = append(classSec.findings, at)
		}
	}
	err := a.g.eachBlob(ctx, blobs, func(blob string, size int64, content io.Reader) error {
		e := firstSeen[blob]
		at := finding{commit: e.commit, path: a.show(e.path), head: headColumn(a.hist.headBlobs[blob])}
		data, err := io.ReadAll(io.LimitReader(content, maxScanBytes))
		if err != nil {
			return fmt.Errorf("read blob %s: %w", blob, err)
		}
		var kinds []string
		if size > largeBytes {
			kinds = append(kinds, "larger than 1 MiB")
		}
		if isBinary(data) {
			kinds = append(kinds, "binary")
		}
		if len(kinds) > 0 {
			at.what = fmt.Sprintf("%s (%d bytes)", strings.Join(kinds, ", "), size)
			listSec.findings = append(listSec.findings, at)
		}
		if size > maxScanBytes {
			nameSec.fail("a blob above %d bytes was not scanned (it is listed in section 7)", maxScanBytes)
			ownerSec.fail("a blob above %d bytes was not scanned (it is listed in section 7)", maxScanBytes)
			return nil
		}
		a.match(nameSec, ownerSec, bytes.NewReader(data), at)
		return nil
	})
	if err != nil {
		for _, s := range []*part{nameSec, ownerSec, listSec} {
			s.fail("the blobs could not be read: %v", err)
		}
	}
}

// match scans a text for the terms of both lists and adds a finding per
// matching line and term to the section of the list.
func (a auditor) match(nameSec, ownerSec *part, text io.Reader, at finding) {
	hits, err := names.ScanText(a.both, "", text)
	if err != nil {
		nameSec.fail("a text could not be scanned")
		ownerSec.fail("a text could not be scanned")
		return
	}
	for _, hit := range hits {
		at.line = hit.Line
		if hit.Ordinal > ownerOffset {
			at.what = fmt.Sprintf("owner identifier #%d", hit.Ordinal-ownerOffset)
			ownerSec.findings = append(ownerSec.findings, at)
		} else {
			at.what = fmt.Sprintf("deny-list term #%d", hit.Ordinal)
			nameSec.findings = append(nameSec.findings, at)
		}
	}
}

// documentClass names the class of a path that must not be committed, from
// the supplied list, so that the names stay out of this repository: the hold
// class waits for the owner's release of each document, the private class
// never enters. A document is found by its file name or its directory below
// any directory, because a copy keeps its name. "" is every other path.
func (a auditor) documentClass(file string) string {
	file = "/" + strings.ToLower(file)
	for _, d := range a.documents {
		isDir := strings.HasSuffix(d.name, "/")
		if (isDir && strings.Contains(path.Dir(file)+"/", "/"+d.name)) || (!isDir && path.Base(file) == d.name) {
			return d.class
		}
	}
	return ""
}

// tree reads committed blobs, so local edits cannot conceal a published finding.
func (a auditor) tree(ctx context.Context, headerSec, docsSec *part) {
	var files []entry
	var blobs []string
	for _, e := range a.hist.headEntries {
		_, source := headers.Expected(e.path)
		if source || strings.HasPrefix(e.path, "docs/") {
			files = append(files, e)
			blobs = append(blobs, e.blob)
		}
	}
	checked, documents, index := 0, 0, 0
	err := a.g.eachBlob(ctx, blobs, func(_ string, size int64, content io.Reader) error {
		e := files[index]
		index++
		if size > maxScanBytes {
			return errors.New("a committed file exceeds the scan limit")
		}
		data, err := io.ReadAll(content)
		if err != nil {
			return fmt.Errorf("read committed file: %w", err)
		}
		at := finding{commit: a.hist.head, path: a.show(e.path), head: inHead}
		if want, ok := headers.Expected(e.path); ok {
			checked++
			got, err := headers.Identifier(bytes.NewReader(data))
			if err != nil {
				return fmt.Errorf("read committed header: %w", err)
			}
			if got != want {
				at.what = fmt.Sprintf("SPDX identifier %.40q, want %q", got, want)
				headerSec.findings = append(headerSec.findings, at)
			}
		}
		if strings.HasPrefix(e.path, "docs/") && docsSec.failure == "" {
			documents++
			hits, err := names.ScanText(a.nameTerms, "", bytes.NewReader(data))
			if err != nil {
				return errors.New("a document could not be scanned")
			}
			for _, ordinal := range names.Match(a.nameTerms, e.path) {
				at.what = fmt.Sprintf("file name: deny-list term #%d", ordinal)
				docsSec.findings = append(docsSec.findings, at)
			}
			for _, hit := range hits {
				at.line, at.what = hit.Line, fmt.Sprintf("deny-list term #%d", hit.Ordinal)
				docsSec.findings = append(docsSec.findings, at)
			}
		}
		return nil
	})
	if err != nil {
		headerSec.fail("committed files could not be assessed: %v", err)
		docsSec.fail("committed files could not be assessed: %v", err)
	}
	if headerSec.looked = fmt.Sprintf("%d source files of HEAD", checked); checked == 0 {
		headerSec.fail("no source file found")
	}
	if docsSec.looked = fmt.Sprintf("%d files under docs/ of HEAD", documents); documents == 0 {
		docsSec.fail("no file under docs/")
	}
}
