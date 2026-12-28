// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"cmp"
	"context"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the git object-name format, not a security primitive.
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/pkg/schema"
)

// ErrPipeline means that Options names no pipeline: nothing would be scanned.
var ErrPipeline = errors.New("github: a run needs a pipeline")

// ErrVersion means that Options name a state file but no scanner version:
// results of another version could be reused.
var ErrVersion = errors.New("github: a run with a state file needs the scanner version")

// ErrTarget means that Options name both an organisation and repositories.
var ErrTarget = errors.New("github: a run scans an organisation or named repositories, not both")

// ErrNotFetched means that a file is, or may be, in the repository, but
// organisation mode does not fetch its content: it is over MaxBlob, a
// symbolic link, or not listed by a truncated tree. Its content is unknown,
// which is not the absence that fs.ErrNotExist reports.
var ErrNotFetched = errors.New("github: the content of the file is not fetched")

// ErrContentChanged means that a fetched file is not the blob that the tree
// lists: the API gave other content for the commit or, when the commit is not
// known, the default branch moved after the tree was read.
var ErrContentChanged = errors.New("github: a fetched file is not the one the tree lists")

const (
	reasonUnsupported = "unsupported_in_mode"
	reasonTruncated   = "tree_truncated"
	reasonUnparsed    = "input_unparsed"
	maxSettings       = 64 << 10 // the answer of the workflow-permissions endpoint
	permissionsHeader = "X-Accepted-GitHub-Permissions"
)

// warning is a diagnostic of organisation mode about one repository.
func warning(code, unit, message string) schema.Diagnostic {
	return schema.Diagnostic{Code: code, Class: "warning", Unit: unit, Message: message}
}

// failure is the diagnostic of a repository that was not assessed because of
// err. Its message is one of a fixed list: the text of err may hold names or
// text of an answer.
func failure(unit string, err error) schema.Diagnostic {
	cause := "the scan stopped on an internal error"
	switch {
	case errors.Is(err, ErrContentChanged):
		cause = "the content of a file is not the one the tree lists"
	case errors.Is(err, ErrTooLarge):
		cause = "an answer of the API is over the size limit"
	case errors.Is(err, ErrStatus):
		cause = "the API answered with an error or without the content asked for"
	case errors.Is(err, ErrRequest):
		cause = "a request to the API failed"
	case errors.Is(err, ErrName):
		cause = "a name of the repository has characters outside the accepted set"
	case errors.Is(err, discover.ErrMemPath):
		cause = "the paths of the tree collide"
	}
	return schema.Diagnostic{Code: "github_repository_failed", Class: "error", Unit: unit, Message: cause + "; the repository was not assessed"}
}

// usable reports whether the in-memory tree can hold the file at p. A name
// that is not UTF-8 arrives with U+FFFD in place of its bytes: the file
// cannot be asked for, and two such names may look the same.
func usable(p string) bool {
	return discover.UsableMemPath(p) && !strings.ContainsRune(p, utf8.RuneError)
}

// Unit is one repository as the pipeline receives it, none of it on disk.
type Unit struct {
	// ID is github.com/<owner>/<repo>, or the Enterprise Server host instead.
	ID string
	// Source is the tree of the default branch with the content of the files
	// a scan reads; every file of it is tracked.
	Source *discover.MemSource
	// Truncated: the API cut the tree, so a path that Source does not hold
	// may still be a file of the repository.
	Truncated bool
	// WorkflowPermissions is default_workflow_permissions ("read" or
	// "write"), or "" when unknown (not asked for, or the token may not read
	// it): unknown is never "read".
	WorkflowPermissions string
	// ReadFile reads as Source.ReadFile does and also fetches into memory a
	// listed file that is no candidate (a script or local action that a
	// configuration file names). It is safe for concurrent use, and a failed
	// fetch fails the repository.
	ReadFile func(name string, limit int64) ([]byte, error)
	// Tracked is the git state of a path by the tree: true when the tree
	// lists it (a symbolic link too), unknown when a truncated tree may not
	// list it, false otherwise. nil leaves it to the pipeline.
	Tracked func(name string) gitindex.Tracked
}

// listedWhole reports whether a truncated tree lists the top-level
// directory top entirely: one of the configuration directories.
func listedWhole(top string) bool {
	return slices.Contains([]string{".github", ".claude", ".cursor", ".codex", ".vscode", ".devcontainer"}, top)
}

// follower fetches the files of a tree that the scan stages follow by name
// and keeps them until the repository is done.
type follower struct {
	src       *discover.MemSource               // the candidates, fetched already
	blobs     map[string]Entry                  // the blob entries of the tree by path
	truncated bool                              // the API cut the tree
	get       func(name string) ([]byte, error) // fetches one file
	mu        sync.Mutex                        // guards got and err, and makes fetches serial
	got       map[string][]byte                 // the files fetched so far by path
	err       error                             // the first failed fetch
}

func newFollower(tree Tree, src *discover.MemSource, get func(string) ([]byte, error)) *follower {
	f := &follower{src: src, blobs: map[string]Entry{}, truncated: tree.Truncated, get: get, got: map[string][]byte{}}
	for _, e := range tree.Entries {
		if e.Type == "blob" {
			f.blobs[e.Path] = e
		}
	}
	return f
}

// complete reports whether the tree lists every file that could be at name:
// it is not truncated, or name is at the top level or below a directory
// that a truncated tree lists entirely.
func (f *follower) complete(name string) bool {
	top, _, nested := strings.Cut(name, "/")
	return !f.truncated || !nested || listedWhole(top)
}

func (f *follower) tracked(name string) gitindex.Tracked {
	switch _, ok := f.blobs[name]; {
	case ok:
		return gitindex.TrackedTrue
	case f.complete(name):
		return gitindex.TrackedFalse
	}
	return gitindex.TrackedUnknown
}

func (f *follower) read(name string, limit int64) ([]byte, error) {
	if data, err := f.src.ReadFile(name, limit); err == nil {
		return data, nil
	}
	e, ok := f.blobs[name]
	switch {
	case !ok && f.complete(name):
		return nil, fmt.Errorf("github: file of the tree: %w", fs.ErrNotExist)
	case !ok:
		return nil, fmt.Errorf("%w: the truncated tree does not list it", ErrNotFetched)
	case e.Mode == "120000":
		return nil, fmt.Errorf("%w: a symbolic link", ErrNotFetched)
	case !usable(name):
		return nil, fmt.Errorf("%w: its name cannot be used", ErrNotFetched)
	case e.Size > MaxBlob:
		return nil, fmt.Errorf("%w: over the size limit", ErrNotFetched)
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	data, ok := f.got[name]
	if !ok {
		var err error
		if data, err = f.get(name); err == nil && !sameBlob(e.SHA, data) {
			err = ErrContentChanged
		}
		if err != nil {
			f.err = cmp.Or(f.err, err)
			return nil, err
		}
		f.got[name] = data
	}
	return data[:min(int64(len(data)), limit+1)], nil
}

// sameBlob reports whether content is the git blob named id (SHA-1, or
// SHA-256 in a repository of that object format).
func sameBlob(id string, content []byte) bool {
	h := sha1.New() //nolint:gosec // G401: git object names are SHA-1 in SHA-1 repositories; this is no security primitive.
	if len(id) == 2*sha256.Size {
		h = sha256.New()
	}
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(content))
	_, _ = h.Write(content)
	return strings.EqualFold(id, hex.EncodeToString(h.Sum(nil)))
}

// RepoResult is the result of one repository and what the state file keeps:
// findings and the records of the result, never file content.
type RepoResult struct {
	// Findings are the findings with their final severity.
	Findings []schema.Finding `json:"findings"`
	// Inventory is the JSON document of the pipeline about the configuration
	// files it saw; it names them and holds no content.
	Inventory json.RawMessage `json:"inventory,omitempty"`
	// NotAssessed are the rules, files and patterns without an answer.
	NotAssessed []schema.NotAssessed `json:"not_assessed,omitempty"`
	// Diagnostics are the warnings and errors about the repository.
	Diagnostics []schema.Diagnostic `json:"diagnostics,omitempty"`
	// IncompleteReason names the limit that stopped the scan of the
	// repository: the findings are then those made before it. It is empty
	// for a whole result.
	IncompleteReason string `json:"incomplete_reason,omitempty"`
}

// Pipeline runs the scan stages after discovery over one repository held in
// memory; the scan engine provides it. A result with an IncompleteReason makes
// the repository incomplete and keeps its findings. Findings of SCN-304 and SCN-707 are
// dropped from its result: organisation mode reports them as not assessed.
type Pipeline func(ctx context.Context, u Unit) (RepoResult, error)

// Options configure a run of organisation mode: Org or Repos, and Pipeline.
type Options struct {
	// Org is the organisation whose repositories are listed and scanned.
	Org string
	// Repos are single repositories, each as owner/name, to scan instead of
	// an organisation. Letter case and repetitions do not count, and Filter
	// does not apply: a repository that the caller names is scanned.
	Repos []string
	// Filter selects repositories of the listing.
	Filter Filter
	// Settings asks for the Actions workflow permissions of each repository
	// (needs Administration: read).
	Settings bool
	// Extra are the other scan flags that change findings, for the flag set
	// of the state file.
	Extra []string
	// ResumeFile is the state file; "" keeps no state.
	ResumeFile string
	// Progress gets one line per repository unless Quiet; nil gets none. The
	// caller passes standard error.
	Progress io.Writer
	// Quiet turns the progress lines off.
	Quiet bool
	// Pipeline runs the scan stages over each repository; required.
	Pipeline Pipeline
	// Version is the version of the scanner and its rule catalogue, required
	// with a state file: results of another version are not reused.
	Version string
}

// Outcome is one repository of a run.
type Outcome struct {
	// Repo is the repository as the API describes it.
	Repo Repo
	// Unit is the id of its unit (Unit.ID).
	Unit string
	// SHA is the commit that was scanned; "" when it is not known, when the
	// repository has no commit and when its tree could not be read.
	SHA string
	// Status is StatusDone, StatusIncomplete or StatusFailed. Only a done
	// repository was assessed as a whole: a failed one has no findings and an
	// incomplete one at most those made before a limit, which does not mean
	// that it is clean. A diagnostic or Result.IncompleteReason names the
	// cause.
	Status string
	// Resumed: the result comes from the state file, because the default
	// branch still has the commit SHA; nothing was fetched.
	Resumed bool
	// Result is what the scan found.
	Result RepoResult
}

// Result is the outcome of a run: the repositories in listing order (by
// name) and the records of the run itself.
type Result struct {
	// Repos are the repositories finished so far.
	Repos []Outcome
	// NotAssessed are the records of the run that belong to no repository.
	NotAssessed []schema.NotAssessed
	// Complete is false when a repository is not done or the run stopped
	// early.
	Complete bool
}

// named returns the repositories that names lists as owner/name, sorted as a
// listing is, each once. HEAD stands for the default branch, whose name only
// the API knows.
func named(names []string) ([]Repo, error) {
	out := make([]Repo, 0, len(names))
	for _, n := range names {
		owner, repo, _ := strings.Cut(n, "/")
		if !name(owner) || !name(repo) {
			return nil, ErrName
		}
		out = append(out, Repo{Owner: owner, Name: repo, DefaultBranch: "HEAD"})
	}
	fold := func(a, b Repo) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(strings.ToLower(a.Owner), strings.ToLower(b.Owner)))
	}
	slices.SortStableFunc(out, fold)
	return slices.CompactFunc(out, func(a, b Repo) bool { return fold(a, b) == 0 }), nil
}

// targets returns the repositories of a run: the named ones, or the listing
// of the organisation.
func (c *Client) targets(ctx context.Context, o Options) ([]Repo, error) {
	switch {
	case len(o.Repos) == 0:
		repos, _, err := c.ListRepos(ctx, o.Org, o.Filter)
		return repos, err
	case o.Org != "":
		return nil, ErrTarget
	}
	return named(o.Repos)
}

// Scan scans the repositories of an organisation, or the named ones, without a
// clone, one after the other: tree, candidate files by the repository rows of
// the discovery table, their content into memory, the pipeline, the state
// file. The commits of the default branches are asked for up to 100
// repositories at once, and every request for a repository names its commit:
// a push during the run changes nothing. A repository recorded as done at the
// commit it has now costs no request of its own. One whose commit the lookup
// does not tell is scanned at the branch, and its result is not reused.
// When the context ends, the repositories finished so far are returned with
// its error; the state file holds them, so the next run continues after them.
func (c *Client) Scan(ctx context.Context, o Options) (Result, error) {
	if o.Pipeline == nil {
		return Result{}, ErrPipeline
	}
	if o.ResumeFile != "" && o.Version == "" {
		return Result{}, ErrVersion
	}
	w, err := discover.NewWalker(discover.WalkConfig{Patterns: discover.RepoPatterns(discover.Table()), Tracked: discover.AllTracked})
	if err != nil {
		return Result{}, fmt.Errorf("github: compile the discovery table: %w", err)
	}
	repos, err := c.targets(ctx, o)
	if err != nil {
		return Result{}, err
	}

	st := loadState(o.ResumeFile, c.FlagSet(o))
	res := Result{Repos: make([]Outcome, 0, len(repos)), NotAssessed: []schema.NotAssessed{
		{Unit: "user", Reason: reasonUnsupported, Detail: "user-scope locations are not read in organisation mode"},
	}}
	for i := range repos {
		// Late, so that the commits are not those of the start of a long run.
		// A failed lookup leaves them unknown; the end of the context is
		// reported by scanRepo.
		if i%commitBatch == 0 {
			batch := repos[i:min(i+commitBatch, len(repos))]
			if known, err := c.Commits(ctx, batch); err == nil {
				copy(batch, known)
			}
		}
		out, err := c.scanRepo(ctx, w, repos[i], o, st)
		if err != nil {
			return res, err
		}
		r := out.Repo
		res.Repos = append(res.Repos, out)
		note := out.Status
		if out.Status == StatusDone {
			note = fmt.Sprintf("%d findings", len(out.Result.Findings))
		}
		if !out.Resumed && o.ResumeFile != "" {
			rec := repoState{SHA: out.SHA, Status: out.Status}
			if out.Status == StatusDone {
				rec.Result = &out.Result
			}
			st.Repos[r.Owner+"/"+r.Name] = rec
			if err := st.save(o.ResumeFile); err != nil {
				return res, err
			}
		}
		if o.Progress != nil && !o.Quiet {
			_, _ = fmt.Fprintf(o.Progress, "[%d/%d] %s/%s ... %s\n", i+1, len(repos), r.Owner, r.Name, note)
		}
	}
	res.Complete = !slices.ContainsFunc(res.Repos, func(out Outcome) bool { return out.Status != StatusDone })
	return res, nil
}

// scanRepo scans one repository. Its error is the context's; every other
// failure is the status of the outcome, which then has no findings and a
// diagnostic with the cause. A repository without a commit is scanned as an
// empty tree.
func (c *Client) scanRepo(ctx context.Context, w *discover.Walker, r Repo, o Options, st state) (Outcome, error) {
	if err := ctx.Err(); err != nil {
		return Outcome{}, err
	}
	host := "github.com" // the unit id names the client's host
	if c.host != publicHost {
		host, _, _ = strings.Cut(strings.ToLower(c.host), ":")
	}
	out := Outcome{Repo: r, Unit: host + "/" + r.Owner + "/" + r.Name}
	if prev, ok := st.done(r.Owner+"/"+r.Name, r.Commit); ok && hasCopilotRecord(*prev, out.Unit) {
		out.SHA, out.Status, out.Resumed, out.Result = r.Commit, StatusDone, true, *prev
		return out, nil
	}

	tree, err := c.Tree(ctx, r)
	empty := errors.Is(err, ErrEmptyRepository)
	if err == nil || empty {
		if !empty {
			out.SHA = r.Commit
		}
		out.Result, err = c.scanTree(ctx, w, r, tree, out.Unit, o)
	}
	switch {
	case err == nil && out.Result.IncompleteReason != "":
		out.Status = StatusIncomplete
	case err == nil:
		out.Status = StatusDone
		if empty {
			out.Result.Diagnostics = append(out.Result.Diagnostics, schema.Diagnostic{
				Code: "github_repository_empty", Class: "info", Unit: out.Unit, Message: "the repository has no commit; there was no file to scan",
			})
		}
	case ctx.Err() != nil:
		return Outcome{}, ctx.Err()
	case errors.Is(err, ErrRateLimited):
		out.Status, out.Result = StatusIncomplete, RepoResult{Diagnostics: []schema.Diagnostic{
			warning("github_rate_limited", out.Unit, "the rate limit of the API stopped the scan of this repository; it was not assessed"),
		}}
	default:
		out.Status, out.Result = StatusFailed, RepoResult{Diagnostics: []schema.Diagnostic{failure(out.Unit, err)}}
	}
	return out, nil
}

// unseenPatterns returns, sorted and without duplicates, the repository rows
// that a truncated tree cannot answer: those below a directory that Tree does
// not list entirely then, such as the depth-bounded "**" row of AGENTS.md.
func unseenPatterns() []string {
	var out []string
	for _, row := range discover.Table() {
		p := row.Path.Linux
		top, _, nested := strings.Cut(p, "/")
		if row.Base == discover.BaseRepo && row.NotRead == "" && nested && !listedWhole(top) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// scanTree selects the candidates of a tree, fetches them into memory, runs
// the pipeline and adds the records of organisation mode. A file whose name
// the in-memory tree cannot hold is left out and counted in a record; a
// symbolic link or a submodule where a scan looks for configuration has a
// record of its own, because its content is unknown and not absent.
func (c *Client) scanTree(ctx context.Context, w *discover.Walker, r Repo, tree Tree, unit string, o Options) (RepoResult, error) {
	files, unusable := make([]discover.MemFile, 0, len(tree.Entries)), 0
	var unread []schema.NotAssessed
	for _, e := range tree.Entries {
		if e.Type == "tree" {
			continue
		}
		if !usable(e.Path) {
			unusable++
			continue
		}
		// A symbolic link (mode 120000) and a submodule are no regular files.
		if e.Type != "blob" || e.Mode == "120000" {
			detail := "a submodule; organisation mode does not read its files"
			if e.Type == "blob" {
				detail = "a symbolic link; organisation mode does not read its target"
			}
			unread = append(unread, schema.NotAssessed{Unit: unit, Path: e.Path, Reason: reasonUnparsed, Detail: detail})
			continue
		}
		f := discover.MemFile{Path: e.Path, Size: e.Size}
		if e.Mode == "100755" {
			f.Mode = 0o755
		}
		files = append(files, f)
	}
	listed, err := discover.NewMemSource(files)
	if err != nil {
		return RepoResult{}, fmt.Errorf("github: tree of the repository: %w", err)
	}

	unread = slices.DeleteFunc(unread, func(n schema.NotAssessed) bool { return !w.Looks(listed, n.Path) })

	// The walk names what it would read: no blob over MaxBlob, its size limit.
	wanted, err := w.Wanted(ctx, listed)
	if err != nil {
		return RepoResult{}, fmt.Errorf("github: select the candidates: %w", err)
	}
	if len(wanted) > 0 {
		blobs, err := c.Blobs(ctx, r, r.ref(), wanted)
		if err != nil {
			return RepoResult{}, err
		}
		// Without a known commit the blobs are fetched at the branch, which
		// may have moved since the tree was read: content that is not the
		// listed blob fails.
		for i, e := range tree.Entries {
			if b, ok := blobs[e.Path]; ok && !sameBlob(e.SHA, b) {
				return RepoResult{}, fmt.Errorf("github: candidate %d of the tree: %w", i, ErrContentChanged)
			}
		}
		for i := range files {
			if b, ok := blobs[files[i].Path]; ok {
				files[i].Content = append([]byte{}, b...)
			}
		}
	}
	src, err := discover.NewMemSource(files)
	if err != nil {
		return RepoResult{}, fmt.Errorf("github: tree of the repository: %w", err)
	}

	follow := newFollower(tree, src, func(name string) ([]byte, error) {
		blobs, err := c.Blobs(ctx, r, r.ref(), []string{name})
		if b, ok := blobs[name]; err == nil && ok {
			return b, nil
		}
		return nil, fmt.Errorf("github: file followed by name: %w", cmp.Or(err, ErrStatus))
	})
	u := Unit{ID: unit, Source: src, Truncated: tree.Truncated, ReadFile: follow.read, Tracked: follow.tracked}

	var diags []schema.Diagnostic
	if o.Settings {
		perm, denied, err := c.workflowPermissions(ctx, r)
		if err != nil {
			return RepoResult{}, err
		}
		if u.WorkflowPermissions = perm; denied {
			diags = append(diags, warning("github_permission_missing", unit, "the token may not read the Actions settings (Administration: read); the default workflow permission is unknown"))
		}
	}

	res, err := o.Pipeline(ctx, u)
	if err = cmp.Or(err, follow.err, ctx.Err()); err != nil {
		return RepoResult{}, fmt.Errorf("github: scan of the repository: %w", err)
	}
	// SCN-304 needs the user scope and SCN-707 the installed clients; the
	// user-scope part of SCN-702 has no file here.
	local := func(id string) bool { return id == "SCN-304" || id == "SCN-707" }
	res.Findings = slices.DeleteFunc(res.Findings, func(f schema.Finding) bool { return local(f.RuleID) })
	res.NotAssessed = slices.DeleteFunc(res.NotAssessed, func(n schema.NotAssessed) bool { return local(n.RuleID) })
	res.NotAssessed = append(res.NotAssessed,
		schema.NotAssessed{RuleID: "SCN-304", Unit: unit, Reason: reasonUnsupported},
		copilotAgentConfig(unit),
		schema.NotAssessed{RuleID: "SCN-702", Unit: unit, Reason: reasonUnsupported, Detail: "user-scope part"},
		schema.NotAssessed{RuleID: "SCN-707", Unit: unit, Reason: reasonUnsupported},
	)
	res.NotAssessed = append(res.NotAssessed, unread...)
	if unusable > 0 {
		res.NotAssessed = append(res.NotAssessed, schema.NotAssessed{
			Unit: unit, Reason: reasonUnparsed, Detail: fmt.Sprintf("files with a name that cannot be used: %d", unusable),
		})
	}
	if tree.Truncated {
		diags = append(diags, warning("github_tree_truncated", unit, "the API truncated the tree; only the top level and the configuration directories were listed"))
		for _, p := range unseenPatterns() {
			res.NotAssessed = append(res.NotAssessed, schema.NotAssessed{Unit: unit, Path: p, Reason: reasonTruncated})
		}
	}
	res.Diagnostics = append(res.Diagnostics, diags...)
	return res, nil
}

// workflowPermissions asks for default_workflow_permissions. A 403 that names
// the accepted permissions is a missing permission: denied is true, the value
// unknown, and it is not retried. Any other 403 or 429 is a rate limit, sent
// again under its rules. A value other than "read" or "write" is an error.
func (c *Client) workflowPermissions(ctx context.Context, r Repo) (perm string, denied bool, err error) {
	build := func() (*http.Request, error) {
		u := c.rest + "/repos/" + r.Owner + "/" + r.Name + "/actions/permissions/workflow"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err == nil {
			req.Header.Set("Accept", acceptJSON)
		}
		return req, err
	}
	if err := c.lim.acquire(ctx, resourceCore); err != nil {
		return "", false, err
	}
	status, header, body, err := c.once(epContents, maxSettings, build)
	c.lim.release(resourceCore, header, 0)
	limited := status == http.StatusTooManyRequests || (status == http.StatusForbidden && header.Get(permissionsHeader) == "")
	if err == nil && limited {
		status, header, body, err = c.do(ctx, epContents, maxSettings, build)
	}
	var ans struct {
		Default string `json:"default_workflow_permissions"`
	}
	switch {
	case err != nil:
		return "", false, err
	case status == http.StatusForbidden && header.Get(permissionsHeader) != "":
		return "", true, nil
	case status != http.StatusOK || json.Unmarshal(body, &ans) != nil || (ans.Default != "read" && ans.Default != "write"):
		return "", false, fmt.Errorf("%w: workflow permissions: status %d", ErrStatus, status)
	}
	return ans.Default, false, nil
}
