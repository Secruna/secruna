// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/pkg/schema"
)

// ErrPipeline means that Options names no pipeline: nothing would be scanned.
var ErrPipeline = errors.New("github: a run needs a pipeline")

const (
	reasonUnsupported = "unsupported_in_mode"
	reasonTruncated   = "tree_truncated"
	maxSettings       = 64 << 10 // the answer of the workflow-permissions endpoint
	permissionsHeader = "X-Accepted-GitHub-Permissions"
)

// warning is a diagnostic of organisation mode about one repository.
func warning(code, unit, message string) schema.Diagnostic {
	return schema.Diagnostic{Code: code, Class: "warning", Unit: unit, Message: message}
}

// Unit is one repository as the pipeline receives it, none of it on disk. ID
// is github.com/<owner>/<repo>, or the Enterprise Server host instead. Source
// is the tree of the default branch with the content of the files a scan
// reads; every file of it is tracked. When Truncated, a path that Source does
// not hold may still be a file of the repository. WorkflowPermissions is
// default_workflow_permissions ("read" or "write"), or "" when unknown (not
// asked for, or the token may not read it): unknown is never "read". ReadFile
// reads as Source.ReadFile does and also fetches into memory a listed file
// that is no candidate (a script or local action that a configuration file
// names); it is safe for concurrent use, and a failed fetch fails the
// repository.
type Unit struct {
	ID                  string
	Source              *discover.MemSource
	Truncated           bool
	WorkflowPermissions string
	ReadFile            func(name string, limit int64) ([]byte, error)
}

// follower fetches the files of a tree that the scan stages follow by name
// and keeps them until the repository is done; err is the first failed fetch.
type follower struct {
	src *discover.MemSource
	get func(name string) ([]byte, error)
	mu  sync.Mutex
	got map[string][]byte
	err error
}

func (f *follower) read(name string, limit int64) ([]byte, error) {
	if data, err := f.src.ReadFile(name, limit); err == nil {
		return data, nil
	}
	if fi, err := f.src.Lstat(name); err != nil || fi.IsDir() || fi.Size() > MaxBlob {
		return nil, fmt.Errorf("github: file of the tree: %w", fs.ErrNotExist)
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	data, ok := f.got[name]
	if !ok {
		var err error
		if data, err = f.get(name); err != nil {
			f.err = cmp.Or(f.err, err)
			return nil, err
		}
		f.got[name] = data
	}
	return data[:min(int64(len(data)), limit+1)], nil
}

// RepoResult is the result of one repository and what the state file keeps:
// findings and the records of the result, never file content.
type RepoResult struct {
	Findings    []schema.Finding     `json:"findings"`
	Inventory   json.RawMessage      `json:"inventory,omitempty"`
	NotAssessed []schema.NotAssessed `json:"not_assessed,omitempty"`
	Diagnostics []schema.Diagnostic  `json:"diagnostics,omitempty"`
}

// Pipeline runs the scan stages after discovery over one repository held in
// memory; the scan engine provides it. Findings of SCN-304 and SCN-707 are
// dropped from its result: organisation mode reports them as not assessed.
type Pipeline func(ctx context.Context, u Unit) (RepoResult, error)

// Options configure a run of organisation mode. Settings asks for the Actions
// workflow permissions of each repository (needs Administration: read). Extra
// are the other scan flags that change findings, for the flag set of the
// state file. ResumeFile is the state file; "" keeps no state. Progress (the
// caller passes standard error) gets one line per repository unless Quiet.
type Options struct {
	Org        string
	Filter     Filter
	Settings   bool
	Extra      []string
	ResumeFile string
	Progress   io.Writer
	Quiet      bool
	Pipeline   Pipeline
}

// Outcome is one repository of a run; SHA is that of the tree of its default
// branch. Only StatusDone was assessed: an incomplete or failed repository
// has no findings, which does not mean that it is clean. Resumed: the result
// comes from the state file, the tree is unchanged, no content was fetched.
type Outcome struct {
	Repo    Repo
	Unit    string
	SHA     string
	Status  string
	Resumed bool
	Result  RepoResult
}

// Result is the outcome of a run: the repositories in listing order (by
// name) and the records of the run itself. Complete is false when a
// repository is not done or the run stopped early.
type Result struct {
	Repos       []Outcome
	NotAssessed []schema.NotAssessed
	Complete    bool
}

// Scan scans the repositories of an organisation without a clone, one after
// the other: tree, candidate files by the repository rows of the discovery
// table, their content into memory, the pipeline, the state file. A repository
// recorded as done at the SHA its tree has now costs that tree request only.
// When the context ends, the repositories finished so far are returned with
// its error; the state file holds them, so the next run continues after them.
func (c *Client) Scan(ctx context.Context, o Options) (Result, error) {
	if o.Pipeline == nil {
		return Result{}, ErrPipeline
	}
	w, err := discover.NewWalker(discover.WalkConfig{Patterns: discover.RepoPatterns(discover.Table()), Tracked: discover.AllTracked})
	if err != nil {
		return Result{}, fmt.Errorf("github: compile the discovery table: %w", err)
	}
	repos, _, err := c.ListRepos(ctx, o.Org, o.Filter)
	if err != nil {
		return Result{}, err
	}

	st := loadState(o.ResumeFile, o.FlagSet())
	res := Result{Repos: make([]Outcome, 0, len(repos)), NotAssessed: []schema.NotAssessed{
		{Unit: "user", Reason: reasonUnsupported, Detail: "user-scope locations are not read in organisation mode"},
	}}
	for i, r := range repos {
		out, err := c.scanRepo(ctx, w, r, o, st)
		if err != nil {
			return res, err
		}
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
// failure is the status of the outcome, which then has no findings.
func (c *Client) scanRepo(ctx context.Context, w *discover.Walker, r Repo, o Options, st state) (Outcome, error) {
	if err := ctx.Err(); err != nil {
		return Outcome{}, err
	}
	host := "github.com" // the unit id names the client's host
	if c.host != publicHost {
		host, _, _ = strings.Cut(strings.ToLower(c.host), ":")
	}
	out := Outcome{Repo: r, Unit: host + "/" + r.Owner + "/" + r.Name}

	tree, err := c.Tree(ctx, r)
	if err == nil {
		out.SHA = tree.SHA
		if prev, ok := st.done(r.Owner+"/"+r.Name, tree.SHA); ok && hasCopilotRecord(*prev, out.Unit) {
			out.Status, out.Resumed, out.Result = StatusDone, true, *prev
			return out, nil
		}
		out.Result, err = c.scanTree(ctx, w, r, tree, out.Unit, o)
	}
	switch {
	case err == nil:
		out.Status = StatusDone
	case ctx.Err() != nil:
		return Outcome{}, ctx.Err()
	case errors.Is(err, ErrRateLimited):
		out.Status, out.Result = StatusIncomplete, RepoResult{Diagnostics: []schema.Diagnostic{
			warning("github_rate_limited", out.Unit, "the rate limit of the API stopped the scan of this repository; it was not assessed"),
		}}
	default:
		out.Status, out.Result = StatusFailed, RepoResult{}
	}
	return out, nil
}

// unseenPatterns returns, sorted and without duplicates, the repository rows
// that a truncated tree cannot answer: those below a directory that Tree does
// not list entirely then, such as the depth-bounded "**" row of AGENTS.md.
func unseenPatterns() []string {
	fetchedWhole := []string{".github", ".claude", ".cursor", ".codex", ".vscode", ".devcontainer"}
	var out []string
	for _, row := range discover.Table() {
		p := row.Path.Linux
		top, _, nested := strings.Cut(p, "/")
		if row.Base == discover.BaseRepo && row.NotRead == "" && nested && !slices.Contains(fetchedWhole, top) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// scanTree selects the candidates of a tree, fetches them into memory, runs
// the pipeline and adds the records of organisation mode.
func (c *Client) scanTree(ctx context.Context, w *discover.Walker, r Repo, tree Tree, unit string, o Options) (RepoResult, error) {
	files := make([]discover.MemFile, 0, len(tree.Entries))
	for _, e := range tree.Entries {
		// A symbolic link (mode 120000) and a submodule are no regular files.
		if e.Type != "blob" || e.Mode == "120000" {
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

	// The walk names what it would read: no blob over MaxBlob, its size limit.
	wanted, err := w.Wanted(ctx, listed)
	if err != nil {
		return RepoResult{}, fmt.Errorf("github: select the candidates: %w", err)
	}
	if len(wanted) > 0 {
		blobs, err := c.Blobs(ctx, r, r.DefaultBranch, wanted)
		if err != nil {
			return RepoResult{}, err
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

	follow := &follower{src: src, got: map[string][]byte{}, get: func(name string) ([]byte, error) {
		blobs, err := c.Blobs(ctx, r, r.DefaultBranch, []string{name})
		if b, ok := blobs[name]; err == nil && ok {
			return b, nil
		}
		return nil, fmt.Errorf("github: file followed by name: %w", cmp.Or(err, ErrStatus))
	}}
	u := Unit{ID: unit, Source: src, Truncated: tree.Truncated, ReadFile: follow.read}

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
