// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/policy"
)

// The event types the exceptions store asks its Log to record.
const (
	EventExceptionAdded   = "guard.exception.added"
	EventExceptionRemoved = "guard.exception.removed"
)

// exceptionsFile is the logical name of the user exceptions document, as the hook's policy
// cache names it (runtimecache).
const exceptionsFile = "user-1-exceptions"

// maxWhen bounds the --when text.
const maxWhen = 64 << 10

// The errors of the exceptions store.
var (
	ErrExceptionStore   = errors.New("state: exceptions.yaml is unreadable or not in the form guard except writes")
	ErrExceptionInvalid = errors.New("state: the exception does not validate")
	ErrNoException      = errors.New("state: no user-layer exception with this id")
)

// ExceptionEventFunc records guard.exception.added or guard.exception.removed; ruleID is the
// qualified id of the relaxed rule.
type ExceptionEventFunc func(ctx context.Context, typ, id, expires, ruleID string) error

// ExceptionRequest is what guard except add asks for (guard-runtime §12.3).
type ExceptionRequest struct {
	Rule      string // qualified: org/<id>, system/<id>, team:<name>/<id> or repo/<id>
	When      string // the matcher as YAML or JSON
	Then      string // a decision strictly less strict than the rule's
	Reason    string
	Expires   string // YYYY-MM-DD, at most 30 days after today
	Ticket    string
	GrantedBy string // the operating-system user name
}

// ExceptionStore is the user-layer document $SECRUNA_HOME/exceptions.yaml. Home is absolute;
// Now and Log are required; NewID returns exc- and 8 lower-case hex digits (nil: crypto/rand).
type ExceptionStore struct {
	Home        string
	Now         func() time.Time
	Log         ExceptionEventFunc
	NewID       func() string
	LockOptions fslock.Options
	Builtin     *policy.Document // the built-in layer below the validated ones; nil is none
}

// ExceptionView is one exception for guard except list and guard status.
type ExceptionView struct {
	Source    string // the logical file name of its document
	Layer     policy.Layer
	RuleID    string // the qualified id of the relaxed rule when relaxes_layer is known
	Exception policy.Exception
	Expired   bool // outside granted_at..expires today: ignored by evaluation
	// NotYetValid: ignored because granted_at is after today. Expired is then true as well, so a
	// caller that reads only Expired never counts the exception as active.
	NotYetValid bool
}

// exceptionsDoc is the only form guard except reads and writes (decision W5-34). Mode is
// written as enforce when the file is created: a document without mode is observe
// (policy-language A.2.1), and an observe-mode exception never relaxes an enforced rule.
type exceptionsDoc struct {
	Version    int              `yaml:"version"`
	Name       string           `yaml:"name"`
	Mode       string           `yaml:"mode,omitempty"`
	Exceptions []exceptionEntry `yaml:"exceptions"`

	root *yaml.Node // the file as read, edited along with Exceptions; nil for a new file
}

// list is the exceptions sequence of the file as read; nil when it has none.
func (d *exceptionsDoc) list() *yaml.Node {
	if d.root == nil || len(d.root.Content) != 1 {
		return nil
	}
	m := d.root.Content[0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		if v := m.Content[i+1]; m.Content[i].Value == "exceptions" && v.Kind == yaml.SequenceNode && len(v.Content) == len(d.Exceptions) {
			return v
		}
	}
	return nil
}

func (d *exceptionsDoc) add(e exceptionEntry) {
	list := d.list()
	d.Exceptions = append(d.Exceptions, e)
	var n yaml.Node
	if list == nil || n.Encode(e) != nil {
		d.root = nil
		return
	}
	if len(list.Content) == 0 {
		list.Style = 0 // "[]" becomes a block list
	}
	list.Content = append(list.Content, &n)
}

func (d *exceptionsDoc) remove(i int) {
	list := d.list()
	d.Exceptions = slices.Delete(d.Exceptions, i, i+1)
	if list == nil {
		d.root = nil
		return
	}
	list.Content = slices.Delete(list.Content, i, i+1)
}

// marshal writes the edited file, which keeps the comments, the key order and the quoting of a
// hand-edited one. When that text does not read back as the same document (the removed entry
// held an anchor another entry uses), the document is written afresh without them.
func (d *exceptionsDoc) marshal() ([]byte, error) {
	want, err := yaml.Marshal(d)
	if err != nil || d.root == nil {
		return want, err
	}
	data, err := yaml.Marshal(d.root)
	if err != nil {
		return want, nil
	}
	var back exceptionsDoc
	if yaml.Unmarshal(data, &back) != nil {
		return want, nil
	}
	if got, err := yaml.Marshal(&back); err != nil || !bytes.Equal(got, want) {
		return want, nil
	}
	return data, nil
}

type exceptionEntry struct {
	ID           string         `yaml:"id"`
	Relaxes      string         `yaml:"relaxes"`
	RelaxesLayer string         `yaml:"relaxes_layer,omitempty"`
	When         map[string]any `yaml:"when"`
	Then         any            `yaml:"then"`
	Reason       string         `yaml:"reason"`
	Ticket       string         `yaml:"ticket,omitempty"`
	GrantedBy    string         `yaml:"granted_by,omitempty"`
	GrantedAt    string         `yaml:"granted_at,omitempty"`
	Expires      string         `yaml:"expires"`
}

func (e exceptionEntry) ruleID() string {
	if e.RelaxesLayer == "" {
		return e.Relaxes
	}
	return e.RelaxesLayer + "/" + e.Relaxes
}

// Path is the user-layer exceptions file.
func (s ExceptionStore) Path() string { return filepath.Join(s.Home, "exceptions.yaml") }

func (s ExceptionStore) newID() string {
	if s.NewID != nil {
		return s.NewID()
	}
	raw := make([]byte, 4)
	_, _ = rand.Read(raw) // crypto/rand.Read does not fail (Go 1.24)
	return "exc-" + hex.EncodeToString(raw)
}

// Input returns the exceptions file as a policy input; none when it is absent.
func (s ExceptionStore) Input(ctx context.Context) ([]policy.Input, error) {
	data, ok, err := readBounded(ctx, s.Path(), policy.MaxFileSize)
	if err != nil {
		return nil, ErrExceptionStore
	} else if !ok {
		return nil, nil
	}
	return []policy.Input{{Data: data, File: exceptionsFile, Layer: policy.LayerUser}}, nil
}

func (s ExceptionStore) load(ctx context.Context) (exceptionsDoc, []byte, error) {
	data, ok, err := readBounded(ctx, s.Path(), policy.MaxFileSize)
	if err != nil {
		return exceptionsDoc{}, nil, ErrExceptionStore
	}
	doc := exceptionsDoc{Version: 1, Exceptions: []exceptionEntry{}}
	if !ok {
		return doc, nil, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if dec.Decode(&doc) != nil || doc.Version != 1 || doc.Name == "" {
		return exceptionsDoc{}, nil, ErrExceptionStore
	}
	var root yaml.Node
	if yaml.Unmarshal(data, &root) == nil {
		doc.root = &root
	}
	return doc, data, nil
}

// entry builds the exception of req with an id not in taken.
func (s ExceptionStore) entry(req ExceptionRequest, taken []exceptionEntry) (exceptionEntry, error) {
	i := strings.LastIndex(req.Rule, "/")
	if i <= 0 || i == len(req.Rule)-1 || len(req.When) > maxWhen {
		return exceptionEntry{}, ErrExceptionInvalid
	}
	layer := req.Rule[:i]
	if layer != "org" && layer != "system" && layer != "repo" && !strings.HasPrefix(layer, "team:") {
		return exceptionEntry{}, ErrExceptionInvalid
	}
	var when map[string]any
	if yaml.Unmarshal([]byte(req.When), &when) != nil || len(when) == 0 {
		return exceptionEntry{}, ErrExceptionInvalid
	}
	e := exceptionEntry{
		Relaxes: req.Rule[i+1:], RelaxesLayer: layer, When: when, Then: req.Then, Reason: req.Reason,
		Ticket: req.Ticket, GrantedBy: req.GrantedBy, GrantedAt: s.Now().UTC().Format(time.DateOnly), Expires: req.Expires,
	}
	for range 16 {
		e.ID = s.newID()
		if !slices.ContainsFunc(taken, func(x exceptionEntry) bool { return x.ID == e.ID }) {
			return e, nil
		}
	}
	return exceptionEntry{}, ErrExceptionStore
}

// validate checks data as the document of layer on top of base (policy-language A.5.4 and
// the semantic checks); false with the error diagnostics when it is not valid.
func (s ExceptionStore) validate(base []policy.Input, data []byte, file string, layer policy.Layer) ([]policy.Diagnostic, bool) {
	res := policy.Validate(append(slices.Clip(base), policy.Input{Data: data, File: file, Layer: layer}), policy.CheckOptions{
		Checks: policy.ValidateOptions{Today: s.Now().UTC().Format(time.DateOnly)},
		Merge:  policy.MergeOptions{RepoTrusted: true}, Builtin: s.Builtin,
	})
	errs := slices.DeleteFunc(slices.Clone(res.Diagnostics), func(d policy.Diagnostic) bool { return !strings.HasPrefix(d.Code, "POL-E") })
	if len(errs) == 0 {
		errs = res.Diagnostics
	}
	return errs, res.Valid
}

// Add validates req against base (the other layers in force) and appends it to
// exceptions.yaml atomically, then logs guard.exception.added. A rejected exception leaves the
// file unchanged and returns ErrExceptionInvalid with the diagnostics; one that cannot be logged
// is not written.
func (s ExceptionStore) Add(ctx context.Context, req ExceptionRequest, base []policy.Input) (policy.Exception, []policy.Diagnostic, error) {
	var added policy.Exception
	var diags []policy.Diagnostic
	err := s.update(ctx, func(doc *exceptionsDoc) (exceptionEntry, error) {
		e, err := s.entry(req, doc.Exceptions)
		if err != nil {
			return e, err
		}
		if doc.Name == "" {
			doc.Name, doc.Mode = s.newID(), string(policy.ModeEnforce)
		}
		doc.add(e)
		data, err := doc.marshal()
		if err != nil {
			return e, ErrExceptionInvalid
		}
		var valid bool
		if diags, valid = s.validate(base, data, exceptionsFile, policy.LayerUser); !valid {
			return e, ErrExceptionInvalid
		}
		parsed, err := policy.Parse(data, policy.Options{File: exceptionsFile, Layer: policy.LayerUser})
		if err != nil || len(parsed.Exceptions) == 0 {
			return e, ErrExceptionInvalid
		}
		added = parsed.Exceptions[len(parsed.Exceptions)-1]
		return e, nil
	}, EventExceptionAdded)
	return added, diags, err
}

// Fragment validates req as a repository-layer exception on top of base and returns the YAML
// fragment to add to .secruna/policy.yaml through review (--scope repo); it writes nothing.
func (s ExceptionStore) Fragment(req ExceptionRequest, base []policy.Input) (string, []policy.Diagnostic, error) {
	e, err := s.entry(req, nil)
	if err != nil {
		return "", nil, err
	}
	data, err := yaml.Marshal(exceptionsDoc{Version: 1, Name: "repo-exception", Exceptions: []exceptionEntry{e}})
	if err != nil {
		return "", nil, ErrExceptionInvalid
	}
	if diags, valid := s.validate(base, data, "repo", policy.LayerRepo); !valid {
		return "", diags, ErrExceptionInvalid
	}
	fragment, err := yaml.Marshal(map[string][]exceptionEntry{"exceptions": {e}})
	return string(fragment), nil, err
}

// Remove deletes the user-layer exception id and logs guard.exception.removed.
func (s ExceptionStore) Remove(ctx context.Context, id string) (policy.Exception, error) {
	var removed policy.Exception
	err := s.update(ctx, func(doc *exceptionsDoc) (exceptionEntry, error) {
		i := slices.IndexFunc(doc.Exceptions, func(x exceptionEntry) bool { return x.ID == id })
		if i < 0 {
			return exceptionEntry{}, ErrNoException
		}
		e := doc.Exceptions[i]
		doc.remove(i)
		removed = policy.Exception{ID: e.ID, Relaxes: e.Relaxes, RelaxesLayer: e.RelaxesLayer, Reason: e.Reason, Ticket: e.Ticket, GrantedBy: e.GrantedBy, GrantedAt: e.GrantedAt, Expires: e.Expires}
		return e, nil
	}, EventExceptionRemoved)
	return removed, err
}

// update changes the document under its lock, writes it atomically and logs typ for the entry
// change returns. An addition is logged before the write, so an interrupted add leaves at most
// an event without an exception; a removal is logged after it, so an interrupted remove leaves
// at most a removed exception without an event. When the log of a removal fails the previous
// content is restored.
func (s ExceptionStore) update(ctx context.Context, change func(*exceptionsDoc) (exceptionEntry, error), typ string) error {
	if err := os.MkdirAll(filepath.Join(s.Home, "state"), 0o700); err != nil {
		return ErrExceptionStore
	}
	lock, err := fslock.Acquire(ctx, filepath.Join(s.Home, "state", "exceptions.lock"), s.LockOptions)
	if err != nil {
		return fmt.Errorf("state: exceptions file busy: %w", err)
	}
	defer func() { _ = lock.Release() }()
	doc, old, err := s.load(ctx)
	if err != nil {
		return err
	}
	e, err := change(&doc)
	if err != nil {
		return err
	}
	data, err := doc.marshal()
	if err != nil {
		return ErrExceptionStore
	}
	if typ == EventExceptionAdded {
		if err := s.Log(ctx, typ, e.ID, e.Expires, e.ruleID()); err != nil {
			return err
		}
		if atomicWrite(ctx, s.Path(), data) != nil {
			return ErrExceptionStore
		}
		return nil
	}
	if atomicWrite(ctx, s.Path(), data) != nil {
		return ErrExceptionStore
	}
	if err := s.Log(ctx, typ, e.ID, e.Expires, e.ruleID()); err != nil {
		if old == nil {
			_ = os.Remove(s.Path())
		} else {
			_ = atomicWrite(context.WithoutCancel(ctx), s.Path(), old)
		}
		return err
	}
	return nil
}

// ListExceptions lists the exceptions of docs in input and document order, each marked expired
// when today (YYYY-MM-DD, UTC) is outside granted_at..expires (policy-language A.5.4 rule 4), and
// not yet valid when it is before granted_at.
func ListExceptions(docs []policy.Input, today string) ([]ExceptionView, error) {
	var views []ExceptionView
	for _, in := range docs {
		d, err := policy.Parse(in.Data, policy.Options{File: in.File, Layer: in.Layer})
		if err != nil {
			return nil, err
		}
		for _, x := range d.Exceptions {
			e := exceptionEntry{Relaxes: x.Relaxes, RelaxesLayer: x.RelaxesLayer}
			_, gErr := time.Parse(time.DateOnly, x.GrantedAt)
			_, xErr := time.Parse(time.DateOnly, x.Expires)
			expired := gErr != nil || xErr != nil || today < x.GrantedAt || today > x.Expires
			views = append(views, ExceptionView{Source: in.File, Layer: in.Layer, RuleID: e.ruleID(), Exception: x, Expired: expired, NotYetValid: gErr == nil && xErr == nil && today < x.GrantedAt})
		}
	}
	return views, nil
}

// ExpiredText is the guard status text of the expired exceptions ("1 expired exception"), without
// those not yet valid; empty when there is none.
func ExpiredText(views []ExceptionView) string {
	n := len(slices.DeleteFunc(slices.Clone(views), func(v ExceptionView) bool { return !v.Expired || v.NotYetValid }))
	if n == 1 {
		return "1 expired exception"
	} else if n > 1 {
		return fmt.Sprintf("%d expired exceptions", n)
	}
	return ""
}
