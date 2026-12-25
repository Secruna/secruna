// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// Source is where an effective value comes from.
type Source string

// The sources of an effective value, lowest first. Managed and organisation values are
// supplied by the caller as locks; this package reads only the user's file.
const (
	SourceDefault      Source = "default"
	SourceUser         Source = "user"
	SourceManaged      Source = "managed"
	SourceOrganisation Source = "organisation"
)

// MaxFileBytes caps the size of config.yaml that is read (SEC-4).
const MaxFileBytes = 64 << 10

// header is the first line of a written file.
const header = "# secruna configuration; change it with: secruna config set|unset <key>\n"

// Errors of this package. Their texts never carry the key or value that was given.
var (
	ErrUnknownKey   = errors.New("config: unknown key; secruna config list shows the keys")
	ErrInvalidValue = errors.New("config: invalid value for this key")
	ErrInvalidFile  = errors.New("config: config.yaml is invalid")
)

// LockedError refuses a change of a key that a source above the user's file fixes. By names who fixed it, when
// the lock says so.
type LockedError struct {
	Key    string
	Source Source
	By     string
}

func (e *LockedError) Error() string {
	if e.Source == SourceManaged {
		return fmt.Sprintf("config: %s is set by the managed configuration of your IT department and cannot be changed here", e.Key)
	}
	return fmt.Sprintf("config: %s is set by the %s configuration and cannot be changed here", e.Key, e.Source)
}

// Key is one entry of the closed registry. A key has either a closed set of Values or, when
// Values is empty, an integer range Min to Max in canonical decimal form.
type Key struct {
	Name     string
	Default  string
	Values   []string
	Min, Max int
	Help     string
}

// Valid reports whether v is a value of k.
func (k Key) Valid(v string) bool {
	if len(k.Values) > 0 {
		return slices.Contains(k.Values, v)
	}
	n, err := strconv.Atoi(v)
	return err == nil && strconv.Itoa(n) == v && n >= k.Min && n <= k.Max
}

// Keys returns the registry, sorted by name.
func Keys() []Key {
	return []Key{
		{Name: "control.scan_upload", Default: "on", Values: []string{"on", "off"}, Help: "Automatic upload of scan results from an enrolled device"},
		{Name: "log.detail", Default: "standard", Values: []string{"minimal", "standard", "full"}, Help: "Stored preference; not yet applied to event log detail"},
		{Name: "log.durability", Default: "normal", Values: []string{"normal", "strict"}, Help: "Stored preference; not yet applied to event log durability"},
		{Name: "log.retention_days", Default: "30", Min: 1, Max: 365, Help: "Stored preference; not yet applied to event log retention"},
	}
}

// Lookup returns the registry entry of name.
func Lookup(name string) (Key, bool) {
	keys := Keys()
	i := slices.IndexFunc(keys, func(k Key) bool { return k.Name == name })
	if i < 0 {
		return Key{}, false
	}
	return keys[i], true
}

// Value is an effective value and its source. By names who fixed a locked value (the organisation); it is not
// part of the printed value.
type Value struct {
	Key    string
	Value  string
	Source Source
	By     string
}

// OrganisationLocks are the values that the organisation of an enrolled device fixes: control.scan_upload is on
// when the organisation enforces scan uploads. The caller reads that setting from the verified membership and
// names the organisation in org. The user's stored value stays in the file and applies again when the lock goes.
func OrganisationLocks(scanUploadEnforced bool, org string) []Value {
	if !scanUploadEnforced {
		return nil
	}
	return []Value{{Key: "control.scan_upload", Value: "on", Source: SourceOrganisation, By: org}}
}

// ManagedLocks are the values that a trusted managed configuration with lock_settings fixes: control.scan_upload is
// on, so the developer cannot opt out. The caller reads lock_settings and puts these locks after the organisation's,
// which take precedence.
func ManagedLocks(lockSettings bool) []Value {
	if !lockSettings {
		return nil
	}
	return []Value{{Key: "control.scan_upload", Value: "on", Source: SourceManaged, By: "your IT department"}}
}

// String is the value and its source, as in "off (user)".
func (v Value) String() string { return v.Value + " (" + string(v.Source) + ")" }

// Store is the configuration of one device: the user's file at Path and the values that
// sources above it fix (Locks).
type Store struct {
	Path  string
	Locks []Value
}

// Get returns the effective value of key.
func (s Store) Get(ctx context.Context, key string) (Value, error) {
	k, ok := Lookup(key)
	if !ok {
		return Value{}, ErrUnknownKey
	}
	user, err := s.read(ctx)
	if err != nil {
		return Value{}, err
	}
	return s.effective(k, user), nil
}

// List returns the effective value of every key, sorted by key.
func (s Store) List(ctx context.Context) ([]Value, error) {
	user, err := s.read(ctx)
	if err != nil {
		return nil, err
	}
	var out []Value
	for _, k := range Keys() {
		out = append(out, s.effective(k, user))
	}
	return out, nil
}

// Set writes value for key into the user's file.
func (s Store) Set(ctx context.Context, key, value string) error {
	k, ok := Lookup(key)
	if !ok {
		return ErrUnknownKey
	}
	if !k.Valid(value) {
		return ErrInvalidValue
	}
	return s.change(ctx, key, func(user map[string]string) { user[key] = value })
}

// Unset removes key from the user's file; the default or a lock applies again.
func (s Store) Unset(ctx context.Context, key string) error {
	if _, ok := Lookup(key); !ok {
		return ErrUnknownKey
	}
	return s.change(ctx, key, func(user map[string]string) { delete(user, key) })
}

// change refuses a locked key, then reads, edits and writes the user's file. An unchanged
// absent file is not created.
func (s Store) change(ctx context.Context, key string, edit func(map[string]string)) error {
	if i := slices.IndexFunc(s.Locks, func(v Value) bool { return v.Key == key }); i >= 0 {
		return &LockedError{Key: key, Source: s.Locks[i].Source, By: s.Locks[i].By}
	}
	user, err := s.read(ctx)
	if err != nil {
		return err
	}
	before := len(user)
	edit(user)
	if _, statErr := os.Stat(s.Path); errors.Is(statErr, os.ErrNotExist) && before == 0 && len(user) == 0 {
		return nil
	}
	return s.write(ctx, user, os.Rename)
}

// effective is the value of k: a lock, else the user's file, else the default.
func (s Store) effective(k Key, user map[string]string) Value {
	if i := slices.IndexFunc(s.Locks, func(v Value) bool { return v.Key == k.Name }); i >= 0 {
		return s.Locks[i]
	}
	if v, ok := user[k.Name]; ok {
		return Value{Key: k.Name, Value: v, Source: SourceUser}
	}
	return Value{Key: k.Name, Value: k.Default, Source: SourceDefault}
}

// read returns the values of the user's file by dotted key. An absent file has none. A file
// over MaxFileBytes, that does not parse, or that holds anything but tables of registry keys
// with valid scalar values is ErrInvalidFile.
func (s Store) read(ctx context.Context) (map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.Open(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("config: config.yaml cannot be read: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("config: config.yaml cannot be read: %w", err)
	}
	if len(data) > MaxFileBytes {
		return nil, ErrInvalidFile
	}
	return parse(data)
}

// parse is the strict reading of read: a mapping of table names to mappings of key names to
// plain or quoted scalars in one document, without aliases, duplicates, unknown keys or invalid
// values.
func parse(data []byte) (map[string]string, error) {
	out := map[string]string{}
	var doc, second yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return out, nil // empty or comments only
	} else if err != nil {
		return nil, ErrInvalidFile
	}
	// A further document would be ignored on reading and lost on writing.
	if err := dec.Decode(&second); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidFile
	}
	if doc.Kind == 0 || doc.Kind == yaml.DocumentNode && len(doc.Content) == 0 {
		return out, nil // empty or comments only
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, ErrInvalidFile
	}
	top := doc.Content[0]
	if top.Kind != yaml.MappingNode {
		return nil, ErrInvalidFile
	}
	tables := map[string]bool{}
	for i := 0; i+1 < len(top.Content); i += 2 {
		name, table := top.Content[i], top.Content[i+1]
		if name.Kind != yaml.ScalarNode || table.Kind != yaml.MappingNode || tables[name.Value] {
			return nil, ErrInvalidFile
		}
		tables[name.Value] = true
		for j := 0; j+1 < len(table.Content); j += 2 {
			kn, vn := table.Content[j], table.Content[j+1]
			if kn.Kind != yaml.ScalarNode || vn.Kind != yaml.ScalarNode {
				return nil, ErrInvalidFile
			}
			key := name.Value + "." + kn.Value
			k, ok := Lookup(key)
			if _, dup := out[key]; !ok || dup || !k.Valid(vn.Value) || vn.Tag != "!!str" && vn.Tag != "!!int" {
				return nil, ErrInvalidFile
			}
			out[key] = vn.Value
		}
	}
	return out, nil
}

// render is the text of a file with the user's values, in registry order.
func render(user map[string]string) []byte {
	var b strings.Builder
	b.WriteString(header)
	table := ""
	for _, k := range Keys() {
		v, ok := user[k.Name]
		if !ok {
			continue
		}
		t, name, _ := strings.Cut(k.Name, ".")
		if t != table {
			b.WriteString(t + ":\n")
			table = t
		}
		if len(k.Values) > 0 {
			v = strconv.Quote(v)
		}
		b.WriteString("  " + name + ": " + v + "\n")
	}
	return []byte(b.String())
}

// write replaces the user's file atomically: a temporary file in the same directory with mode
// 0600, synced, then renamed over the file. On any error the old file is left as it was.
func (s Store) write(ctx context.Context, user map[string]string, rename func(string, string) error) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("config: config.yaml cannot be written: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".config.yaml.*.tmp")
	if err != nil {
		return fmt.Errorf("config: config.yaml cannot be written: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("config: config.yaml cannot be written: %w", err)
	}
	if _, err = tmp.Write(render(user)); err != nil {
		return fmt.Errorf("config: config.yaml cannot be written: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("config: config.yaml cannot be written: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("config: config.yaml cannot be written: %w", err)
	}
	if err = rename(tmp.Name(), s.Path); err != nil {
		return fmt.Errorf("config: config.yaml cannot be written: %w", err)
	}
	return nil
}
