// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// TrustSchema is the schema of state/trust.json (guard-runtime §12.1, schemas/trust-v1).
const TrustSchema = "secruna.trust/v1"

// The event types the store asks its Log to record.
const (
	EventTrusted   = "guard.trusted"
	EventUntrusted = "guard.untrusted"
)

// The states of a repository's policy for guard status (guard-runtime §13.1 layers[].state).
const (
	RepoAbsent    = "absent"
	RepoUntrusted = "present_not_trusted"
	RepoTrusted   = "trusted"
)

// Bounds of the store and of the policy file (policy-language MaxFileSize).
const (
	maxTrustFile  = 1 << 20
	maxEntries    = 4096
	maxPolicyFile = 1 << 20
)

// ErrTrustStore is returned when trust.json is unreadable or invalid; nothing is trusted then.
var ErrTrustStore = errors.New("state: the trust store is unreadable or invalid")

// ErrTrustEvent is returned by Trust and Revoke when the store was changed but the event that
// records the change could not be logged.
var ErrTrustEvent = errors.New("state: the trust store was changed but the event was not logged")

// isDigest reports whether s is "sha256:" and 64 lower-case hex digits.
func isDigest(s string) bool {
	hexPart, ok := strings.CutPrefix(s, "sha256:")
	return ok && len(hexPart) == 64 && strings.Trim(hexPart, "0123456789abcdef") == ""
}

// TrustLint is the lint result recorded with an entry.
type TrustLint struct {
	Errors   int `json:"errors"`
	Warnings int `json:"warnings"`
}

// TrustEntry is one trusted repository policy.
type TrustEntry struct {
	RepoRoot     string     `json:"repo_root"`
	RepoRemote   string     `json:"repo_remote"`
	PolicySHA256 string     `json:"policy_sha256"`
	TrustedAt    string     `json:"trusted_at"`
	Lint         *TrustLint `json:"lint,omitempty"`
}

// TrustFile is the document secruna.trust/v1.
type TrustFile struct {
	Schema  string       `json:"schema"`
	Entries []TrustEntry `json:"entries"`
}

// TrustEventFunc records a guard.trusted or guard.untrusted event; root is absolute.
type TrustEventFunc func(ctx context.Context, typ, root, policySHA256 string) error

// TrustStore is $SECRUNA_HOME/state/trust.json with the copies of the trusted documents that
// the diff of guard trust needs. Home is absolute; Now and Log are required.
type TrustStore struct {
	Home        string
	Now         func() time.Time
	Log         TrustEventFunc
	LockOptions fslock.Options
}

// Digest is the policy_sha256 form of data.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// PolicyPath is the repository policy of root.
func PolicyPath(root string) string { return filepath.Join(root, ".secruna", "policy.yaml") }

// NormaliseRoot returns p absolute, cleaned and with symbolic links resolved where it exists.
func NormaliseRoot(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("state: repository root: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	return filepath.Clean(abs), nil
}

// sameRoot matches the hook's case folding on macOS and Windows. Keep stored
// spelling for file access and for compatibility with existing trust entries.
func sameRoot(ctx context.Context, a, b string) bool {
	if a == b {
		return true
	}
	if ctx.Err() != nil || (runtime.GOOS != "darwin" && runtime.GOOS != "windows") || !strings.EqualFold(a, b) {
		return false
	}
	// Case-sensitive volumes can contain two distinct roots with the same folded
	// spelling. Never transfer trust between them, or when either cannot be read.
	aInfo, aErr := os.Stat(a)
	bInfo, bErr := os.Stat(b)
	return aErr == nil && bErr == nil && os.SameFile(aInfo, bInfo)
}

// DisplayRoot is root in the path form of guard-runtime §8.4: under home with ~, else absolute.
func DisplayRoot(home, root string) string {
	if home != "" {
		if rel, err := filepath.Rel(home, root); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if rel == "." {
				return "~"
			}
			return "~/" + filepath.ToSlash(rel)
		}
	}
	return root
}

// RepoStateText is the guard status text of a repository state.
func RepoStateText(s string) string {
	switch s {
	case RepoAbsent:
		return "no repository policy"
	case RepoTrusted:
		return "repository policy trusted"
	default:
		return "repository policy present, not trusted"
	}
}

func (s TrustStore) path(name ...string) string {
	return filepath.Join(append([]string{s.Home, "state"}, name...)...)
}

func (s TrustStore) copyPath(sum string) string {
	return s.path("trust", strings.TrimPrefix(sum, "sha256:")+".yaml")
}

// Load reads trust.json; an absent file is an empty store, anything invalid is ErrTrustStore.
func (s TrustStore) Load(ctx context.Context) (TrustFile, error) {
	empty := TrustFile{Schema: TrustSchema, Entries: []TrustEntry{}}
	data, ok, err := readBounded(ctx, s.path("trust.json"), maxTrustFile)
	if err != nil {
		return empty, err
	}
	if !ok {
		return empty, nil
	}
	return parseTrustFile(data)
}

// parseTrustFile decodes and checks a trust.json; anything invalid is an empty store and ErrTrustStore.
func parseTrustFile(data []byte) (TrustFile, error) {
	var f TrustFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || dec.Decode(&struct{}{}) != io.EOF || !validFile(f) {
		return TrustFile{Schema: TrustSchema, Entries: []TrustEntry{}}, ErrTrustStore
	}
	return f, nil
}

func validFile(f TrustFile) bool {
	if f.Schema != TrustSchema || f.Entries == nil || len(f.Entries) > maxEntries {
		return false
	}
	for _, e := range f.Entries {
		at, err := time.Parse(time.RFC3339Nano, e.TrustedAt)
		if err != nil || !strings.HasSuffix(e.TrustedAt, "Z") || at.IsZero() ||
			!filepath.IsAbs(e.RepoRoot) || filepath.Clean(e.RepoRoot) != e.RepoRoot || len(e.RepoRoot) > 4096 ||
			len(e.RepoRemote) > 2048 || !isDigest(e.PolicySHA256) ||
			e.Lint != nil && (e.Lint.Errors < 0 || e.Lint.Warnings < 0) {
			return false
		}
	}
	return true
}

// Lookup returns the entry of root.
func (s TrustStore) Lookup(ctx context.Context, root string) (TrustEntry, bool, error) {
	root, err := NormaliseRoot(root)
	if err != nil {
		return TrustEntry{}, false, err
	}
	f, err := s.Load(ctx)
	if err != nil {
		return TrustEntry{}, false, err
	}
	i := slices.IndexFunc(f.Entries, func(e TrustEntry) bool { return sameRoot(ctx, e.RepoRoot, root) })
	if i < 0 {
		return TrustEntry{}, false, nil
	}
	return f.Entries[i], true, nil
}

// Previous returns the content that e trusted, when its copy is kept and still has that hash.
func (s TrustStore) Previous(ctx context.Context, e TrustEntry) ([]byte, bool, error) {
	data, ok, err := readBounded(ctx, s.copyPath(e.PolicySHA256), maxPolicyFile)
	if err != nil || !ok || Digest(data) != e.PolicySHA256 {
		return nil, false, err
	}
	return data, true, nil
}

// Trusted is the hook's check (§12.1 item 1): true only when root has an entry whose hash is
// sum. A different hash of a trusted root is logged as guard.untrusted once per hash until the
// next trust decision for that root. An unreadable or invalid store is treated as absent and
// logged the same way (§9.2 state_unreadable): nothing is trusted and the hook goes on without
// the repository layer.
func (s TrustStore) Trusted(ctx context.Context, root, sum string) (bool, error) {
	e, ok, err := s.Lookup(ctx, root)
	switch {
	case errors.Is(err, ErrTrustStore):
		if e.RepoRoot, err = NormaliseRoot(root); err != nil {
			return false, err
		}
	case err != nil || !ok:
		return false, err
	case e.PolicySHA256 == sum:
		return true, nil
	}
	marker := filepath.Join(s.path("trust", "untrusted", markerKey(e.RepoRoot)), markerKey(sum))
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		return false, ErrTrustStore
	}
	f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: a hashed name under $SECRUNA_HOME/state.
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, ErrTrustStore
	}
	_ = f.Close()
	if err := s.Log(ctx, EventUntrusted, e.RepoRoot, sum); err != nil {
		_ = os.Remove(marker) // log it again next time
		return false, err
	}
	return false, nil
}

// markerKey is the file name form of a root or a policy hash below state/trust/untrusted/<root>/<hash>.
func markerKey(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:16])
}

// pruneMarkers removes the guard.untrusted markers of every root without an entry. A marker
// that cannot be removed only keeps one more event from being logged.
func (s TrustStore) pruneMarkers(entries []TrustEntry) {
	kept := map[string]bool{}
	for _, e := range entries {
		kept[markerKey(e.RepoRoot)] = true
	}
	dirs, _ := os.ReadDir(s.path("trust", "untrusted"))
	for _, d := range dirs {
		if !kept[d.Name()] {
			_ = os.RemoveAll(s.path("trust", "untrusted", d.Name()))
		}
	}
}

// RepoState says whether root has a repository policy and whether its content is trusted.
func (s TrustStore) RepoState(ctx context.Context, root string) (string, error) {
	data, ok, err := readBounded(ctx, PolicyPath(root), maxPolicyFile)
	if err != nil {
		return RepoUntrusted, err
	}
	if !ok {
		return RepoAbsent, nil
	}
	e, found, err := s.Lookup(ctx, root)
	if err != nil {
		return RepoUntrusted, err
	}
	if found && e.PolicySHA256 == Digest(data) {
		return RepoTrusted, nil
	}
	return RepoUntrusted, nil
}

// Trust records data as the trusted policy of root, keeps a copy for the next diff, and logs
// guard.trusted. An empty remote is <local>.
func (s TrustStore) Trust(ctx context.Context, root, remote string, data []byte, lint TrustLint) (TrustEntry, error) {
	root, err := NormaliseRoot(root)
	if err != nil {
		return TrustEntry{}, err
	}
	if remote == "" {
		remote = "<local>"
	}
	e := TrustEntry{
		RepoRoot: root, RepoRemote: remote, PolicySHA256: Digest(data),
		TrustedAt: s.Now().UTC().Format("2006-01-02T15:04:05.000Z"), Lint: &lint,
	}
	err = s.update(ctx, func(f *TrustFile) ([]string, error) {
		if err := atomicWrite(ctx, s.copyPath(e.PolicySHA256), data); err != nil {
			return nil, err
		}
		var old []string
		f.Entries = slices.DeleteFunc(f.Entries, func(x TrustEntry) bool {
			if sameRoot(ctx, x.RepoRoot, root) {
				old = append(old, x.PolicySHA256)
				return true
			}
			return false
		})
		f.Entries = append(f.Entries, e)
		return old, nil
	})
	if err != nil {
		return TrustEntry{}, err
	}
	// A new decision: a hash that is untrusted from here on is logged again.
	_ = os.RemoveAll(s.path("trust", "untrusted", markerKey(root)))
	if err := s.Log(ctx, EventTrusted, root, e.PolicySHA256); err != nil {
		return e, fmt.Errorf("%w: %w", ErrTrustEvent, err)
	}
	return e, nil
}

// Revoke removes the entry of root and logs guard.untrusted; false when there was none.
func (s TrustStore) Revoke(ctx context.Context, root string) (bool, error) {
	root, err := NormaliseRoot(root)
	if err != nil {
		return false, err
	}
	var removed []string
	err = s.update(ctx, func(f *TrustFile) ([]string, error) {
		f.Entries = slices.DeleteFunc(f.Entries, func(x TrustEntry) bool {
			if sameRoot(ctx, x.RepoRoot, root) {
				removed = append(removed, x.PolicySHA256)
				return true
			}
			return false
		})
		return removed, nil
	})
	if err != nil || len(removed) == 0 {
		return false, err
	}
	if err := s.Log(ctx, EventUntrusted, root, removed[0]); err != nil {
		return true, fmt.Errorf("%w: %w", ErrTrustEvent, err)
	}
	return true, nil
}

// Prune removes the entries whose root no longer exists (§12.1 item 4) and returns their roots.
// When no entry is gone it writes nothing, so that guard status does not create the store.
func (s TrustStore) Prune(ctx context.Context) ([]string, error) {
	gone := func(x TrustEntry) bool {
		_, err := os.Stat(x.RepoRoot)
		return errors.Is(err, os.ErrNotExist)
	}
	f, err := s.Load(ctx)
	if err != nil || !slices.ContainsFunc(f.Entries, gone) {
		return nil, err
	}
	var roots []string
	err = s.update(ctx, func(f *TrustFile) ([]string, error) {
		var sums []string
		f.Entries = slices.DeleteFunc(f.Entries, func(x TrustEntry) bool {
			if gone(x) {
				roots, sums = append(roots, x.RepoRoot), append(sums, x.PolicySHA256)
				return true
			}
			return false
		})
		return sums, nil
	})
	return roots, err
}

// update changes the store under its lock, writes it atomically with the entries sorted by
// root, and removes the copies of the hashes change returns that no entry still trusts and the
// markers of the roots that no longer have an entry.
func (s TrustStore) update(ctx context.Context, change func(*TrustFile) ([]string, error)) error {
	if err := os.MkdirAll(s.path("trust"), 0o700); err != nil {
		return ErrTrustStore
	}
	lock, err := fslock.Acquire(ctx, s.path("trust.lock"), s.LockOptions)
	if err != nil {
		return fmt.Errorf("state: trust store busy: %w", err)
	}
	defer func() { _ = lock.Release() }()
	f, err := s.Load(ctx)
	if err != nil {
		return err
	}
	stale, err := change(&f)
	if err != nil {
		return err
	}
	slices.SortFunc(f.Entries, func(a, b TrustEntry) int { return strings.Compare(a.RepoRoot, b.RepoRoot) })
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return ErrTrustStore
	}
	if err := atomicWrite(ctx, s.path("trust.json"), append(data, '\n')); err != nil {
		return err
	}
	for _, sum := range stale {
		if !slices.ContainsFunc(f.Entries, func(e TrustEntry) bool { return e.PolicySHA256 == sum }) {
			_ = os.Remove(s.copyPath(sum))
		}
	}
	s.pruneMarkers(f.Entries)
	return nil
}

func readBounded(ctx context.Context, path string, limit int64) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	f, err := os.Open(path) //nolint:gosec // G304: a designed path under $SECRUNA_HOME or the repository root.
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, ErrTrustStore
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false, ErrTrustStore
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, false, ErrTrustStore
	}
	return data, true, nil
}

func atomicWrite(ctx context.Context, path string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return ErrTrustStore
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, werr := f.Write(data)
	if errors.Join(werr, f.Sync(), f.Close()) != nil || os.Rename(f.Name(), path) != nil {
		return ErrTrustStore
	}
	return nil
}
