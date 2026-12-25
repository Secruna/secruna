// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keychain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// memBackend is an operating-system store in memory. fail makes every call fail; calls counts them.
type memBackend struct {
	items map[string]string
	fail  error
	calls int
}

func (m *memBackend) Set(_ context.Context, service, account, value string) error {
	m.calls++
	if m.fail != nil {
		return m.fail
	}
	if m.items == nil {
		m.items = map[string]string{}
	}
	m.items[service+"\x00"+account] = value
	return nil
}

func (m *memBackend) Get(_ context.Context, service, account string) (string, error) {
	m.calls++
	if m.fail != nil {
		return "", m.fail
	}
	v, ok := m.items[service+"\x00"+account]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (m *memBackend) Delete(_ context.Context, service, account string) error {
	m.calls++
	if m.fail != nil {
		return m.fail
	}
	if _, ok := m.items[service+"\x00"+account]; !ok {
		return ErrNotFound
	}
	delete(m.items, service+"\x00"+account)
	return nil
}

func env(storage string) func(string) string {
	return func(name string) string {
		if name == EnvStorage {
			return storage
		}
		return ""
	}
}

// testKey is a fixed key: the seed is 32 bytes of 0x2a, not a real key.
func testKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x2a}, ed25519.SeedSize))
}

func options(t *testing.T, b Backend, storage string, warn *bytes.Buffer) Options {
	t.Helper()
	return Options{Home: t.TempDir(), Account: AccountPending, Getenv: env(storage), Backend: b, Warn: warn}
}

func keyFile(o Options) string { return filepath.Join(o.Home, "control", "device.key") }

func TestRoundTripOSStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := &memBackend{}
	var warn bytes.Buffer
	o := options(t, b, "", &warn)
	o.Account = "dev_01J000000000000000000000"

	storage, err := Store(ctx, o, testKey())
	if err != nil || storage != StorageOS {
		t.Fatalf("Store = %q, %v; want %q", storage, err, StorageOS)
	}
	want := base64.StdEncoding.EncodeToString(testKey().Seed())
	if diff := cmp.Diff(map[string]string{Service + "\x00" + o.Account: want}, b.items); diff != "" {
		t.Fatalf("item (-want +got):\n%s", diff)
	}
	if _, err := os.Stat(keyFile(o)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file fallback was written: %v", err)
	}
	for _, p := range []Purpose{PurposeSync, PurposeApprover, PurposeDoctor, PurposeLogout, PurposeScanUpload} {
		key, storage, err := Load(ctx, p, o)
		if err != nil || storage != StorageOS || !key.Equal(testKey()) {
			t.Fatalf("Load(%s) = %q, %v; want the stored key from %q", p, storage, err, StorageOS)
		}
	}
	if err := Delete(ctx, o); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(ctx, PurposeSync, o); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Load after Delete: %v, want ErrNoKey", err)
	}
	if warn.Len() != 0 {
		t.Fatalf("warning without a fallback: %q", warn.String())
	}
}

func TestRoundTripFile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var warn bytes.Buffer
	o := options(t, &memBackend{}, "file", &warn)

	storage, err := Store(ctx, o, testKey())
	if err != nil || storage != StorageFile {
		t.Fatalf("Store = %q, %v; want %q", storage, err, StorageFile)
	}
	raw, err := os.ReadFile(keyFile(o))
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("not one PKCS #8 PEM block: %q", raw)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := parsed.(ed25519.PrivateKey); !ok || !k.Equal(testKey()) {
		t.Fatal("the PEM file does not hold the stored key")
	}
	key, storage, err := Load(ctx, PurposeLogout, o)
	if err != nil || storage != StorageFile || !key.Equal(testKey()) {
		t.Fatalf("Load = %q, %v; want the stored key from %q", storage, err, StorageFile)
	}
	if err := Delete(ctx, o); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyFile(o)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the key file survived Delete: %v", err)
	}
	if _, _, err := Load(ctx, PurposeSync, o); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Load after Delete: %v, want ErrNoKey", err)
	}
}

// TestFallbackOnStoreError is acceptance criterion 1: an unavailable operating-system store (Linux
// without a Secret Service) falls back to the file, mode 0600 in a 0700 directory, with one warning.
func TestFallbackOnStoreError(t *testing.T) {
	t.Parallel()
	checkFallback(t, &memBackend{fail: errors.New("org.freedesktop.DBus.Error.ServiceUnknown")}, true)
}

// TestFallbackWithoutOSStore runs acceptance criterion 1 through the store that platformBackend returns on a
// platform without one, so a store that claims success without keeping the key fails here.
func TestFallbackWithoutOSStore(t *testing.T) {
	t.Parallel()
	checkFallback(t, unavailable{}, false)
}

// checkFallback stores, loads and deletes through b, a store that fails, and asserts the file fallback. A nil b is
// the store of the platform that runs the test. deleteFails says whether Delete reports the store's failure: a
// failing store does; a platform without a store has no item to remove, so logout succeeds there.
func checkFallback(t *testing.T, b Backend, deleteFails bool) {
	t.Helper()
	ctx := context.Background()
	var warn bytes.Buffer
	o := options(t, b, "", &warn)
	// A control directory that exists with a wider mode is tightened.
	if err := os.MkdirAll(filepath.Join(o.Home, "control"), 0o755); err != nil {
		t.Fatal(err)
	}

	storage, err := Store(ctx, o, testKey())
	if err != nil || storage != StorageFile {
		t.Fatalf("Store = %q, %v; want %q", storage, err, StorageFile)
	}
	if got := strings.Count(warn.String(), "\n"); got != 1 || !strings.HasPrefix(warn.String(), "secruna: warning: ") {
		t.Fatalf("want exactly one warning line, got %q", warn.String())
	}
	if strings.Contains(warn.String(), "DBus") || strings.Contains(warn.String(), base64.StdEncoding.EncodeToString(testKey().Seed())) {
		t.Fatalf("the warning echoes the store error or the key: %q", warn.String())
	}
	if runtime.GOOS != "windows" { // Windows has no permission bits; the file inherits the profile's ACL
		checkMode(t, keyFile(o), 0o600)
		checkMode(t, filepath.Dir(keyFile(o)), 0o700)
	}
	warn.Reset()
	key, storage, err := Load(ctx, PurposeDoctor, o)
	if err != nil || storage != StorageFile || !key.Equal(testKey()) {
		t.Fatalf("Load = %q, %v; want the key from the file", storage, err)
	}
	if got := strings.Count(warn.String(), "\n"); got != 1 {
		t.Fatalf("Load from the fallback: want one warning line, got %q", warn.String())
	}
	if err := Delete(ctx, o); (err != nil) != deleteFails {
		t.Fatalf("Delete = %v; want an error: %v", err, deleteFails)
	}
	if _, err := os.Stat(keyFile(o)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the key file survived Delete: %v", err)
	}
}

func checkMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s: mode %o, want %o", filepath.Base(path), got, want)
	}
}

// TestForcedFile is acceptance criterion 2: SECRUNA_KEY_STORAGE=file never touches the
// operating-system store, on macOS too.
func TestForcedFile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := &memBackend{}
	var warn bytes.Buffer
	o := options(t, b, "file", &warn)
	if storage, err := Store(ctx, o, testKey()); err != nil || storage != StorageFile {
		t.Fatalf("Store = %q, %v", storage, err)
	}
	if _, _, err := Load(ctx, PurposeSync, o); err != nil {
		t.Fatal(err)
	}
	if err := Delete(ctx, o); err != nil {
		t.Fatal(err)
	}
	if b.calls != 0 || warn.Len() != 0 {
		t.Fatalf("forced file: %d store calls, warning %q", b.calls, warn.String())
	}
}

func TestRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, tc := range map[string]struct {
		storage, account string
		purpose          Purpose
	}{
		"unknown purpose":      {"", AccountPending, Purpose("hook")},
		"empty purpose":        {"", AccountPending, ""},
		"unknown storage":      {"keychain", AccountPending, PurposeSync},
		"empty account":        {"", "", PurposeSync},
		"account with a blank": {"", "dev 1", PurposeSync},
		"account with a quote": {"", "dev'1", PurposeSync},
		"account path":         {"", "../dev", PurposeSync},
		"account too long":     {"", strings.Repeat("a", 129), PurposeSync},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := &memBackend{items: map[string]string{Service + "\x00" + tc.account: base64.StdEncoding.EncodeToString(testKey().Seed())}}
			o := options(t, b, tc.storage, &bytes.Buffer{})
			o.Account = tc.account
			if key, _, err := Load(ctx, tc.purpose, o); err == nil || key != nil {
				t.Fatal("Load accepted the call")
			}
			if b.calls != 0 {
				t.Fatalf("the store was called %d times", b.calls)
			}
			if tc.purpose == PurposeSync {
				if _, err := Store(ctx, o, testKey()); err == nil {
					t.Fatal("Store accepted the call")
				}
			}
		})
	}
}

func TestCorruptKeyRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	seed := base64.StdEncoding.EncodeToString(testKey().Seed())
	for name, value := range map[string]string{
		"not base64":   "%%%",
		"short seed":   base64.StdEncoding.EncodeToString(make([]byte, 31)),
		"long value":   seed + seed,
		"empty":        "",
		"padded blank": " " + seed,
	} {
		t.Run("os/"+name, func(t *testing.T) {
			t.Parallel()
			o := options(t, &memBackend{items: map[string]string{Service + "\x00" + AccountPending: value}}, "", &bytes.Buffer{})
			if key, _, err := Load(ctx, PurposeSync, o); err == nil || key != nil {
				t.Fatal("a corrupt keychain value was loaded")
			}
		})
	}
	der, err := x509.MarshalPKCS8PrivateKey(testKey())
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{
		"garbage":   []byte("not a key\n"),
		"wrong pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}),
		"bad der":   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der[:10]}),
		"oversized": bytes.Repeat([]byte("A"), 64<<10),
	} {
		t.Run("file/"+name, func(t *testing.T) {
			t.Parallel()
			o := options(t, &memBackend{}, "file", &bytes.Buffer{})
			if err := os.MkdirAll(filepath.Dir(keyFile(o)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(keyFile(o), content, 0o600); err != nil {
				t.Fatal(err)
			}
			if key, _, err := Load(ctx, PurposeSync, o); err == nil || key != nil {
				t.Fatal("a corrupt key file was loaded")
			}
		})
	}
}

func TestStoreRejectsAnInvalidKey(t *testing.T) {
	t.Parallel()
	o := options(t, &memBackend{}, "", &bytes.Buffer{})
	if _, err := Store(context.Background(), o, ed25519.PrivateKey(make([]byte, 10))); err == nil {
		t.Fatal("Store accepted a key of the wrong size")
	}
}

func TestDeleteStoreFailure(t *testing.T) {
	t.Parallel()
	// An unavailable service may still hold a key saved before it stopped answering.
	for _, backendErr := range []error{errors.New("{{secret:backend-error:1}}"), errUnavailable, context.Canceled, context.DeadlineExceeded} {
		for _, fileState := range []string{"absent", "key", "unremovable"} {
			t.Run(backendErr.Error()+"/"+fileState, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				b := &memBackend{}
				var warn bytes.Buffer
				o := options(t, b, "", &warn)
				if _, err := Store(ctx, o, testKey()); err != nil {
					t.Fatal(err)
				}
				switch fileState {
				case "key":
					if err := writeFile(o.Home, testKey()); err != nil {
						t.Fatal(err)
					}
				case "unremovable":
					if err := os.MkdirAll(keyFile(o), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(keyFile(o), "occupied"), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				b.fail = backendErr
				before := b.calls
				err := Delete(ctx, o)
				if !errors.Is(err, backendErr) {
					t.Fatalf("Delete must preserve the store failure; got %v", err)
				}
				if strings.Contains(err.Error(), backendErr.Error()) || warn.Len() != 0 {
					t.Fatal("Delete exposed backend error text or printed a fallback warning")
				}
				if b.calls != before+1 || len(b.items) != 1 {
					t.Fatal("Delete must attempt OS deletion; failed deletion must leave the item")
				}
				if fileState == "unremovable" {
					var pathErr *os.PathError
					if !errors.As(err, &pathErr) {
						t.Fatal("Delete discarded the file removal failure")
					}
				} else if _, err := os.Stat(keyFile(o)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("Delete must remove the file even when OS deletion fails")
				}
			})
		}
	}
}

func TestDeleteBothStores(t *testing.T) {
	t.Parallel()
	for _, osItem := range []bool{false, true} {
		t.Run(map[bool]string{false: "absent", true: "present"}[osItem], func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			b := &memBackend{}
			var warn bytes.Buffer
			o := options(t, b, "", &warn)
			if osItem {
				if _, err := Store(ctx, o, testKey()); err != nil {
					t.Fatal(err)
				}
			}
			if err := writeFile(o.Home, testKey()); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				before := b.calls
				if err := Delete(ctx, o); err != nil {
					t.Fatal(err)
				}
				if b.calls != before+1 || len(b.items) != 0 || warn.Len() != 0 {
					t.Fatal("Delete must attempt OS deletion without a warning and remove the item")
				}
				if _, err := os.Stat(keyFile(o)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("Delete left the key file")
				}
			}
		})
	}
}

// TestLoadStoreFailureWithoutFile: when the store failed and no key file exists, nobody knows whether a key exists.
// Load reports the store failure, not ErrNoKey, and keeps the store's own text out of the message.
func TestLoadStoreFailureWithoutFile(t *testing.T) {
	t.Parallel()
	failure := errors.New("{{secret:backend-error:1}}")
	for name, b := range map[string]Backend{
		"fallback permitted": &memBackend{fail: failure},
		"fallback refused":   &strictBackend{memBackend{fail: failure}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var warn bytes.Buffer
			key, storage, err := Load(context.Background(), PurposeSync, options(t, b, "", &warn))
			if key != nil || storage != "" || !errors.Is(err, failure) || errors.Is(err, ErrNoKey) {
				t.Fatalf("Load = %q, %v; want the store failure and not ErrNoKey", storage, err)
			}
			if strings.Contains(err.Error(), failure.Error()) || warn.Len() != 0 {
				t.Fatalf("Load exposed backend text or warned about a file that does not exist: %v, %q", err, warn.String())
			}
		})
	}
}

// TestKeyFileModeChecked: a key file that another account can read or write is refused, and its mode is left alone.
func TestKeyFileModeChecked(t *testing.T) {
	t.Parallel()
	for mode, ok := range map[os.FileMode]bool{0o600: true, 0o400: true, 0o640: false, 0o604: false, 0o620: false, 0o644: false} {
		t.Run(mode.String(), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			o := options(t, &memBackend{}, "file", &bytes.Buffer{})
			if _, err := Store(ctx, o, testKey()); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(keyFile(o), mode); err != nil {
				t.Fatal(err)
			}
			// Windows has no permission bits; the file inherits the profile's ACL.
			ok := ok || runtime.GOOS == "windows"
			key, _, err := Load(ctx, PurposeSync, o)
			if (err == nil) != ok || (key != nil) != ok {
				t.Fatalf("Load of a key file with mode %o: %v; want it loaded: %v", mode, err, ok)
			}
			if errors.Is(err, ErrNoKey) {
				t.Fatal("a refused key file was reported as absent")
			}
			if runtime.GOOS != "windows" {
				checkMode(t, keyFile(o), mode)
			}
		})
	}
}

// TestKeyFileNotRegular: Load refuses a key path that is a link or a directory, also when the link's target is a
// good key; Store replaces a link and never writes through it.
func TestKeyFileNotRegular(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("directory", func(t *testing.T) {
		t.Parallel()
		o := options(t, &memBackend{}, "file", &bytes.Buffer{})
		if err := os.MkdirAll(keyFile(o), 0o700); err != nil {
			t.Fatal(err)
		}
		if key, _, err := Load(ctx, PurposeSync, o); err == nil || errors.Is(err, ErrNoKey) || key != nil {
			t.Fatalf("Load of a directory: %v", err)
		}
	})
	t.Run("link", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			return // creating a link needs a privilege there
		}
		o := options(t, &memBackend{}, "file", &bytes.Buffer{})
		if _, err := Store(ctx, o, testKey()); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(filepath.Dir(keyFile(o)), "other")
		if err := os.Rename(keyFile(o), target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("other", keyFile(o)); err != nil {
			t.Fatal(err)
		}
		if key, _, err := Load(ctx, PurposeSync, o); err == nil || errors.Is(err, ErrNoKey) || key != nil {
			t.Fatalf("Load through a link: %v", err)
		}
		before, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		second := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x2b}, ed25519.SeedSize))
		if _, err := Store(ctx, o, second); err != nil {
			t.Fatal(err)
		}
		if after, err := os.ReadFile(target); err != nil || !bytes.Equal(before, after) {
			t.Fatalf("Store wrote through the link: %v", err)
		}
		checkMode(t, keyFile(o), 0o600)
		if key, _, err := Load(ctx, PurposeSync, o); err != nil || !key.Equal(second) {
			t.Fatalf("Load after Store replaced the link: %v", err)
		}
	})
}
