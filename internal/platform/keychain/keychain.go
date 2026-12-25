// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keychain

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
)

// Service is the keychain service (macOS, Secret Service) and the prefix of the Windows target.
const Service = "com.secruna.device"

// AccountPending is the account of the key before enrolment assigns a device id.
const AccountPending = "pending"

// EnvStorage names the environment variable whose value "file" forces the file store (CI).
const EnvStorage = "SECRUNA_KEY_STORAGE"

// Storage is the key_storage value of enrolment: where the key was stored.
type Storage string

// The two stores of guard-runtime §14.2.
const (
	StorageOS   Storage = "os_keychain"
	StorageFile Storage = "file"
)

// Purpose names the caller that loads the private key. Only these five may (guard-runtime §14.2, §14.8); the
// structure test callers_test.go ties each to its package. The local decision path has no purpose.
type Purpose string

// The callers allowed to load the private key.
const (
	PurposeSync     Purpose = "sync"
	PurposeApprover Purpose = "approver"
	PurposeDoctor   Purpose = "doctor"
	PurposeLogout   Purpose = "logout"
	// PurposeScanUpload is a secruna scan whose upload is due: explicit (--upload) or automatic on an enrolled device
	// (guard-runtime §14.8, ADR 0033 item 2); never a scan that sends nothing.
	PurposeScanUpload Purpose = "scan_upload"
)

// ErrNotFound is returned by a Backend for an item that does not exist.
var ErrNotFound = errors.New("keychain: item not found")

// ErrNoKey is returned by Load when neither store holds the key. A store that failed is reported as that failure:
// it may hold the key.
var ErrNoKey = errors.New("keychain: no device key")

// Backend is an operating-system credential store.
type Backend interface {
	Set(ctx context.Context, service, account, value string) error
	Get(ctx context.Context, service, account string) (string, error)
	Delete(ctx context.Context, service, account string) error
}

// Options locate the key. Getenv, Backend and Warn default to os.Getenv, the store of this platform and os.Stderr.
type Options struct {
	Home    string // $SECRUNA_HOME; the file fallback is control/device.key below it
	Account string // the device id, or AccountPending
	Getenv  func(string) string
	Backend Backend
	Warn    io.Writer
}

// validAccount keeps the account one plain word of at most 128 bytes: it is written into a security -i command line
// on macOS and into a Windows target name.
func validAccount(a string) bool {
	if a == "" || len(a) > 128 || a == "." || a == ".." {
		return false
	}
	for _, c := range a {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '.', c == '-':
		default:
			return false
		}
	}
	return true
}

// session is one call: the checked options and the at-most-one warning.
type session struct {
	Options

	forced, warned bool
}

func open(o Options) (*session, error) {
	s := &session{Options: o}
	if s.Getenv == nil {
		s.Getenv = os.Getenv
	}
	if s.Backend == nil {
		s.Backend = platformBackend()
	}
	if s.Warn == nil {
		s.Warn = os.Stderr
	}
	switch s.Getenv(EnvStorage) {
	case "":
	case string(StorageFile):
		s.forced = true
	default:
		return nil, fmt.Errorf("keychain: %s must be empty or %q", EnvStorage, StorageFile)
	}
	if !validAccount(s.Account) {
		return nil, errors.New("keychain: invalid account")
	}
	if s.Home == "" {
		return nil, errors.New("keychain: no home directory")
	}
	return s, nil
}

// fallback prints the one-line warning once per call. The store's error is not printed: it may carry its output.
func (s *session) fallback() {
	if s.warned {
		return
	}
	s.warned = true
	_, _ = fmt.Fprintln(s.Warn, "secruna: warning: the operating-system keychain is not available; "+
		"the device key is kept in $SECRUNA_HOME/control/device.key (mode 0600)")
}

// Store saves the key in the operating-system store, or in the file when fallback is permitted or forced.
// Linux permits fallback only when the session bus or Secret Service is unavailable.
func Store(ctx context.Context, o Options, key ed25519.PrivateKey) (Storage, error) {
	s, err := open(o)
	if err != nil {
		return "", err
	}
	if len(key) != ed25519.PrivateKeySize {
		return "", errors.New("keychain: not an Ed25519 private key")
	}
	if !s.forced {
		value := base64.StdEncoding.EncodeToString(key.Seed())
		if err := s.Backend.Set(ctx, Service, s.Account, value); err == nil {
			// Load prefers a key file, so an older one must not stay.
			if err := removeOlderFile(s.Home); err != nil {
				return "", err
			}
			return StorageOS, nil
		} else if !s.mayFallback(err) {
			return "", &storeError{"operating-system store refused the write", err}
		}
		s.fallback()
	}
	if err := writeFile(s.Home, key); err != nil {
		return "", err
	}
	return StorageFile, nil
}

// Load returns the key for one of the five allowed callers. An unknown purpose is refused before any store is read.
// A value that is present but unusable is an error, never a reason to look elsewhere. A key file is always the key
// stored last, because Store removes it when the operating-system store takes a key; it is preferred over an item
// that an earlier Store left there.
func Load(ctx context.Context, purpose Purpose, o Options) (ed25519.PrivateKey, Storage, error) {
	switch purpose {
	case PurposeSync, PurposeApprover, PurposeDoctor, PurposeLogout, PurposeScanUpload:
	default:
		return nil, "", errors.New("keychain: the device key is not loaded for this caller")
	}
	s, err := open(o)
	if err != nil {
		return nil, "", err
	}
	var storeErr error // why the store gave no answer; nil when it was not asked or the item is absent
	if !s.forced {
		value, err := s.Backend.Get(ctx, Service, s.Account)
		if err == nil {
			newer, err := hasKeyFile(s.Home)
			if err != nil {
				return nil, "", err
			}
			if !newer {
				key, err := decodeSeed(value)
				if err != nil {
					return nil, "", err
				}
				return key, StorageOS, nil
			}
		} else if !errors.Is(err, ErrNotFound) {
			// A store that refuses access is an error although a key file exists; an unavailable one is not.
			if !s.mayFallback(err) {
				return nil, "", &storeError{"operating-system store refused the read", err}
			}
			storeErr = err
		}
	}
	key, err := readFile(s.Home)
	if storeErr != nil && errors.Is(err, ErrNoKey) {
		return nil, "", &storeError{"the operating-system store failed and there is no key file", storeErr}
	}
	if err != nil {
		return nil, "", err
	}
	if storeErr != nil {
		s.fallback() // the key is read from the file although the store was not forced
	}
	return key, StorageFile, nil
}

// Delete attempts removal from both stores (logout), or only the file when forced.
// Absent items are not an error; other failures are returned even if the other store was cleared.
func Delete(ctx context.Context, o Options) error {
	s, err := open(o)
	if err != nil {
		return err
	}
	var storeErr error
	if !s.forced {
		if err := s.Backend.Delete(ctx, Service, s.Account); err != nil && !errors.Is(err, ErrNotFound) {
			storeErr = &storeError{"remove the operating-system key failed", err}
		}
	}
	return errors.Join(storeErr, removeFile(s.Home))
}

// storeError keeps backend output out of the message while preserving errors.Is/As.
type storeError struct {
	msg   string
	cause error
}

func (e *storeError) Error() string { return "keychain: " + e.msg }

func (e *storeError) Unwrap() error { return e.cause }

func decodeSeed(value string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("keychain: the keychain item is not an Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Backends may restrict fallback to confirmed unavailability. Other platforms retain their existing policy.
func (s *session) mayFallback(err error) bool {
	if b, ok := s.Backend.(interface{ fallbackAllowed(error) bool }); ok {
		return b.fallbackAllowed(err)
	}
	return true
}
