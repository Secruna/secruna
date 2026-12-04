// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keychain

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// maxKeyFile bounds the read of the key file; a PKCS #8 PEM Ed25519 key is 119 bytes.
const maxKeyFile = 4 << 10

func keyPath(home string) (dir, file string) {
	dir = filepath.Join(home, "control")
	return dir, filepath.Join(dir, "device.key")
}

// writeFile writes the key as PKCS #8 PEM with mode 0600 into control/ with mode 0700, through a temporary file
// in the same directory and a rename.
func writeFile(home string, key ed25519.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("keychain: encode the key: %w", err)
	}
	dir, path := keyPath(home)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("keychain: create the key directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory needs its search bit; 0700 is the designed mode (§14.2)
		return fmt.Errorf("keychain: restrict the key directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".device.key-*")
	if err != nil {
		return fmt.Errorf("keychain: write the key file: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	err = errors.Join(
		tmp.Chmod(0o600),
		pem.Encode(tmp, &pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		tmp.Sync(),
		tmp.Close(),
	)
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return fmt.Errorf("keychain: write the key file: %w", err)
	}
	return nil
}

func readFile(home string) (ed25519.PrivateKey, error) {
	dir, _ := keyPath(home)
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoKey
	}
	if err != nil {
		return nil, fmt.Errorf("keychain: open the key directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open("device.key")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoKey
	}
	if err != nil {
		return nil, fmt.Errorf("keychain: open the key file: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, fmt.Errorf("keychain: read the key file: %w", err)
	}
	block, _ := pem.Decode(raw)
	if len(raw) > maxKeyFile || block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("keychain: the key file is not a PKCS #8 PEM key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("keychain: the key file is not an Ed25519 key")
	}
	return key, nil
}

func removeFile(home string) error {
	_, path := keyPath(home)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("keychain: remove the key file: %w", err)
	}
	return nil
}
