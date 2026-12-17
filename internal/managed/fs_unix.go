// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package managed

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// unixFS is the operating system's file system with the owner from the stat record.
type unixFS struct{}

func systemFS() FS { return unixFS{} }

func describe(fi fs.FileInfo) (Info, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return Info{}, errors.New("managed: owner unavailable")
	}
	return Info{UID: int(st.Uid), Mode: fi.Mode()}, nil
}

func (unixFS) Lstat(name string) (Info, error) {
	fi, err := os.Lstat(name)
	if err != nil {
		return Info{}, err
	}
	return describe(fi)
}

func (unixFS) Open(name string, limit int64) ([]byte, Info, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: name is one of the fixed managed-configuration paths
	if err != nil {
		return nil, Info{}, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, Info{}, err
	}
	info, err := describe(fi)
	if err != nil || !info.Mode.IsRegular() {
		return nil, info, errors.New("managed: not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	return data, info, err
}
