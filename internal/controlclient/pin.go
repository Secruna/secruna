// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"go.yaml.in/yaml/v3"
)

// systemPin reads a bounded, scalar-only system configuration. Only an absent
// file means unpinned; malformed or unreadable configuration refuses login.
func systemPin(ctx context.Context, path string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if path == "" {
		path = "/etc/secruna/control.yaml"
		if runtime.GOOS == "windows" {
			path = `C:\ProgramData\Secruna\control.yaml`
		}
	}
	invalid := errors.New("controlclient: invalid system Control pin")
	rootDir, err := os.OpenRoot(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", invalid
	}
	defer func() { _ = rootDir.Close() }()
	name := filepath.Base(path)
	info, err := rootDir.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return "", "", nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return "", "", invalid
	}
	f, err := rootDir.Open(name)
	if err != nil {
		return "", "", invalid
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > 4096 {
		return "", "", invalid
	}
	decoder := yaml.NewDecoder(io.LimitReader(f, 4097))
	var doc yaml.Node
	if decoder.Decode(&doc) != nil || !errors.Is(decoder.Decode(new(yaml.Node)), io.EOF) || len(doc.Content) != 1 {
		return "", "", invalid
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || len(root.Content) != 4 {
		return "", "", invalid
	}
	values := map[string]string{}
	for i := 0; i < len(root.Content); i += 2 {
		key, value := root.Content[i], root.Content[i+1]
		if key.Kind != yaml.ScalarNode || value.Kind != yaml.ScalarNode || value.Tag != "!!str" || values[key.Value] != "" || (key.Value != "url" && key.Value != "org_id") {
			return "", "", invalid
		}
		values[key.Value] = value.Value
	}
	if !originOK(values["url"]) || !wireID(values["org_id"], "org") {
		return "", "", invalid
	}
	return values["url"], values["org_id"], ctx.Err()
}
