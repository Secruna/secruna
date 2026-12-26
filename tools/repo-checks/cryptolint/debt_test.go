// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cryptolint

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestUnpinnedCryptoImports(t *testing.T) {
	t.Parallel()
	paths := []string{
		"github.com/secure-systems-lab/go-securesystemslib/dsse", "github.com/sigstore/sigstore/pkg/signature",
		"github.com/sigstore/sigstore-go/pkg/verify", "github.com/in-toto/in-toto-golang/in_toto",
		"github.com/theupdateframework/go-tuf", "github.com/golang-jwt/jwt", "github.com/golang-jwt/jwt/v4",
		"github.com/square/go-jose", "github.com/cristalhq/jwt", "github.com/kataras/jwt", "github.com/pascaldekloe/jwt",
		"go.step.sm/crypto", "software.sslmate.com/src/go-pkcs12", "github.com/youmark/pkcs8",
		"example.com/unknown/signature", "github.com/golang-jwt/jwt/v50", "golang.org/x/crypto-unapproved",
		// tech-stack.md §2 pins golang.org/x/crypto for Ed25519 helpers and HKDF only.
		"golang.org/x/crypto/md4", "golang.org/x/crypto/openpgp", "golang.org/x/crypto/blowfish", "github.com/miekg/pkcs11",
	}
	for _, allowed := range []bool{false, true} {
		imports := paths
		if allowed {
			imports = []string{
				"github.com/golang-jwt/jwt/v5", "golang.org/x/crypto/hkdf", "golang.org/x/crypto/ed25519",
				"github.com/yaronf/httpsign",
			}
		}
		files := map[string]string{}
		mod, source, sum := "module github.com/secruna/secruna\n\ngo 1.27.0\n", "// Package fixture exercises import policy.\npackage fixture\nimport (\n\"go/parser\"\n", "int(parser.ParseComments)"
		for i, path := range imports {
			stub := fmt.Sprintf("third_party/stub%d", i)
			mod += fmt.Sprintf("require %s v0.0.0\nreplace %s => ./%s\n", path, path, stub)
			// Semantic import versions require a matching major in go.mod.
			for _, major := range []string{"4", "5", "50"} {
				mod = strings.ReplaceAll(mod, "/v"+major+" v0.0.0", "/v"+major+" v"+major+".0.0")
			}
			files[stub+"/go.mod"] = "module " + path + "\n\ngo 1.27.0\n"
			files[stub+"/stub.go"] = "package stub\nconst Value = 1\n"
			source += fmt.Sprintf("c%d %q\n", i, path)
			sum += fmt.Sprintf(" + c%d.Value", i)
		}
		files["go.mod"], files["internal/fixture/imports.go"] = mod, source+")\n// Value uses the imported constants.\nfunc Value() int { return "+sum+" }\n"
		code, out := lint(t, fixture(t, files))
		if allowed {
			if code != 0 {
				t.Fatalf("approved imports: exit %d\n%s", code, out)
			}
		} else {
			for _, path := range imports {
				if !strings.Contains(out, "import '"+path+"' is not allowed from list 'sec6-crypto-only-pinned'") {
					t.Errorf("unlisted import %s was not rejected:\n%s", path, out)
				}
			}
		}
	}
}

func TestReleasePlatforms(t *testing.T) {
	t.Parallel()
	files := map[string]string{}
	platforms := []string{"darwin/arm64", "darwin/amd64", "linux/amd64", "linux/arm64", "windows/amd64"}
	for _, platform := range platforms {
		suffix := strings.ReplaceAll(platform, "/", "_") + ".go"
		files["internal/fixture/foreign_"+strings.ReplaceAll(platform, "/", "_")+"/compare_"+suffix] = readFile(t, "testdata/tokenbytes/compare.go")
		files["internal/fixture/random/rand_"+suffix] = "package random\nimport \"math/rand/v2\"\nfunc Value() uint64 { return rand.Uint64() }\n"
		files["internal/fixture/unlisted/crypto_"+suffix] = readFile(t, "testdata/unlisted/crypto.go")
	}
	files["internal/fixture/tagged/compare.go"] = "//go:build windows\n\n" + readFile(t, "testdata/tokenbytes/compare.go")
	code, stdout, stderr := run(t, fixture(t, files), fixtureEnv())
	if code != 1 {
		t.Errorf("exit %d, want 1: %s", code, stderr)
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if !strings.Contains(stdout, name+":") {
			t.Errorf("no finding for %s\n%s\n%s", name, stdout, stderr)
		}
	}
}

// Exercise the actual go test result cache without -count=1. Source times are fixed,
// so Go's recent-file safeguard cannot accidentally make this regression pass.
func TestRepositoryCacheInvalidation(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":                       readFile(t, filepath.Join(workTree, "go.mod")),
		"go.sum":                       readFile(t, filepath.Join(workTree, "go.sum")),
		"tools/repo-checks/kit/kit.go": readFile(t, "../kit/kit.go"),
		"internal/existing/clean.go":   "package existing\n",
		"tools/repo-checks/cacheprobe/gate_test.go": `package cacheprobe
import ("bytes"; "testing"; "github.com/secruna/secruna/tools/repo-checks/cryptolint")
func TestGate(t *testing.T) {
 var out bytes.Buffer
 if code := cryptolint.Run(t.Context(), "../../..", nil, &out, &out); code != 0 { t.Fatalf("exit %d: %s", code, out.String()) }
}
`,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			files["tools/repo-checks/cryptolint/"+e.Name()] = readFile(t, e.Name())
		}
	}
	dir := fixture(t, files)
	old := time.Unix(1, 0)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		return root.Chtimes(rel, old, old)
	}); err != nil {
		t.Fatal(err)
	}
	invoke := func() (string, error) {
		cmd := exec.CommandContext(t.Context(), "go", "test", "./tools/repo-checks/cacheprobe", "-run=TestGate")
		cmd.Dir, cmd.Env = dir, append(os.Environ(), fixtureEnv()...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	for _, name := range []string{"internal/existing/added.go", "internal/new/added.go"} {
		for i := range 2 {
			out, err := invoke()
			if err != nil {
				t.Fatalf("warm cache: %v\n%s", err, out)
			}
			if i == 1 && !strings.Contains(out, "(cached)") {
				t.Fatalf("cache not warmed: %s", out)
			}
		}
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("package "+filepath.Base(filepath.Dir(path))+"\nimport (\"bytes\"; \"github.com/secruna/secruna/pkg/sign\")\nfunc Same(a, b sign.MAC) bool { return bytes.Equal(a,b) }\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
		out, err := invoke()
		if err == nil || !strings.Contains(out, "SEC-6: bytes.Equal on sign.MAC") {
			t.Errorf("new source %s bypassed gate: %v\n%s", name, err, out)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReleaseTargetsMatchBuild(t *testing.T) {
	t.Parallel()
	for line := range strings.Lines(readFile(t, filepath.Join(workTree, "Makefile"))) {
		if strings.HasPrefix(line, "PLATFORMS := ") {
			if got := strings.Join(releasePlatforms(), " "); got != strings.TrimPrefix(strings.TrimSpace(line), "PLATFORMS := ") {
				t.Fatalf("cryptolint release targets differ from build targets: %s", got)
			}
			return
		}
	}
	t.Fatal("release target declaration not found")
}

func TestImportPolicyFailsClosed(t *testing.T) {
	t.Parallel()
	for _, policy := range []string{"", "[", "linters: {}", "linters: {settings: {depguard: {rules: {sec6-crypto-only-pinned: {list-mode: lax, allow: [$gostd]}}}}}", "linters: {settings: {depguard: {rules: {sec6-crypto-only-pinned: {list-mode: strict, allow: [$gostd, '*']}}}}}"} {
		dir := fixture(t, map[string]string{".golangci.yaml": policy}, "clean")
		if code, _, stderr := run(t, dir, fixtureEnv()); code != 2 {
			t.Errorf("invalid policy: exit %d, want 2: %s", code, stderr)
		}
	}
	dir := fixture(t, nil, "clean")
	if err := os.Remove(filepath.Join(dir, ".golangci.yaml")); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := run(t, dir, fixtureEnv()); code != 2 {
		t.Errorf("missing policy: exit %d, want 2: %s", code, stderr)
	}
}
