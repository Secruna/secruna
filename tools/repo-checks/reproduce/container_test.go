// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/tools/repo-checks/reproduce"
)

// Exercise the real container entrypoint and pins installer with an offline
// command double. This checks orchestration, not container reproducibility.
func TestContainerEntrypoint(t *testing.T) {
	t.Parallel()

	script, err := filepath.Abs("container.sh")
	if err != nil {
		t.Fatal(err)
	}

	pins, err := os.ReadFile("../../pins.sh")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, mode, goMod, pinsTxt, want string
		fail                             bool
	}{
		{
			name:    "release",
			mode:    "release",
			goMod:   "module example.com/rebuild\n\ntoolchain go1.26.0\n",
			pinsTxt: "goreleaser example.com/goreleaser@v1.2.3\n",
			want:    "release --clean --skip=publish,docker,announce",
		},
		{
			name:    "snapshot",
			mode:    "snapshot",
			goMod:   "module example.com/rebuild\n\ntoolchain go1.26.0\n",
			pinsTxt: "# comment\ngoreleaser example.com/goreleaser@v1.2.3\n",
			want:    "release --snapshot --clean --skip=docker",
		},
		{
			name:    "missing pin",
			mode:    "snapshot",
			goMod:   "module example.com/rebuild\n\ntoolchain go1.26.0\n",
			pinsTxt: "goreleaser \n",
			fail:    true,
		},
		{
			name:    "commented pin",
			mode:    "snapshot",
			goMod:   "module example.com/rebuild\n\ntoolchain go1.26.0\n",
			pinsTxt: "# goreleaser example.com/goreleaser@v1.2.3\n",
			fail:    true,
		},
		{
			name:    "malformed pin without version",
			mode:    "snapshot",
			goMod:   "module example.com/rebuild\n\ntoolchain go1.26.0\n",
			pinsTxt: "goreleaser example.com/goreleaser\n",
			fail:    true,
		},
		{
			name:    "missing toolchain",
			mode:    "snapshot",
			goMod:   "module example.com/rebuild\n",
			pinsTxt: "goreleaser example.com/goreleaser@v1.2.3\n",
			fail:    true,
		},
		{
			name:    "unknown mode",
			mode:    "unknown",
			goMod:   "module example.com/rebuild\n\ntoolchain go1.26.0\n",
			pinsTxt: "goreleaser example.com/goreleaser@v1.2.3\n",
			fail:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			for name, data := range map[string]string{
				"go.mod":                 tc.goMod,
				"tools/pinned-tools.txt": tc.pinsTxt,
				"tools/pins.sh":          string(pins),
				"fake/go": `#!/bin/sh
set -eu
[ "$*" = 'install example.com/goreleaser@v1.2.3' ]
[ "$GOTOOLCHAIN" = go1.26.0 ]
[ "$GOFLAGS" = -mod=readonly ]
[ "${CGO_ENABLED:-}" = 0 ]
[ "$GOPROXY" = https://proxy.golang.org ]
[ "$GOSUMDB" = sum.golang.org ]
[ "$GOBIN" = "$PWD/bin" ]
printf 'installed\n' > installed
cat > "$GOBIN/goreleaser" <<'SCRIPT'
#!/bin/sh
set -eu
[ "$GOTOOLCHAIN" = go1.26.0 ]
[ "$GOFLAGS" = -mod=readonly ]
[ "$GOPROXY" = https://proxy.golang.org ]
[ "$GOSUMDB" = sum.golang.org ]
[ "$GIT_CONFIG_COUNT" = 1 ]
[ "$GIT_CONFIG_KEY_0" = safe.directory ]
[ "$GIT_CONFIG_VALUE_0" = "$PWD" ]
printf '%s\n' "$*" > invoked
SCRIPT
chmod +x "$GOBIN/goreleaser"
`,
			} {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(path, []byte(data), 0o755); err != nil {
					t.Fatal(err)
				}
			}

			cmd := exec.CommandContext(t.Context(), "sh", script, tc.mode)
			cmd.Dir = root
			cmd.Env = []string{"PATH=" + filepath.Join(root, "fake") + ":/usr/bin:/bin", "HOME=" + root}

			out, err := cmd.CombinedOutput()
			if tc.fail {
				if err == nil {
					t.Fatalf("invalid input succeeded: %s", out)
				}

				if _, err := os.Stat(filepath.Join(root, "installed")); !os.IsNotExist(err) {
					t.Fatal("invalid input reached installation")
				}

				return
			}

			if err != nil {
				t.Fatalf("container.sh: %v: %s", err, out)
			}

			invoked, err := os.ReadFile(filepath.Join(root, "invoked"))
			if err != nil || strings.TrimSpace(string(invoked)) != tc.want {
				t.Fatalf("invocation = %q, %v; want %q", invoked, err, tc.want)
			}
		})
	}
}

// Verify the real repository files that `make reproduce` and container.sh read:
// go.mod toolchain, tools/pinned-tools.txt goreleaser module@version pin,
// tools/pins.sh go install path, and .goreleaser.yaml targets, flags, snapshot
// version template and container-safe before-hooks.
func TestRepositoryConfigMatchesReproduce(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..", "..")

	goMod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}

	var toolchains []string
	for _, line := range strings.Split(string(goMod), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "toolchain" && strings.HasPrefix(fields[1], "go") {
			toolchains = append(toolchains, fields[1])
		}
	}

	if len(toolchains) != 1 {
		t.Fatalf("go.mod toolchains = %q, want exactly one go<version> line", toolchains)
	}

	pinsTxt, err := os.ReadFile(filepath.Join(root, "tools", "pinned-tools.txt"))
	if err != nil {
		t.Fatal(err)
	}

	var goreleaserPins []string
	for _, line := range strings.Split(string(pinsTxt), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) == 2 && fields[0] == "goreleaser" {
			goreleaserPins = append(goreleaserPins, fields[1])
		}
	}

	if len(goreleaserPins) != 1 || !strings.Contains(goreleaserPins[0], "@v") {
		t.Fatalf("pinned-tools.txt goreleaser pins = %q, want one module@vX.Y.Z entry", goreleaserPins)
	}

	pinsScript, err := os.ReadFile(filepath.Join(root, "tools", "pins.sh"))
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(pinsScript), `go install "$want"`) {
		t.Error("tools/pins.sh does not install pinned Go tools with go install")
	}

	goreleaserRaw, err := os.ReadFile(filepath.Join(root, ".goreleaser.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	var cfg struct {
		Dist   string `yaml:"dist"`
		Before struct {
			Hooks []string `yaml:"hooks"`
		} `yaml:"before"`
		Builds []struct {
			ID           string   `yaml:"id"`
			Env          []string `yaml:"env"`
			GOOS         []string `yaml:"goos"`
			GOARCH       []string `yaml:"goarch"`
			Flags        []string `yaml:"flags"`
			ModTimestamp string   `yaml:"mod_timestamp"`
			Ignore       []struct {
				GOOS   string `yaml:"goos"`
				GOARCH string `yaml:"goarch"`
			} `yaml:"ignore"`
		} `yaml:"builds"`
		Notarize struct {
			MacOS []struct {
				Enabled string `yaml:"enabled"`
			} `yaml:"macos"`
		} `yaml:"notarize"`
		Snapshot struct {
			VersionTemplate string `yaml:"version_template"`
		} `yaml:"snapshot"`
	}

	if err := yaml.Unmarshal(goreleaserRaw, &cfg); err != nil {
		t.Fatalf("parse .goreleaser.yaml: %v", err)
	}

	if cfg.Dist != "dist/release" {
		t.Errorf(".goreleaser.yaml dist = %q, want dist/release", cfg.Dist)
	}

	if cfg.Snapshot.VersionTemplate != "{{ .Version }}-SNAPSHOT-{{ .ShortCommit }}" {
		t.Errorf(".goreleaser.yaml snapshot.version_template = %q, want {{ .Version }}-SNAPSHOT-{{ .ShortCommit }}", cfg.Snapshot.VersionTemplate)
	}

	for _, hook := range cfg.Before.Hooks {
		cmd := strings.Fields(hook)
		if len(cmd) == 0 || cmd[0] != "echo" {
			t.Errorf(".goreleaser.yaml before.hooks entry %q needs tools outside a minimal golang container", hook)
		}
	}

	if len(cfg.Builds) != 1 || cfg.Builds[0].ID != "secruna" {
		t.Fatalf(".goreleaser.yaml builds = %+v, want single build secruna", cfg.Builds)
	}

	build := cfg.Builds[0]
	for _, wantFlag := range []string{"-trimpath", "-buildvcs=false", "-mod=readonly"} {
		if !slices.Contains(build.Flags, wantFlag) {
			t.Errorf(".goreleaser.yaml builds[0].flags lacks %q", wantFlag)
		}
	}

	if !slices.Contains(build.Env, "CGO_ENABLED=0") {
		t.Error(".goreleaser.yaml builds[0].env lacks CGO_ENABLED=0")
	}

	if build.ModTimestamp != "{{ .CommitTimestamp }}" {
		t.Errorf(".goreleaser.yaml mod_timestamp = %q, want {{ .CommitTimestamp }}", build.ModTimestamp)
	}

	ignored := map[string]bool{}
	for _, item := range build.Ignore {
		ignored[item.GOOS+"/"+item.GOARCH] = true
	}

	var targets []string
	for _, goos := range build.GOOS {
		for _, goarch := range build.GOARCH {
			target := goos + "/" + goarch
			if !ignored[target] {
				targets = append(targets, target)
			}
		}
	}

	slices.Sort(targets)

	if !slices.Equal(targets, reproduce.Targets()) {
		t.Errorf(".goreleaser.yaml targets = %v, want %v", targets, reproduce.Targets())
	}

	for _, entry := range cfg.Notarize.MacOS {
		if !strings.Contains(entry.Enabled, "not .IsSnapshot") || !strings.Contains(entry.Enabled, "MACOS_SIGN_P12") {
			t.Errorf(".goreleaser.yaml notarize.macos enabled = %q, must stay off in snapshots and without MACOS_SIGN_P12", entry.Enabled)
		}
	}
}
