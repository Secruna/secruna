// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// RulePrivate keeps public channels and temporary signing keys out of private releases (ADR 0029).
const RulePrivate = "W13 private release"

// Keep generator arguments literal: alternate verifiers or keys bypass its trust anchor.
const (
	publicInstaller  = "tools/go run ./tools/gen/installci --dry-run --release dist/release --cosign bin/cosign"
	privateInstaller = publicInstaller + " --key release/cosign.pub"
)

var publicChannel = regexp.MustCompile(`(?i)\bnpm\b|homebrew-tap|ghcr\.io|docker/(build-push-action|login-action)|\bdocker\s+(push|buildx|manifest\s+push)\b|\bcosign\s+attest|sigstore\.dev|actions/attest|\bgh\s+attestation|slsa-framework/|\bplugin\b|actionmirror|action-mirror`)

func publicOnly(value string) bool {
	value = strings.TrimSpace(value)
	return value == "vars.RELEASE_MODE == 'public'" || value == "${{ vars.RELEASE_MODE == 'public' }}"
}

func checkReleaseMode(content string, report func(int, string, string)) {
	var workflow struct {
		Jobs map[string]yaml.Node `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(content), &workflow); err != nil || len(workflow.Jobs) == 0 {
		report(1, RulePrivate, "release mode cannot be checked: invalid workflow")
		return
	}
	for id, node := range workflow.Jobs {
		var job struct {
			If, Environment, Uses string
			Steps                 []yaml.Node
		}
		if err := node.Decode(&job); err != nil {
			report(node.Line, RulePrivate, "release mode cannot be checked: invalid job")
			continue
		}
		guarded := publicOnly(job.If)
		if publicChannel.MatchString(id+" "+job.Uses) && !guarded {
			report(node.Line, RulePrivate, "public channel jobs require vars.RELEASE_MODE == 'public'")
		}
		dry := id == "private-self-test"
		if dry && (job.Environment != "" || secretsContext.MatchString(nodeText(node))) {
			report(node.Line, RulePrivate, "private-self-test must not use an environment or secrets")
		}
		for _, node := range job.Steps {
			var step struct{ If, Run string }
			if err := node.Decode(&step); err != nil {
				report(node.Line, RulePrivate, "release mode cannot be checked: invalid step")
				continue
			}
			public := publicChannel.MatchString(nodeText(node))
			for _, command := range strings.Split(strings.ReplaceAll(step.Run, "\\\n", " "), "\n") {
				command = strings.TrimSpace(command)
				if strings.Contains(command, "tools/gen/installci") {
					switch command {
					case privateInstaller:
						// The generator verifies the private signature without transparency-log access.
					case publicInstaller:
						public = true
					default:
						report(node.Line, RulePrivate, "installer generation requires the fixed verifier, release path and verification mode")
					}
				}
				// GoReleaser must omit images, publication and announcements in a private release,
				// and private-self-test must also skip implicit signing and SBOM steps.
				if strings.Contains(command, "goreleaser release ") {
					skips := map[string]bool{}
					for _, field := range strings.Fields(command) {
						if strings.HasPrefix(field, "--skip=") {
							for _, skip := range strings.Split(strings.TrimPrefix(field, "--skip="), ",") {
								skips[skip] = true
							}
						}
					}
					snapshot := strings.Contains(command, "--snapshot")
					if !skips["docker"] || (!snapshot && (!skips["publish"] || !skips["announce"])) {
						public = true
					}
					if dry && (!skips["sign"] || !skips["sbom"]) {
						report(node.Line, RulePrivate, "private-self-test goreleaser must skip sign and sbom")
					}
				}
				cosign := strings.Contains(command, "cosign ")
				signs := cosign && strings.Contains(command, "cosign sign")
				verifies := cosign && strings.Contains(command, "verify-blob ")
				keyed := strings.Contains(command, "--key ")
				public = public || ((signs || verifies) && !keyed)
				if signs && keyed && !strings.Contains(command, "--tlog-upload=false") {
					report(node.Line, RulePrivate, "key signing must disable transparency log upload")
				}
				if verifies && keyed && !strings.Contains(command, "--insecure-ignore-tlog=true") {
					report(node.Line, RulePrivate, "key verification must not query the transparency log")
				}
				if strings.Contains(command, "generate-key-pair") && (!dry || !strings.Contains(command, `--output-key-prefix "$RUNNER_TEMP/private-signing/cosign"`)) {
					report(node.Line, RulePrivate, "key generation is confined to private-self-test in RUNNER_TEMP")
				}
				if verifies && keyed {
					key := "--key release/cosign.pub "
					if dry {
						key = `--key "$RUNNER_TEMP/private-signing/cosign.pub" `
					}
					if !strings.Contains(command, key) {
						report(node.Line, RulePrivate, "unexpected verification key outside the private dry run")
					}
				}
				if signs && keyed {
					key := "--key env://COSIGN_PRIVATE_KEY"
					if dry {
						key = `--key "$RUNNER_TEMP/private-signing/cosign.key"`
					}
					if !strings.Contains(command, key+" ") {
						report(node.Line, RulePrivate, "unexpected signing key: generated keys belong only to private-self-test")
					}
				}
				if strings.Contains(command, "release/cosign.pub") && command != privateInstaller && command != "if [ ! -s release/cosign.pub ]; then" && command != "bin/cosign verify-blob --key release/cosign.pub --signature dist/release/checksums.txt.sig --insecure-ignore-tlog=true dist/release/checksums.txt" {
					report(node.Line, RulePrivate, "the committed public key may only be checked for presence and used for verification")
				}
			}
			if public && !guarded && !publicOnly(step.If) {
				report(node.Line, RulePrivate, "public channel steps require vars.RELEASE_MODE == 'public'")
			}
		}
	}
}

func nodeText(node yaml.Node) string {
	var out strings.Builder
	out.WriteString(node.Value)
	for _, child := range node.Content {
		out.WriteByte(' ')
		out.WriteString(nodeText(*child))
	}
	return out.String()
}

// CheckGoReleaser verifies that .goreleaser.yaml defines no implicit signing,
// SBOM, announcement or publishing hooks that could contact public channels
// during a private release, and declares the GitHub repository explicitly so
// local clones do not rely on git remote origin.
func CheckGoReleaser(content string) []Violation {
	const file = ".goreleaser.yaml"

	var cfg struct {
		Signs       []yaml.Node `yaml:"signs"`
		BinarySigns []yaml.Node `yaml:"binary_signs"`
		DockerSigns []yaml.Node `yaml:"docker_signs"`
		SBOMs       []yaml.Node `yaml:"sboms"`
		Publishers  []yaml.Node `yaml:"publishers"`
		Announces   yaml.Node   `yaml:"announces"`

		Dockers []struct {
			ID       string `yaml:"id"`
			SkipPush string `yaml:"skip_push"`
		} `yaml:"dockers"`
		HomebrewCasks []struct {
			Name       string `yaml:"name"`
			SkipUpload string `yaml:"skip_upload"`
		} `yaml:"homebrew_casks"`
		Brews []struct {
			Name       string `yaml:"name"`
			SkipUpload string `yaml:"skip_upload"`
		} `yaml:"brews"`
		Release struct {
			GitHub struct {
				Owner string `yaml:"owner"`
				Name  string `yaml:"name"`
			} `yaml:"github"`
		} `yaml:"release"`
	}

	if err := yaml.Unmarshal([]byte(content), &cfg); err != nil {
		return []Violation{{File: file, Line: 1, Rule: RulePrivate, Text: "invalid .goreleaser.yaml"}}
	}

	var violations []Violation
	add := func(line int, text string) {
		if line <= 0 {
			line = 1
		}
		violations = append(violations, Violation{File: file, Line: line, Rule: RulePrivate, Text: text})
	}

	if len(cfg.Signs) > 0 {
		add(cfg.Signs[0].Line, "signs section is forbidden: private releases sign checksums explicitly without keyless signing")
	}
	if len(cfg.BinarySigns) > 0 {
		add(cfg.BinarySigns[0].Line, "binary_signs section is forbidden: private releases sign checksums explicitly")
	}
	if len(cfg.DockerSigns) > 0 {
		add(cfg.DockerSigns[0].Line, "docker_signs section is forbidden: images are signed only in public mode")
	}
	if len(cfg.SBOMs) > 0 {
		add(cfg.SBOMs[0].Line, "sboms section is forbidden: release.yml generates SPDX SBOMs explicitly")
	}
	if len(cfg.Publishers) > 0 {
		add(cfg.Publishers[0].Line, "publishers section is forbidden: release.yml controls every publication channel")
	}
	if cfg.Announces.Kind != 0 {
		add(cfg.Announces.Line, "announces section is forbidden: private releases must not announce to public channels")
	}
	for _, d := range cfg.Dockers {
		if strings.TrimSpace(strings.ToLower(d.SkipPush)) != "true" {
			add(1, "dockers entry "+d.ID+" must set skip_push: true")
		}
	}
	for _, cask := range cfg.HomebrewCasks {
		if strings.TrimSpace(strings.ToLower(cask.SkipUpload)) != "true" {
			add(1, "homebrew_casks entry "+cask.Name+" must set skip_upload: true")
		}
	}
	for _, brew := range cfg.Brews {
		if strings.TrimSpace(strings.ToLower(brew.SkipUpload)) != "true" {
			add(1, "brews entry "+brew.Name+" must set skip_upload: true")
		}
	}
	if strings.TrimSpace(cfg.Release.GitHub.Owner) == "" || strings.TrimSpace(cfg.Release.GitHub.Name) == "" {
		add(1, "release.github.owner and release.github.name must be set explicitly")
	}

	return violations
}
