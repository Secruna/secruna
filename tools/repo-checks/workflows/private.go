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
	publicInstaller  = "tools/go run ./tools/gen/installci --release dist/release --cosign bin/cosign"
	privateInstaller = publicInstaller + " --key release/cosign.pub"
	// The installer is signed like checksums.txt, so its pinned digest has a signed source.
	privateInstallerVerify = "bin/cosign verify-blob --key release/cosign.pub --signature dist/release/install-ci.sh.sig --insecure-ignore-tlog=true dist/release/install-ci.sh"
)

var (
	publicChannel = regexp.MustCompile(`(?i)\bp?npm\b|\b(yarn|bun)\s+publish\b|\bnpmjs\.(org|com)\b|homebrew-tap|ghcr\.io|docker/(build-push-action|login-action)|\bdocker\s+(push|buildx|(image|manifest)\s+push)\b|\b(crane|oras|podman|buildah|skopeo)\s+(push|copy|cp)\b|\bregctl\s+(image|artifact)\s+(copy|put)\b|cosign["'}]*\s+(upload|copy|attach)\b|\bko\s+(publish|build|resolve|apply)\b|\battest\b|/attestations\b|rekor-cli|ACTIONS_ID_TOKEN_REQUEST|sigstore\.dev|actions/attest|\bgh\s+attestation|slsa-framework/|\bplugin\b|action[-_]?mirror`)
	// cosign may be called through a variable; sign-blob and verify-blob are its own subcommands.
	signCommand   = regexp.MustCompile(`(?i)\bsign-blob\b|cosign["'}]*\s+sign\b`)
	verifyCommand = regexp.MustCompile(`\bverify-blob\b`)
	// A generator's verifier flag, whatever the generator is called or where it was built.
	verifierFlag = regexp.MustCompile(`(?:^|\s)--?cosign(?:=|\s+)(\S*)`)
	// The directory of the trust anchor, entered or named as a destination.
	anchorDirectory = regexp.MustCompile(`(?:^|[\s;&|(="'])(?:\./release/?|release/)["']?(?:$|[\s;&|)])|\b(?:cd|pushd)\s+["']?(?:\./)?release\b|-C\s+["']?(?:\./)?release\b`)
	// The same directory below the work tree by its full path, and any variable, glob or brace below it.
	anchorWorkspace = regexp.MustCompile(`(?:GITHUB_WORKSPACE\}?|\bPWD\}?|github\.workspace\s*\}\})["']?/release(?:/|["']?(?:$|[\s;&|)]))`)
	anchorComposed  = regexp.MustCompile(`(?:^|[\s;&|(="'<>])(?:\./)?release/["']?[$*?{\[]`)
	// A public key of another workflow's own, below the runner's temporary directory.
	temporaryKey = regexp.MustCompile(`(?:\$RUNNER_TEMP|\$\{RUNNER_TEMP\}|\$\{\{\s*runner\.temp\s*\}\})(?:/[A-Za-z0-9_-]+)*/cosign\.pub\b`)
	// A setting that is the directory itself, and the action inputs that take a path.
	anchorSetting = regexp.MustCompile(`^(?:\./|\$\{\{\s*github\.workspace\s*\}\}/)?release(?:/.*)?$`)
	pathInput     = regexp.MustCompile(`(?i)path|dir|dest|folder|output|file`)
	// The egress list of a harden-runner step that serves both release modes: the public list,
	// then the private one. An action's pre step ignores the step's if, so one step per mode
	// would install the first step's list in both modes.
	modeEgress = regexp.MustCompile(`^\$\{\{ vars\.RELEASE_MODE == 'public' && '([^']+)' \|\| '([^']+)' \}\}$`)
)

// ModeEgress splits a harden-runner allowed-endpoints value of the form
// ${{ vars.RELEASE_MODE == 'public' && '<public>' || '<private>' }} into its two lists.
func ModeEgress(value string) (public, private string, ok bool) {
	m := modeEgress.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

const (
	privateCheck  = "if [ ! -s release/cosign.pub ]; then"
	privateVerify = "bin/cosign verify-blob --key release/cosign.pub --signature dist/release/checksums.txt.sig --insecure-ignore-tlog=true dist/release/checksums.txt"
	dryPublicKey  = `"$RUNNER_TEMP/private-signing/cosign.pub"`
)

func privateOnly(value string) bool {
	value = strings.TrimSpace(value)
	return value == "vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private'" || value == "${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}"
}

// trustAnchorWrite reports a command that names the committed public key or
// its directory outside the fixed presence check, verification and installer.
func trustAnchorWrite(command string, dry bool) bool {
	if command == privateInstaller || command == privateCheck || command == privateVerify || command == privateInstallerVerify {
		return false
	}
	rest := command
	if dry {
		rest = strings.ReplaceAll(rest, dryPublicKey, "")
	}
	return strings.Contains(rest, "cosign.pub") || namesAnchor(command)
}

// namesAnchor reports text that names the directory of the trust anchor, or a
// path below it that the text does not spell out.
func namesAnchor(text string) bool {
	return anchorDirectory.MatchString(text) || anchorWorkspace.MatchString(text) || anchorComposed.MatchString(text)
}

// checkAnchorSettings refuses, in every workflow, a working directory, an
// environment value or an action input that leads to the trust anchor: a
// command could then write it without naming it.
func checkAnchorSettings(content string, report func(int, string, string)) {
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(content), &document); err != nil || len(document.Content) == 0 {
		report(1, RulePrivate, "the trust anchor cannot be checked: invalid workflow")
		return
	}
	var walk func(node *yaml.Node)
	walk = func(node *yaml.Node) {
		if node.Kind != yaml.MappingNode {
			for _, child := range node.Content {
				walk(child)
			}
			return
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			switch {
			case key.Value == "working-directory":
				if anchorSetting.MatchString(strings.TrimSpace(value.Value)) {
					report(value.Line, RulePrivate, "no command runs in the directory of the committed public key")
				}
			case (key.Value == "env" || key.Value == "with") && value.Kind == yaml.MappingNode:
				for j := 0; j+1 < len(value.Content); j += 2 {
					name, setting := value.Content[j], value.Content[j+1]
					if anchorValue(setting.Value, key.Value == "with" && pathInput.MatchString(name.Value)) {
						report(name.Line, RulePrivate, "no environment value or action input may lead to the committed public key or its directory")
					}
				}
			default:
				walk(value)
			}
		}
	}
	walk(&document)
}

// anchorValue reports a setting that names the public key or its directory.
// The bare word release counts only where the setting is a path.
func anchorValue(value string, path bool) bool {
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(temporaryKey.ReplaceAllString(line, ""), "cosign.pub") || namesAnchor(line) || (path && anchorSetting.MatchString(line)) {
			return true
		}
	}
	return false
}

// checkTrustAnchor applies the trust-anchor part of W13 to workflows other than release.yml.
func checkTrustAnchor(runs []script, report func(int, string, string)) {
	for _, run := range runs {
		for _, line := range strings.Split(strings.ReplaceAll(run.text, "\\\n", " "), "\n") {
			line = strings.TrimSpace(stripComment(line))
			if strings.Contains(temporaryKey.ReplaceAllString(line, ""), "cosign.pub") || namesAnchor(line) {
				report(run.line, RulePrivate, "only release.yml may name the committed public key or its directory; a key of another workflow stays below RUNNER_TEMP")
			}
		}
	}
}

// publicOnly accepts the public-mode condition, alone or narrowed to a release or to a rehearsal
// (W16): the extra conjunct can only skip a step.
func publicOnly(value string) bool {
	value = strings.TrimSpace(value)
	return value == "vars.RELEASE_MODE == 'public'" || value == "${{ vars.RELEASE_MODE == 'public' }}" ||
		value == "${{ vars.RELEASE_MODE == 'public' && !inputs.dry-run }}" ||
		value == "${{ vars.RELEASE_MODE == 'public' && inputs.dry-run }}"
}

func checkReleaseMode(content string, report func(int, string, string)) {
	var workflow struct {
		Jobs map[string]yaml.Node `yaml:"jobs"`
	}
	var document yaml.Node
	if yaml.Unmarshal([]byte(content), &document) != nil || document.Decode(&workflow) != nil || len(workflow.Jobs) == 0 {
		report(1, RulePrivate, "release mode cannot be checked: invalid workflow")
		return
	}
	for id, node := range workflow.Jobs {
		var job struct {
			If, Environment, Uses string
			Needs                 yaml.Node
			Env                   map[string]string
			Steps                 []yaml.Node
		}
		if err := node.Decode(&job); err != nil {
			report(node.Line, RulePrivate, "release mode cannot be checked: invalid job")
			continue
		}
		guarded := publicOnly(job.If) || channelGuarded(id, job.If, needList(job.Needs))
		// The signing workflow decides the mode itself, from the mode its caller passes and the environment.
		if (publicChannel.MatchString(id) || (job.Uses != "" && job.Uses != "./.github/workflows/platforms.yml" && !signingTarget.MatchString(job.Uses))) && !guarded {
			report(node.Line, RulePrivate, "public channel and reusable workflow jobs require vars.RELEASE_MODE == 'public'")
		}
		if key, ok := job.Env["COSIGN_PRIVATE_KEY"]; ok && key != "${{ secrets.COSIGN_PRIVATE_KEY }}" {
			report(node.Line, RulePrivate, "COSIGN_PRIVATE_KEY comes only from the secret of the environment release")
		}
		// The private draft needs its own verification: steps that run in private mode.
		privateVerified, privateChecked := false, false
		dry := id == "private-self-test"
		if dry && (job.Environment != "" || secretsContext.MatchString(nodeText(node))) {
			report(node.Line, RulePrivate, "private-self-test must not use an environment or secrets")
		}
		installer := false
		for _, node := range job.Steps {
			var step struct {
				If, Run, Uses string
				Env           map[string]string
			}
			if err := node.Decode(&step); err != nil {
				report(node.Line, RulePrivate, "release mode cannot be checked: invalid step")
				continue
			}
			text := nodeText(node)
			// A mode-selected egress list: only its public list may name public hosts.
			if strings.HasPrefix(step.Uses, "step-security/harden-runner@") && strings.TrimSpace(step.If) == "" {
				var with struct {
					AllowedEndpoints string `yaml:"allowed-endpoints"`
				}
				if withNode := mappingValue(node, "with"); withNode != nil && withNode.Decode(&with) == nil {
					if publicList, _, ok := ModeEgress(with.AllowedEndpoints); ok {
						text = strings.Replace(text, publicList, "", 1)
					}
				}
			}
			public := publicChannel.MatchString(text)
			inPrivate := strings.TrimSpace(step.If) == "" || privateOnly(step.If)
			if key, ok := step.Env["COSIGN_PRIVATE_KEY"]; ok && key != "${{ secrets.COSIGN_PRIVATE_KEY }}" {
				report(node.Line, RulePrivate, "COSIGN_PRIVATE_KEY comes only from the secret of the environment release")
			}
			if step.Uses != "" && strings.Contains(nodeText(node), "cosign.pub") {
				report(node.Line, RulePrivate, "an action step must not receive the committed public key")
			}
			if namesInstaller(step.Run) {
				installer = true
				checkInstallerStep(node, step.Run, report)
			}
			for _, command := range strings.Split(strings.ReplaceAll(step.Run, "\\\n", " "), "\n") {
				command = strings.TrimSpace(command)
				for _, flag := range verifierFlag.FindAllStringSubmatch(command, -1) {
					if flag[1] != "bin/cosign" {
						report(node.Line, RulePrivate, "generators verify only with the pinned bin/cosign")
					}
				}
				if namesInstaller(command) {
					switch {
					case command == privateInstaller && privateOnly(step.If):
						// The generator verifies the private signature without transparency-log access.
					case command == publicInstaller:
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
				signs := signCommand.MatchString(command)
				verifies := verifyCommand.MatchString(command)
				keyed := strings.Contains(command, "--key ")
				public = public || ((signs || verifies) && !keyed)
				if signs && keyed && (!strings.Contains(command, "--tlog-upload=false") || !strings.Contains(command, "--use-signing-config=false")) {
					report(node.Line, RulePrivate, "key signing must disable transparency log upload and the Sigstore signing config")
				}
				if strings.Contains(command, "GITHUB_ENV") && strings.Contains(strings.ToUpper(command), "COSIGN") {
					report(node.Line, RulePrivate, "cosign settings must not be passed to later steps through GITHUB_ENV")
				}
				if inPrivate {
					// The installer's own verification does not stand in for that of checksums.txt.
					privateVerified = privateVerified || (verifies && keyed && command != privateInstallerVerify)
					// Refusals above read comments too; a check in a comment proves nothing.
					privateChecked = privateChecked || checksumCheck.MatchString(stripComment(command))
				}
				if privateOnly(step.If) && releaseCreate.MatchString(command) && (!privateVerified || !privateChecked) {
					report(node.Line, RulePrivate, "the private draft must follow a key verify-blob and sha256sum --check that run in private mode")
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
				if trustAnchorWrite(command, dry) {
					report(node.Line, RulePrivate, "the committed public key may only be checked for presence and used for verification")
				}
			}
			if public && !guarded && !publicOnly(step.If) {
				report(node.Line, RulePrivate, "public channel steps require vars.RELEASE_MODE == 'public'")
			}
		}
		if installer {
			checkInstallerJob(document, node, report)
		}
	}
}

// mappingValue returns the value of key in a mapping node, or nil.
func mappingValue(node yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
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
