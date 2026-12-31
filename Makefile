# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Secruna: build, test and gate targets of the secruna binary (design notes, private: tech-stack §7, sdl §2).
#
# Rule: a gate that cannot run fails. A missing tool, a missing deny-list, a database that could
# not be fetched and a target that is not implemented yet all exit with a non-zero code.
#
# Written for GNU Make 3.81 (the version macOS ships) and POSIX sh.

SHELL := /bin/sh
.DEFAULT_GOAL := help
MAKEFLAGS += --no-builtin-rules --no-print-directory
.SUFFIXES:

ROOT := $(CURDIR)
BIN ?= $(ROOT)/bin
DIST := $(ROOT)/dist

# One toolchain for everything: the "toolchain" line of go.mod (tech-stack.md §2.1).
TOOLCHAIN := $(shell awk '/^toolchain /{print $$2}' go.mod)
ifeq ($(strip $(TOOLCHAIN)),)
$(error no toolchain line in go.mod)
endif

# Dependencies are pinned and fetched only from the module proxy, verified against the public
# checksum database (sdl.md §4). The build cache and the module cache (which also holds the
# pinned Go toolchain) live in the working tree, so that the gates run where only the working
# tree is writable) and builds cannot alter caches
# used by other projects on the machine. Cost: each work tree downloads the toolchain once.
export GOWORK := off
export GOTOOLCHAIN := $(TOOLCHAIN)
export GOFLAGS := -mod=readonly
export GOPROXY := https://proxy.golang.org
export GOSUMDB := sum.golang.org
export GOCACHE := $(ROOT)/.cache/go-build
export GOMODCACHE := $(ROOT)/.cache/go-mod
export GOLANGCI_LINT_CACHE ?= $(ROOT)/.cache/golangci-lint
export COREPACK_ENABLE_DOWNLOAD_PROMPT := 0

GO := go
# pnpm at the version and hash of "packageManager" in the package.json of the Azure DevOps extension (the one pnpm
# project of the repository), through Corepack. The spec is passed explicitly: Corepack resolves "packageManager"
# from the current directory (the root has no package.json), so a bare "corepack pnpm" on a fresh machine fetched
# pnpm "latest" and pnpm then refused the pin (ERR_PNPM_BAD_PM_VERSION, first self-hosted run 2026-12-02).
AZURE := integrations/azure-devops
PNPM_SPEC := $(shell sed -n 's/.*"packageManager": *"\(pnpm@[^"]*\)".*/\1/p' $(AZURE)/package.json)
PNPM ?= corepack $(or $(PNPM_SPEC),pnpm)
# The repository checks are built once per run and called as a binary, so that their exit codes
# (0 clean, 1 violation, 2 could not run, 3 internal error) reach make unchanged.
CHECKS := $(ROOT)/.cache/bin/repo-checks
PINS := BIN="$(BIN)" tools/pins.sh

VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)
COMMIT := $(shell git rev-parse --verify --quiet HEAD 2>/dev/null || echo unknown)
DATE := $(shell git log -1 --format=%cI 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

# Release platforms (tech-stack.md §4).
PLATFORMS := darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64

.PHONY: help setup tools hooks fmt repo-checks changelog-cut \
	lint lint-go lint-repo type test test-go scan-core build build-cross snapshot snapshot-repro \
	release-sums rebuild-compare rebuild-negctl rebuild-local reproduce reproduce-tool \
	gen gen-docs gen-notices gen-feed generated generated-feed deps negative-controls required-tests claims names names-self-test ownerids \
	ownerids-self-test commit-messages workflows vuln sast licences secrets check clean bench bench-negctl

help: ## list the targets
	@awk 'BEGIN { FS = ":.*## " } /^[a-z][a-z-]*:.*## / { printf "  %-18s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

# ---------------------------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------------------------

setup: tools hooks ## install the pinned tools into ./bin and the hooks
	@echo "setup: done"

tools: ## install the pinned tools (TOOLS="name ..." installs only those)
	@$(PINS) install $(TOOLS)
	@$(GO) mod verify

repo-checks:
	@$(GO) build -o "$(CHECKS)" ./tools/repo-checks

# Release procedure, before the first release candidate of VERSION: "Unreleased" becomes "## [VERSION] - <UTC today>".
# VERSION must be given on the command line (the default above is git describe); CHANGELOG names another file.
CHANGELOG ?= CHANGELOG.md
changelog-cut: export CUT_VERSION = $(if $(filter command line,$(origin VERSION)),$(VERSION))
changelog-cut: export CUT_FILE = $(CHANGELOG)
changelog-cut: repo-checks ## move "Unreleased" of CHANGELOG.md into a dated section (VERSION=X.Y.Z)
	@test -n "$$CUT_VERSION" || { echo 'changelog-cut: VERSION=X.Y.Z' >&2; exit 2; }
	@"$(CHECKS)" changelog -file "$$CUT_FILE" -cut "$$CUT_VERSION" -date "$$(date -u +%Y-%m-%d)"

hooks: ## use the hooks in .githooks (commit-msg, pre-commit, and a pre-push that refuses)
	@git config core.hooksPath .githooks
	@echo "hooks: core.hooksPath = .githooks"

fmt: ## format Go sources in place
	@$(PINS) verify gofumpt
	@git ls-files -z --cached --others --exclude-standard -- '*.go' | python3 -c 'import os,sys; sys.stdout.buffer.write(b"".join(p+b"\0" for p in sys.stdin.buffer.read().split(b"\0") if p and os.path.isfile(p)))' | xargs -0 "$(BIN)/gofumpt" -w

# ---------------------------------------------------------------------------------------------
# The five basic gates
# ---------------------------------------------------------------------------------------------

lint: lint-go lint-repo ## G1 G2 G14: format, linters, repository layout, licence headers, boundary, import-graph rules

lint-go:
	@$(PINS) verify gofumpt golangci-lint
	@echo "== lint: gofumpt"
	@out=$$(git ls-files -z --cached --others --exclude-standard -- '*.go' | python3 -c 'import os,sys; sys.stdout.buffer.write(b"".join(p+b"\0" for p in sys.stdin.buffer.read().split(b"\0") if p and os.path.isfile(p)))' | xargs -0 "$(BIN)/gofumpt" -l) || exit 2; \
		if [ -n "$$out" ]; then echo "gofumpt: not formatted (run 'make fmt'):"; echo "$$out"; exit 1; fi
	@echo "== lint: golangci-lint"
	@"$(BIN)/golangci-lint" run ./...

lint-repo: repo-checks
	@echo "== lint: repository layout"
	@"$(CHECKS)" layout
	@echo "== lint: licence headers"
	@"$(CHECKS)" headers
	@echo "== lint: repository boundary (no reference to the platform repository, its module or its paths; ADR 0030)"
	@"$(CHECKS)" boundary
	@echo "== lint: import-graph rules (structure; it loads with GOPROXY=off, so the modules are fetched first)"
	@$(GO) mod download
	@"$(CHECKS)" structure
	@echo "== lint: changelog (Keep a Changelog form; every release a dated section with an entry)"
	@"$(CHECKS)" changelog
	@echo "== lint: policy language v1 is frozen (schema compatibility and recorded corpus)"
	@"$(CHECKS)" langfreeze

# SEC-7 (structure) compiles a probe with GOSUMDB=off, under which go cannot switch to the pinned
# toolchain, so lint-repo puts the pinned toolchain first on PATH. Make 3.81 passes no exported
# variable to $(shell), hence the explicit environment; the value is expanded only when lint-repo runs.
# It follows the rule, so that the first "lint-repo:" line is the rule (tools/repo-checks main_test.go).
HOST_PATH := $(PATH)
lint-repo: export PATH = $(shell GOTOOLCHAIN=$(TOOLCHAIN) GOMODCACHE="$(GOMODCACHE)" GOPROXY=$(GOPROXY) GOSUMDB=$(GOSUMDB) $(GO) env GOROOT)/bin:$(HOST_PATH)

type: ## G3: go vet
	@echo "== type: go vet"
	@$(GO) vet ./...

test: test-go test-snapshot-feed ## G4: go test -race, snapshot feed guards

.PHONY: test-snapshot-feed
test-snapshot-feed:
	@python3 -B tools/snapshot_feed_test.py

# The Azure DevOps task end to end: pinned tfx packaging, the Node handler, the rendered installer
# (local release fixtures only), the base helper and the real scanner. Needs Node, Python 3 and Git.
.PHONY: test-azure
test-azure:
	@echo "== test-azure: SecrunaScan task against the weakening and clean fixtures"
	@$(PNPM) --dir $(AZURE) install --frozen-lockfile
	@mkdir -p .cache && $(GO) build -trimpath -o .cache/azure-task-secruna ./cmd/secruna
	@bash integrations/ci/test/azure_task_test.sh .cache/azure-task-secruna

# Per-package limit of go test -race; the macOS job of platforms.yml raises it (its 3-core runner needs
# more than 30 minutes for internal/scan/rules under the race detector).
TEST_TIMEOUT ?= 30m

# The structure tests load the module with GOPROXY=off, and the CI jobs that run make test do not run lint-repo.
# The doctor tests hold a hook round trip to its 150 ms budget, so they run after every other package, not beside them.
test-go:
	@$(GO) mod download
	@echo "== test: go test -race, every package except internal/guard/doctor"
	@pkgs=$$($(GO) list ./...) || exit 1; \
		pkgs=$$(printf '%s\n' "$$pkgs" | grep -v -e '^$$' -e '/internal/guard/doctor$$') || exit 1; \
		PATH="$(BIN)/.venv/bin:$$PATH" $(GO) test -race -timeout $(TEST_TIMEOUT) $$pkgs
	@echo "== test: go test -race, internal/guard/doctor on its own"
	@PATH="$(BIN)/.venv/bin:$$PATH" $(GO) test -race -timeout $(TEST_TIMEOUT) ./internal/guard/doctor

# Scan core checkpoint: the corpus test, the rule test runner and
# the bomb set by name, then every fuzz target of the scan core for FUZZTIME each. Fewer targets than
# SCAN_CORE_FUZZ_MIN fails (a gate that cannot run fails); lowering it is a visible Makefile change.
# The output of each target stays in .cache/scan-core-fuzz-<package>-<target>.log (/ in the package is _).
# The scan core is the packages that read scanned text; pkg/classify is one, because the scan model
# classifies its command and hook nodes. The other fuzz targets run in fuzz-nightly.yml.
# FUZZTIME is fixed: neither the environment nor the command line shortens the smoke.
override FUZZTIME := 30s
SCAN_CORE_FUZZ_MIN := 48
SCAN_CORE_FUZZ_PKGS := ./internal/scan/... ./pkg/secrets ./pkg/mcpid ./pkg/classify
SCAN_CORE_RUN = run() { log=.cache/scan-core-$$1.log; expected=$$2; shift 2; code=0; $(GO) test -count=1 -v "$$@" >"$$log" 2>&1 || code=$$?; \
	grep -E '^(--- |ok |FAIL)' "$$log"; if [ "$$code" -ne 0 ]; then cat "$$log"; exit 1; fi; \
	if grep -E 'no tests to run|\[no test files\]|^--- SKIP:' "$$log"; then cat "$$log"; exit 2; fi; \
	for name in $$expected; do grep -q "^--- PASS: $$name (" "$$log" || { echo "scan-core: missing PASS for $$name"; cat "$$log"; exit 2; }; done; }

scan-core: ## S1A checkpoint: corpus test, rule runner, bomb set, fuzz smoke (30 s per target, at least SCAN_CORE_FUZZ_MIN targets)
	@mkdir -p .cache
	@echo "== scan-core: end-to-end corpus test (internal/cli TestScanE2E*)"
	@$(SCAN_CORE_RUN); run corpus 'TestScanE2E TestScanE2EInventory TestScanE2EModelKinds TestScanE2ENegativeControls TestScanE2EExecutableSentinels TestScanE2ETemporaryWriteNegativeControl TestScanE2EStrictIncomplete TestScanE2EUserModels TestScanE2ECleanAssessmentNegativeControl' -run '^TestScanE2E' ./internal/cli
	@echo "== scan-core: rule test runner (TestRules over rules/SCN-*.tests, TestRulesCommands)"
	@$(SCAN_CORE_RUN); run rules 'TestRules TestRulesCommands' -run '^(TestRules|TestRulesCommands)$$' ./internal/scan/rules ./internal/cli
	@echo "== scan-core: bomb set (TestBombs*, parse-bomb goldens)"
	@$(SCAN_CORE_RUN); run bombs 'TestBombs TestBombsNegativeControl TestBombsGuard TestBombsModelLimit TestBombsEngine TestYAMLParseBombsGolden TestParseBombGoldens' -run 'Bomb' ./internal/scan/parse ./internal/scan/discover
	@echo "== scan-core: fuzz smoke, $(FUZZTIME) per target"
	@$(GO) list $(SCAN_CORE_FUZZ_PKGS) >.cache/scan-core-packages.txt 2>.cache/scan-core-list.log || { cat .cache/scan-core-list.log; exit 1; }
	@rm -f .cache/scan-core-fuzz-*.log
	@: >.cache/scan-core-fuzz.txt; \
		while read -r pkg; do \
			$(GO) test -list '^Fuzz' "$$pkg" >.cache/scan-core-list.log 2>&1 || { cat .cache/scan-core-list.log; exit 1; }; \
			awk -v pkg="$$pkg" '/^Fuzz[[:alnum:]_]*$$/{print pkg, $$1}' .cache/scan-core-list.log >>.cache/scan-core-fuzz.txt; \
		done <.cache/scan-core-packages.txt
	@n=$$(awk '{n+=NF-1} END{print n+0}' .cache/scan-core-fuzz.txt); \
		if [ "$$n" -lt $(SCAN_CORE_FUZZ_MIN) ]; then echo "scan-core: $$n fuzz targets, fewer than $(SCAN_CORE_FUZZ_MIN)"; cat .cache/scan-core-fuzz.txt; exit 2; fi; \
		echo "scan-core: $$n fuzz targets (at least $(SCAN_CORE_FUZZ_MIN))"; \
		while read -r pkg targets; do for t in $$targets; do \
			echo "-- fuzz $$pkg $$t"; log=".cache/scan-core-fuzz-$$(echo "$$pkg" | tr / _)-$$t.log"; \
			$(GO) test -run '^$$' -fuzz "^$$t\$$" -fuzztime $(FUZZTIME) "$$pkg" >"$$log" 2>&1 || { cat "$$log"; exit 1; }; \
			if grep -q 'no fuzz tests to fuzz' "$$log" || ! grep -q '^fuzz: elapsed:' "$$log" || ! grep -q '^PASS$$' "$$log"; then cat "$$log"; exit 2; fi; \
			tail -n 1 "$$log"; \
		done; done <.cache/scan-core-fuzz.txt
	@echo "scan-core: corpus, rule runner, bombs and fuzz smoke passed"

.PHONY: scan-conformance
scan-conformance: ## Python reference vectors and corrupt-vector controls at the architecture locations
	@echo "== scan-conformance: fingerprint and MCP identity reference checks"
	@python3 -B testdata/conformance/fingerprint/reference_test.py
	@python3 -B testdata/conformance/mcpid/reference_test.py

build: gen-feed build-cross ## secruna (GOWORK=off) and a compile for every release platform
	@echo "== build: the module alone (GOWORK=off): it builds without any workspace (ADR 0030)"
	@GOWORK=off CGO_ENABLED=0 $(GO) build ./...
	@echo "== build: secruna"
	@GOWORK=off CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=true -ldflags "$(LDFLAGS)" -o "$(DIST)/secruna" ./cmd/secruna
	@"$(DIST)/secruna" version

build-cross:
	@set -e; for platform in $(PLATFORMS); do \
		echo "== build: compile and vet, tests included, for $$platform"; \
		GOWORK=off GOOS=$${platform%/*} GOARCH=$${platform#*/} CGO_ENABLED=0 $(GO) vet ./...; \
	done

# ---------------------------------------------------------------------------------------------
# Release snapshot (tech-stack.md §8, sdl.md §5.3): what a release builds, built
# locally by the pinned GoReleaser from .goreleaser.yaml. Nothing is signed or published.
# ---------------------------------------------------------------------------------------------

RELEASE_DIST := dist/release
RELEASE_FEED := internal/scan/feed/embedded/feed.dsse.json
RELEASE_DOCKERFILES := integrations/docker/secruna.Dockerfile integrations/ci/Dockerfile
# What every archive holds, sorted (C locale); the Windows binary is secruna.exe.
RELEASE_FILES := LICENSE NOTICE THIRD_PARTY_NOTICES
# SNAPSHOT_SKIP=docker explicitly requests archives only; images are otherwise mandatory.
SNAPSHOT_SKIP ?=
# The images build on a docker-container buildx builder: BUILDX_BUILDER when set, else this one, created when
# absent. Docker 29 with the containerd image store refuses rewrite-timestamp on its default (docker driver)
# builder: "exporter option rewrite-timestamp conflicts with unpack".
SNAPSHOT_BUILDER ?= secruna-snapshot
# The git of the snapshot checks (tools/snapshot_feed_test.py replaces it with a stand-in).
GIT ?= git
SHA256 := $(shell command -v sha256sum >/dev/null 2>&1 && echo sha256sum || echo shasum -a 256)

snapshot: ## GoReleaser snapshot: 5 archives, checksums.txt, both images; checks the binaries; publishes nothing
	@$(PINS) verify goreleaser
	@$(GIT) ls-remote --get-url >/dev/null 2>&1 || \
		{ echo "snapshot: this checkout has no git remote, GoReleaser would stamp 'commit none'; build in a local clone"; exit 2; }
	@$(MAKE) snapshot-feed
	@$(MAKE) snapshot-keys
	@$(MAKE) snapshot-embeds
	@skip="$(SNAPSHOT_SKIP)"; \
		case "$$skip" in ''|docker) ;; *) echo "snapshot: SNAPSHOT_SKIP must be empty or docker"; exit 2 ;; esac; \
		if [ "$$skip" != docker ]; then $(MAKE) -s snapshot-base-pins || exit $$?; fi; \
		if [ "$$skip" != docker ]; then builder=$${BUILDX_BUILDER:-$(SNAPSHOT_BUILDER)}; \
			driver=$$($(DOCKER) buildx inspect "$$builder" 2>/dev/null | awk '$$1 == "Driver:" { print $$2; exit }'); \
			if [ -z "$$driver" ] && [ -z "$${BUILDX_BUILDER:-}" ]; then \
				$(DOCKER) buildx create --name "$$builder" --driver docker-container >/dev/null && driver=docker-container; fi; \
			[ "$$driver" = docker-container ] || \
				{ echo "snapshot: buildx builder $$builder: driver '$$driver', want docker-container"; exit 2; }; \
			BUILDX_BUILDER=$$builder; export BUILDX_BUILDER; \
			echo "== snapshot: buildx builder $$builder (docker-container)"; fi; \
		echo "== snapshot: goreleaser release --snapshot --clean$${skip:+ --skip=$$skip}"; \
		"$(BIN)/goreleaser" release --snapshot --clean $${skip:+--skip=$$skip}
	@$(MAKE) snapshot-binaries
	@$(MAKE) snapshot-archives
	@echo "== snapshot: checksums.txt lists the 5 archives and matches them"
	@lines=$$(grep -c . $(RELEASE_DIST)/checksums.txt) || { echo "snapshot: no checksums.txt"; exit 1; }; \
		if [ "$$lines" -ne 5 ]; then echo "snapshot: checksums.txt has $$lines lines, want 5"; exit 1; fi
	@cd $(RELEASE_DIST) && $(SHA256) -c checksums.txt
	@$(MAKE) snapshot-version
	@$(MAKE) release-sums
	@echo "snapshot: done ($(RELEASE_DIST))"

# Python lists the zip (as it reads the feed in snapshot-binaries), so that the check needs no unzip.
.PHONY: snapshot-archives
snapshot-archives:
	@echo "== snapshot: archives hold the binary, $(RELEASE_FILES) and nothing else"
	@n=0; for a in $$(find $(RELEASE_DIST) -maxdepth 1 -type f \( -name 'secruna_*.tar.gz' -o -name 'secruna_*.zip' \) | LC_ALL=C sort); do \
		n=$$((n + 1)); \
		case "$$a" in \
		*.zip) list=$$(python3 -c 'import sys, zipfile; print(*zipfile.ZipFile(sys.argv[1]).namelist(), sep="\n")' "$$a") || \
			{ echo "snapshot: cannot list $$a"; exit 2; }; want="$(RELEASE_FILES) secruna.exe" ;; \
		*) list=$$(tar -tzf "$$a") || { echo "snapshot: cannot list $$a"; exit 2; }; want="$(RELEASE_FILES) secruna" ;; \
		esac; \
		got=$$(printf '%s\n' "$$list" | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $$//'); \
		if [ "$$got" != "$$want" ]; then echo "$$a: holds '$$got', want '$$want'"; exit 1; fi; \
		echo "$$a: $$got"; \
	done; \
	if [ "$$n" -ne 5 ]; then echo "snapshot: $$n archives, want 5"; exit 1; fi

# `secruna version` from the archive of this host must start with the version of the archive name, then the commit
# and the commit time: a binary that lost one of its -X flags prints its default there and fails.
# Python extracts the zip without the file modes, hence the chmod.
.PHONY: snapshot-version
snapshot-version:
	@echo "== snapshot: secruna version from the archive of this host"
	@os=$$($(GO) env GOHOSTOS); arch=$$($(GO) env GOHOSTARCH); \
		a=$$(find $(RELEASE_DIST) -maxdepth 1 -type f -name "secruna_*_$${os}_$${arch}.*" | head -n 1); \
		if [ -z "$$a" ]; then echo "snapshot: no archive for this host"; exit 1; fi; \
		version=$${a##*/secruna_}; version=$${version%_$${os}_$${arch}.*}; \
		case "$$version" in ''|0.0.0-dev|*[!A-Za-z0-9.+-]*) echo "snapshot: no release version in the name of $$a"; exit 1 ;; esac; \
		tmp=.cache/snapshot-host; rm -rf "$$tmp"; mkdir -p "$$tmp" || exit 2; \
		bin=$$tmp/secruna; case "$$a" in \
		*.zip) bin=$$bin.exe; python3 -m zipfile -e "$$a" "$$tmp" && chmod +x "$$bin" ;; \
		*) tar -xzf "$$a" -C "$$tmp" ;; esac || exit 2; \
		out=$$("$$bin" version) || { echo "snapshot: secruna version failed"; exit 1; }; \
		echo "$$out"; \
		commit=$$($(GIT) rev-parse HEAD) && iso=$$($(GIT) log -1 --format=%cI) && \
		utc=$$(TZ=UTC0 $(GIT) log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd) || exit 2; \
		case "$$out" in \
		"secruna $$version (commit $$commit, built $$utc,"*|"secruna $$version (commit $$commit, built $$iso,"*) \
			echo "snapshot: version $$version, commit $$commit and commit time present" ;; \
		*) echo "snapshot: want 'secruna $$version (commit $$commit, built $$utc, ...'"; exit 1 ;; \
		esac

# Every FROM line of every release Dockerfile must name an image pinned by a full lower-case SHA-256 digest,
# directly or through an ARG declared before the first FROM, or an earlier stage. One pinned line does not excuse
# another; a FROM that this check cannot read (a continuation line, an unknown ARG, no FROM at all) fails.
.PHONY: snapshot-base-pins
snapshot-base-pins:
	@for file in $(RELEASE_DOCKERFILES); do \
		LC_ALL=C awk ' \
			function pinned(ref, d) { d = ref; if (sub(/^[^@]*@sha256:/, "", d) != 1) return 0; return length(d) == 64 && d !~ /[^0-9a-f]/ } \
			/^[[:space:]]*#/ { next } \
			{ op = toupper($$1) } \
			op == "ARG" && !from { for (i = 2; i <= NF; i++) { j = index($$i, "="); if (j) arg[substr($$i, 1, j - 1)] = substr($$i, j + 1); else arg[$$i] = "" } } \
			op == "FROM" { from++; i = 2; while (i <= NF && $$i ~ /^--/) i++; ref = $$i; name = ref; \
				if (ref ~ /^\$$\{[A-Za-z_][A-Za-z0-9_]*\}$$/) name = substr(ref, 3, length(ref) - 3); \
				else if (ref ~ /^\$$[A-Za-z_][A-Za-z0-9_]*$$/) name = substr(ref, 2); \
				if (name != ref) ref = (name in arg) ? arg[name] : ""; \
				if (ref == "" || !(tolower(ref) in stage || pinned(ref))) bad = 1; \
				if (toupper($$(i + 1)) == "AS" && $$(i + 2) != "") stage[tolower($$(i + 2))] = 1 } \
			END { exit (bad || !from) }' "$$file" || { echo "snapshot: unresolved base digest in $$file"; exit 2; }; \
	done
	@[ -r .goreleaser.yaml ] || { echo "snapshot: .goreleaser.yaml is absent"; exit 2; }; \
		over=$$(awk '/^[[:space:]]*#/ { next } { l = $$0; gsub(/"--build-arg=SOURCE_DATE_EPOCH=[^"]*"/, "", l) } \
			l ~ /--build-arg|--build-context|build_args|build_contexts/ { print NR ":" $$0 }' .goreleaser.yaml) || exit 2; \
		if [ -n "$$over" ]; then printf '%s\n' "$$over"; \
			echo "snapshot: .goreleaser.yaml overrides a Dockerfile build argument or build context; the base pin comes from the Dockerfile alone"; exit 2; fi

# The feed provisioning step writes the envelope that embedded/ includes with go:embed. Verify those exact
# source bytes before compilation and their presence in every cross-compiled binary afterwards. Under a `none` lock
# no binary may hold the payloadType member of a feed envelope; the bare media type is a constant of the feed reader.
.PHONY: snapshot-feed snapshot-binaries
snapshot-feed:
	@echo "== snapshot: feed.lock (fails closed when absent or unparsable)"
	@feed=$$(awk '/^[[:space:]]*(#|$$)/ { next } $$1 == "feed:" && NF == 2 { n++; v = $$2; next } $$1 == "reason:" && NF >= 2 { r++; next } { bad = 1 } END { if (bad || n != 1 || r > 1) exit 1; print v }' feed.lock) \
		|| { echo "snapshot: feed.lock is absent or malformed"; exit 2; }; \
		case "$$feed" in \
		none) [ -f "$(RELEASE_FEED)" ] && [ ! -s "$(RELEASE_FEED)" ] || \
				{ echo "snapshot: feed.lock is none, but $(RELEASE_FEED) is absent or not empty"; exit 1; }; \
			echo "snapshot: feed.lock is none and the release feed source is empty: no binary may embed a feed" ;; \
		sha256:*) \
			printf '%s\n' "$$feed" | LC_ALL=C grep -Eq '^sha256:[0-9a-f]{64}$$' || \
				{ echo "snapshot: feed.lock has an invalid SHA-256 digest"; exit 2; }; \
			[ -s "$(RELEASE_FEED)" ] || { echo "snapshot: release feed is absent or empty"; exit 2; }; \
			digest=$$($(SHA256) < "$(RELEASE_FEED)") || exit 2; \
			[ "$$feed" = "sha256:$${digest%% *}" ] || { echo "snapshot: release feed differs from feed.lock"; exit 1; }; \
			echo "snapshot: release feed matches feed.lock" ;; \
		*) echo "snapshot: feed.lock: unknown state (want none or sha256:<hex>)"; exit 2 ;; \
		esac

# What the release build embeds. Every go:embed file of this module that a release platform compiles must be tracked
# by git, so that a clean checkout (the release-snapshot job) builds the same binary. The feed package must embed
# RELEASE_FEED and nothing else under the release build (no tag), so that feed.lock speaks for the binaries.
.PHONY: snapshot-embeds
snapshot-embeds:
	@echo "== snapshot: embedded files (tracked by git; the feed from $(RELEASE_FEED) alone)"
	@mkdir -p .cache; list=.cache/snapshot-embeds.txt; : > "$$list" || exit 2; \
		for t in $(PLATFORMS); do \
			GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 GOWORK=off GOFLAGS=-mod=readonly $(GO) list -deps \
				-f '{{if and .Module .Module.Main}}{{$$d := .Dir}}{{range .EmbedFiles}}{{$$d}}/{{.}}{{"\n"}}{{end}}{{end}}' \
				./cmd/secruna >> "$$list" || { echo "snapshot: go list of the embedded files failed ($$t)"; exit 2; }; \
		done; \
		files=$$(LC_ALL=C sort -u "$$list"); \
		[ -n "$$files" ] || { echo "snapshot: no embedded files listed"; exit 2; }; \
		untracked=$$(printf '%s\n' "$$files" | while IFS= read -r f; do \
			$(GIT) ls-files --error-unmatch -- "$$f" >/dev/null 2>&1 || printf '%s\n' "$$f"; done); \
		if [ -n "$$untracked" ]; then printf 'snapshot: embedded but not tracked by git: %s\n' $$untracked; exit 1; fi; \
		echo "snapshot: $$(printf '%s\n' "$$files" | wc -l | tr -d ' ') embedded files, all tracked"
	@want=$(notdir $(RELEASE_FEED)); \
		for t in $(PLATFORMS); do \
			got=$$(GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 GOWORK=off GOFLAGS=-mod=readonly $(GO) list \
				-f '{{join .EmbedFiles " "}}' ./$(patsubst %/,%,$(dir $(RELEASE_FEED)))) || \
				{ echo "snapshot: go list of the feed package failed ($$t)"; exit 2; }; \
			[ "$$got" = "$$want" ] || { echo "snapshot: the release build embeds '$$got' as its feed on $$t, want '$$want'"; exit 1; }; \
		done; \
		echo "snapshot: the release build embeds the feed from $(RELEASE_FEED) alone"

# SEC-7 on the sources the release compiles (no build tag): the structure check must pass and its SEC-7 line must
# name the release key set with at least one key and 0 test keys. Anything else, a failed run included, stops.
# The module fetch is spelled differently from lint-repo's, whose exact line the structure wiring test needs once.
.PHONY: snapshot-keys
snapshot-keys: repo-checks
	@echo "== snapshot: release key set (SEC-7 structure check)"
	@$(GO) mod download || { echo "snapshot: release key set: go mod download failed"; exit 2; }
	@out=$$("$(CHECKS)" structure 2>&1); code=$$?; \
		line=$$(printf '%s\n' "$$out" | grep '^SEC-7: '); \
		printf '%s\n' "$$line"; \
		if [ "$$code" -ne 0 ]; then printf '%s\n' "$$out" | tail -n 20; echo "snapshot: release key set: structure check exited $$code"; exit 1; fi; \
		printf '%s\n' "$$line" | grep -Eq '^SEC-7: ok, release key set: 0 test keys among [1-9][0-9]* keys' || \
			{ echo "snapshot: release key set: no SEC-7 line with 0 test keys"; exit 1; }
snapshot-keys: export PATH = $(shell GOTOOLCHAIN=$(TOOLCHAIN) GOMODCACHE="$(GOMODCACHE)" GOPROXY=$(GOPROXY) GOSUMDB=$(GOSUMDB) $(GO) env GOROOT)/bin:$(HOST_PATH)

snapshot-binaries: snapshot-feed
	@echo "== snapshot: release binaries (SEC-7: -trimpath, no testkeys tag, no VCS stamp, no test switch; feed matches lock)"
	@feed=$$(awk '$$1 == "feed:" { print $$2 }' feed.lock) || exit 2; \
	n=0; for bin in $$(find $(RELEASE_DIST) -mindepth 2 -maxdepth 2 -type f \( -name secruna -o -name secruna.exe \) | LC_ALL=C sort); do \
		n=$$((n + 1)); info=$$($(GO) version -m "$$bin") || exit 2; \
		echo "$$info" | grep -q '^[[:space:]]*build[[:space:]]*-trimpath=true$$' || { echo "$$bin: built without -trimpath"; exit 1; }; \
		if echo "$$info" | grep -q 'build[[:space:]]*-tags=.*testkeys'; then echo "$$bin: built with the tag testkeys"; exit 1; fi; \
		if echo "$$info" | grep -q 'vcs\.'; then echo "$$bin: carries VCS stamps (want -buildvcs=false)"; exit 1; fi; \
		if LC_ALL=C grep -a -q -F SECRUNA_TEST_ "$$bin"; then echo "$$bin: contains SECRUNA_TEST_"; exit 1; fi; \
		case "$$feed" in \
		none) if LC_ALL=C grep -a -q -E -e 'eyJjbGllbnRfYWR2aXNvcmllcyI6|[{]"client_advisories":' \
			-e '"payloadType"[[:space:]]*:[[:space:]]*"application/vnd[.]secruna[.]feed[.]' "$$bin"; then \
			echo "$$bin: embeds a feed, but feed.lock is none"; exit 1; fi ;; \
		sha256:*) python3 -c 'import pathlib, sys; sys.exit(0 if pathlib.Path(sys.argv[1]).read_bytes() in pathlib.Path(sys.argv[2]).read_bytes() else 1)' "$(RELEASE_FEED)" "$$bin" || \
			{ echo "$$bin: does not embed the pinned feed"; exit 1; } ;; \
		*) echo "snapshot: feed.lock changed during the check"; exit 2 ;; \
		esac; \
		echo "$$bin: ok"; \
	done; \
	if [ "$$n" -ne 5 ]; then echo "snapshot: $$n release binaries, want 5"; exit 1; fi

# The second run starts from an empty build cache, so that a cached object cannot hide a difference.
snapshot-repro: ## Snapshot twice, compare archive hashes and image layers (SNAPSHOT_SKIP=docker for archives only)
	@mkdir -p .cache
	@$(MAKE) snapshot SNAPSHOT_SKIP="$(SNAPSHOT_SKIP)"
	@cp $(RELEASE_DIST)/checksums.txt .cache/snapshot-1.checksums.txt
	@if [ "$(SNAPSHOT_SKIP)" != docker ]; then $(MAKE) snapshot-image-sums > .cache/snapshot-1.images; fi
	@if [ -d .cache/go-build-repro ]; then chmod -R u+w .cache/go-build-repro; fi
	@rm -rf .cache/go-build-repro
	@$(MAKE) snapshot SNAPSHOT_SKIP="$(SNAPSHOT_SKIP)" GOCACHE="$(ROOT)/.cache/go-build-repro"
	@cp $(RELEASE_DIST)/checksums.txt .cache/snapshot-2.checksums.txt
	@if [ "$(SNAPSHOT_SKIP)" != docker ]; then $(MAKE) snapshot-image-sums > .cache/snapshot-2.images || exit $$?; \
		cat .cache/snapshot-1.images; cmp .cache/snapshot-1.images .cache/snapshot-2.images; fi
	@echo "== snapshot-repro: SHA-256 of run 1 | run 2 | archive"
	@awk 'NR == FNR { first[$$2] = $$1; next } { printf "%s | %s | %s %s\n", (first[$$2] == "" ? "-" : first[$$2]), $$1, $$2, (first[$$2] == $$1 ? "same" : "DIFFERENT") }' \
		.cache/snapshot-1.checksums.txt .cache/snapshot-2.checksums.txt
	@echo "checksums.txt: $$($(SHA256) <.cache/snapshot-1.checksums.txt | cut -d' ' -f1) | $$($(SHA256) <.cache/snapshot-2.checksums.txt | cut -d' ' -f1)"
	@if cmp -s .cache/snapshot-1.checksums.txt .cache/snapshot-2.checksums.txt; then \
		echo "snapshot-repro: the two builds are identical"; \
	else echo "snapshot-repro: the two builds differ"; exit 1; fi

.PHONY: snapshot-image-sums snapshot-image-smoke
snapshot-image-sums:
	@set -eu; version=$$(jq -er .version $(RELEASE_DIST)/metadata.json); \
	for image in secruna secruna-ci; do for arch in amd64 arm64; do \
		docker image inspect --format '{{.Id}} {{json .RootFS.Layers}}' "ghcr.io/secruna/$$image:$$version-$$arch" || exit 1; \
	done; done

snapshot-image-smoke:
	@set -eu; version=$$(jq -er .version $(RELEASE_DIST)/metadata.json); \
	arch=$$($(GO) env GOHOSTARCH); \
	sh integrations/ci/test/image_test.sh "ghcr.io/secruna/secruna-ci:$$version-$$arch" "$$arch" "$$version"

# sdl.md §5.3: the binary inside each local release image must equal the linux line of
# checksums-unsigned.txt, the list that rebuild-compare checked. Any difference or gap fails.
.PHONY: image-binaries
image-binaries: ## compare /usr/local/bin/secruna of the 4 local images with checksums-unsigned.txt
	@set -eu; test -s $(UNSIGNED_SUMS) || { echo "image-binaries: $(UNSIGNED_SUMS) is absent"; exit 2; }; \
	version=$$(jq -er .version $(RELEASE_DIST)/metadata.json); \
	tmp=$(RELEASE_DIST)/image-binaries; rm -rf "$$tmp"; mkdir -p "$$tmp"; \
	for image in secruna secruna-ci; do for arch in amd64 arm64; do \
		want=$$(awk -v t="linux/$$arch" '$$2 == t { print $$1 }' $(UNSIGNED_SUMS)); \
		[ -n "$$want" ] || { echo "image-binaries: no linux/$$arch in $(UNSIGNED_SUMS)"; exit 2; }; \
		ref=ghcr.io/secruna/$$image:$$version-$$arch; \
		id=$$(docker create --platform "linux/$$arch" "$$ref"); \
		docker cp "$$id:/usr/local/bin/secruna" "$$tmp/$$image-$$arch"; \
		docker rm "$$id" >/dev/null; \
		got=$$($(SHA256) < "$$tmp/$$image-$$arch" | cut -d' ' -f1); \
		if [ "$$got" = "$$want" ]; then echo "$$ref: linux/$$arch same"; \
		else echo "$$ref: linux/$$arch DIFFERENT ($$got, want $$want)"; exit 1; fi; \
	done; done

# ---------------------------------------------------------------------------------------------
# Reproducibility (sdl.md §5.1 and §5.3, ADR 0015, SEC-129). checksums-unsigned.txt
# lists the SHA-256 of the five unsigned binaries: macOS binaries change when they are signed and
# notarised, so the archives of checksums.txt cannot show that a rebuild matches. release.yml runs
# release-sums, rebuild-compare and rebuild-negctl in its jobs build, rebuild and release.
# ---------------------------------------------------------------------------------------------

# Built once per run, like CHECKS, so that its exit codes reach make unchanged (go run maps them to 1).
REPRODUCE := $(ROOT)/.cache/bin/reproduce
UNSIGNED_SUMS := $(RELEASE_DIST)/checksums-unsigned.txt
# The clean container of `make reproduce`; its Go is replaced by the toolchain of the rebuilt commit.
REPRODUCE_IMAGE ?= docker.io/library/golang:$(TOOLCHAIN:go%=%)-bookworm
DOCKER ?= docker
# checksums-unsigned.txt of the release (downloaded from the release page) or of a snapshot.
CHECKSUMS ?= checksums-unsigned.txt

reproduce-tool:
	@$(GO) build -o "$(REPRODUCE)" ./tools/repo-checks/reproduce/cmd/reproduce

release-sums: reproduce-tool ## write checksums-unsigned.txt: SHA-256 of the five unsigned binaries of dist/release
	@"$(REPRODUCE)" sums -dist $(RELEASE_DIST) -out $(UNSIGNED_SUMS)
	@cat $(UNSIGNED_SUMS)

rebuild-compare: reproduce-tool ## compare the five unsigned binaries of dist/release with WANT=<checksums-unsigned.txt>
	@if [ -z "$(WANT)" ]; then echo "rebuild-compare: WANT=<checksums-unsigned.txt> is required"; exit 2; fi
	@"$(REPRODUCE)" compare -want "$(WANT)" -dist $(RELEASE_DIST)

# Negative control of rebuild-compare. linux/amd64 of dist/release is relinked twice with the flags and
# values of .goreleaser.yaml (version and commit from metadata.json, the commit date in UTC): first as
# released, which must compare 5/5 identical, then with the build host name as main.date, which must
# fail with exit code 1 and name linux/amd64 alone. So the host name, and nothing else, is what fails.
rebuild-negctl: reproduce-tool ## negative control: a linux/amd64 binary that embeds the host name must fail rebuild-compare, named
	@if [ -z "$(WANT)" ]; then echo "rebuild-negctl: WANT=<checksums-unsigned.txt> is required"; exit 2; fi
	@rm -rf .cache/rebuild-negctl && mkdir -p .cache/rebuild-negctl
	@for dir in $(RELEASE_DIST)/secruna_*/; do cp -R "$${dir%/}" .cache/rebuild-negctl/ || exit 2; done
	@set -e; bin=$$(ls -d .cache/rebuild-negctl/secruna_linux_amd64*/secruna); \
		version=$$(jq -er .version $(RELEASE_DIST)/metadata.json); commit=$$(jq -er .commit $(RELEASE_DIST)/metadata.json); \
		date=$$(TZ=UTC0 git show -s --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd "$$commit^{commit}"); \
		host=$$(hostname); test -n "$$host" && test "$$host" != "$$date"; \
		relink() { GOWORK=off GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false \
			-mod=readonly -ldflags "-s -w -X main.version=$$version -X main.commit=$$commit -X main.date=$$1" -o "$$bin" ./cmd/secruna; }; \
		echo "== rebuild-negctl: relink linux/amd64 as released (main.date $$date)"; relink "$$date"; \
		code=0; out=$$("$(REPRODUCE)" compare -want "$(WANT)" -dist .cache/rebuild-negctl) || code=$$?; echo "$$out"; \
		case "$$code:$$out" in \
		0:*"5/5 identical"*) ;; \
		*) echo "rebuild-negctl: the relink as released does not reproduce the build, so the control cannot single out the host name"; exit 1 ;; \
		esac; \
		echo "== rebuild-negctl: relink linux/amd64 with main.date set to the host name"; relink "$$host"; \
		code=0; out=$$("$(REPRODUCE)" compare -want "$(WANT)" -dist .cache/rebuild-negctl) || code=$$?; echo "$$out"; \
		case "$$code:$$out" in \
		0:*) echo "rebuild-negctl: the host name does not change linux/amd64; the control would not catch it"; exit 1 ;; \
		1:*"DIFFERENT linux/amd64"*"4/5 identical"*) echo "rebuild-negctl: the host-name build fails the comparison and is named" ;; \
		*) echo "rebuild-negctl: compare exited with $$code; expected only linux/amd64 to differ (4/5 identical)"; exit 1 ;; \
		esac

# The rebuild job on one machine: a GoReleaser snapshot of HEAD (the pinned GoReleaser, the dist layout
# release-sums reads), its checksums-unsigned.txt, a rebuild of that commit in the clean Linux container
# of `make reproduce` (another host OS, and another architecture on an x86-64 machine), then the
# negative control. Needs the pinned GoReleaser and Docker; a clean work tree, as reproduce clones HEAD.
REBUILD_LOCAL_SUMS := .cache/rebuild-local.sums

rebuild-local: ## snapshot here, rebuild in the clean container, compare the five binaries, run the negative control
	@$(MAKE) snapshot SNAPSHOT_SKIP=docker
	@$(MAKE) release-sums
	@mkdir -p .cache && cp $(UNSIGNED_SUMS) $(REBUILD_LOCAL_SUMS)
	@version=$$(jq -er .version $(RELEASE_DIST)/metadata.json 2>/dev/null) || \
		{ echo "rebuild-local: no snapshot version in $(RELEASE_DIST)/metadata.json"; exit 2; }; \
		$(MAKE) reproduce VERSION="$$version" CHECKSUMS=$(REBUILD_LOCAL_SUMS)
	@$(MAKE) rebuild-negctl WANT=$(REBUILD_LOCAL_SUMS)

reproduce: reproduce-tool ## rebuild VERSION=vX.Y.Z (or a snapshot version) in a clean container; compare with CHECKSUMS=<file>
	@if [ "$(origin VERSION)" != "command line" ]; then echo "reproduce: VERSION=vX.Y.Z is required"; exit 2; fi
	@command -v "$(DOCKER)" >/dev/null 2>&1 || { echo "reproduce: $(DOCKER) is required"; exit 2; }
	@test -s "$(CHECKSUMS)" || { echo "reproduce: $(CHECKSUMS) is absent or empty (CHECKSUMS=<file>)"; exit 2; }
	@set -e; version="$(VERSION)"; \
		case "$$version" in \
		*[!0-9A-Za-z._-]*) echo "reproduce: VERSION contains invalid characters"; exit 2 ;; \
		esac; \
		case "$$version" in \
		*-SNAPSHOT-*) \
			ref=$${version##*-SNAPSHOT-}; mode=snapshot; \
			printf '%s\n' "$$ref" | LC_ALL=C grep -Eq '^[0-9a-f]{7,40}$$' || \
				{ echo "reproduce: snapshot VERSION must end in a commit hash"; exit 2; } ;; \
		v[0-9]*) \
			printf '%s\n' "$$version" | LC_ALL=C grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$$' || \
				{ echo "reproduce: invalid release tag VERSION"; exit 2; }; \
			ref=refs/tags/$$version; mode=release ;; \
		*) echo "reproduce: VERSION is neither vX.Y.Z nor a snapshot version"; exit 2 ;; \
		esac; \
		tmp=$$(mktemp -d "$${TMPDIR:-/tmp}/secruna-reproduce.XXXXXX"); trap 'rm -rf "$$tmp"' EXIT; \
		echo "== reproduce: clone $$ref into $$tmp/src"; \
		git clone --quiet --no-local --no-checkout "$(ROOT)" "$$tmp/src"; \
		git -C "$$tmp/src" -c advice.detachedHead=false checkout --quiet --detach "$$ref^{commit}"; \
		echo "== reproduce: $$mode build in $(REPRODUCE_IMAGE)"; \
		"$(DOCKER)" run --rm --user "$$(id -u):$$(id -g)" \
			-e HOME=/tmp -e GOPATH=/tmp/go -e XDG_CACHE_HOME=/tmp/.cache -e GOCACHE=/tmp/go-build -e GOMODCACHE=/tmp/go-mod \
			-v "$$tmp/src:/src" -v "$(ROOT)/tools/repo-checks/reproduce/container.sh:/reproduce.sh:ro" -w /src \
			"$(REPRODUCE_IMAGE)" sh /reproduce.sh "$$mode"; \
		echo "== reproduce: compare with $(CHECKSUMS)"; \
		"$(REPRODUCE)" compare -want "$(CHECKSUMS)" -dist "$$tmp/src/dist/release"

# ---------------------------------------------------------------------------------------------
# Code generation.
# ---------------------------------------------------------------------------------------------

gen: gen-docs gen-notices gen-feed ## regenerate all generated files

gen-feed: ## assemble and sign the development feed (test keys only)
	@$(GO) run -tags testkeys ./tools/gen/feed

gen-docs: ## rule pages, their index and "What Scan cannot see" below docs/scan (NFR-1.6)
	@$(GO) run ./tools/gen/ruledocs

# THIRD_PARTY_NOTICES from the tracked manifests only (go.mod, the production closure of the pnpm lock
# file of the Azure DevOps extension), so that it runs offline and without installed dependencies (rule R10).
gen-notices: repo-checks
	@"$(CHECKS)" deps notices -go go.mod -pnpm $(AZURE)/pnpm-lock.yaml -out THIRD_PARTY_NOTICES

generated: gen generated-feed ## G17: regenerate, then fail when a generated file differs from the committed one
	@echo "== generated: git diff on generated paths"
	@git diff --exit-code -- '*.gen.go' docs/scan/rules docs/scan/limits.md THIRD_PARTY_NOTICES
	@new=$$(git ls-files --others --exclude-per-directory=.gitignore -- '*.gen.go' docs/scan/rules docs/scan/limits.md THIRD_PARTY_NOTICES) && \
		{ [ -z "$$new" ] || { echo "generated: files that git does not track (git add them):"; echo "$$new"; exit 1; }; }

generated-feed: gen-feed ## regenerate, then check the embedded feed against committed files
	@git diff --exit-code -- internal/scan/feed/embedded/feed.gen.json internal/scan/feed/embedded/feed.gen.dsse.json

# ---------------------------------------------------------------------------------------------
# Security and governance gates (sdl.md §2.1)
# ---------------------------------------------------------------------------------------------

# DEPS_BASE (default main) is the revision whose go.mod and pnpm lock file the cooling-off
# check compares with; DEPS_LABELS holds the labels of the pull request as a JSON array. The shell
# reads both from the environment; make never expands them into the recipe text.
deps: repo-checks ## SEC-128: lock drift, no install scripts, 7-day cooling-off of go.mod and pnpm lock changes
	@echo "== deps: lock drift"
	@"$(CHECKS)" deps drift
	@echo "== deps: install scripts"
	@"$(CHECKS)" deps scripts
	@echo "== deps: cooling-off period (the label vulnerability-fix waives it)"
	@mkdir -p .cache
	@base=$${DEPS_BASE:-main}; \
	git show --end-of-options "$$base:go.mod" >.cache/deps-base.go.mod || exit 2; \
	"$(CHECKS)" deps cooling-off -base .cache/deps-base.go.mod -head go.mod \
		-labels "$${DEPS_LABELS:-}" || exit $$?; \
	git show --end-of-options "$$base:$(AZURE)/pnpm-lock.yaml" >.cache/deps-base.pnpm-lock.yaml || exit 2; \
	"$(CHECKS)" deps cooling-off -kind pnpm -base .cache/deps-base.pnpm-lock.yaml \
		-head $(AZURE)/pnpm-lock.yaml -labels "$${DEPS_LABELS:-}"

negative-controls: repo-checks ## G16: each sabotaged build must make its test fail
	@echo "== negative-controls"
	@"$(CHECKS)" negative-controls

# SECRUNA_E2E_NO_TIMING: this run starts every listed package at once; the end-to-end scans skip their wall-time
# bound here (internal/cli scan_e2e_test.go), the bench job keeps NFR-1.1.
required-tests: repo-checks ## G15: every test of testdata/required-tests.yaml ran and passed (not deleted, renamed, skipped)
	@echo "== required-tests"
	@$(GO) mod download
	@mkdir -p .cache && rm -f .cache/required-tests.json && printf '%s\n' '$(COMMIT)' >.cache/required-tests.json.commit
	@packages=$$("$(CHECKS)" required-tests -packages) || exit 2; \
		code=0; SECRUNA_E2E_NO_TIMING=1 $(GO) test -timeout 30m -json $$packages >.cache/required-tests.json 2>.cache/required-tests.log || code=$$?; \
		if [ "$$code" -ne 0 ] && [ "$$code" -ne 1 ]; then \
			cat .cache/required-tests.log; echo "required-tests: go test could not run (exit code $$code)"; exit 2; \
		fi
	@"$(CHECKS)" required-tests -report .cache/required-tests.json

claims: repo-checks ## claims register (NFR-0.14, SEC-1): markers, rows, backings, forbidden words
	@echo "== claims"
	@"$(CHECKS)" claims

names: repo-checks ## G12: names deny-list over files, file names and history; fails when the list is missing
	@echo "== names"
	@"$(CHECKS)" names -commits

names-self-test: repo-checks ## G12 self-test: without a list the names check must fail with exit code 2
	@echo "== names-self-test"
	@code=0; SECRUNA_DENYLIST= "$(CHECKS)" names >/dev/null 2>&1 || code=$$?; \
		if [ "$$code" -ne 2 ]; then \
			echo "names-self-test: exit code $$code with an empty SECRUNA_DENYLIST, want 2 (fail closed)"; exit 1; \
		fi
	@code=0; "$(CHECKS)" names -list .cache/no-such-denylist >/dev/null 2>&1 || code=$$?; \
		if [ "$$code" -ne 2 ]; then \
			echo "names-self-test: exit code $$code with a missing list file, want 2 (fail closed)"; exit 1; \
		fi
	@echo "names-self-test: the check fails closed (exit code 2) with an empty list and with a missing list"

ownerids: repo-checks ## owner-identifier list over files, file names and history (NFR-0.8); fails when the list is missing
	@echo "== ownerids"
	@"$(CHECKS)" ownerids -commits

ownerids-self-test: repo-checks ## without a list the owner-identifier check must fail with exit code 2
	@echo "== ownerids-self-test"
	@code=0; SECRUNA_OWNER_IDS= "$(CHECKS)" ownerids >/dev/null 2>&1 || code=$$?; \
		if [ "$$code" -ne 2 ]; then \
			echo "ownerids-self-test: exit code $$code with an empty SECRUNA_OWNER_IDS, want 2 (fail closed)"; exit 1; \
		fi
	@code=0; "$(CHECKS)" ownerids -list .cache/no-such-owner-list >/dev/null 2>&1 || code=$$?; \
		if [ "$$code" -ne 2 ]; then \
			echo "ownerids-self-test: exit code $$code with a missing list file, want 2 (fail closed)"; exit 1; \
		fi
	@echo "ownerids-self-test: the check fails closed (exit code 2) with an empty list and with a missing list"

commit-messages: repo-checks ## Conventional Commits, 72 characters, no attribution lines
	@echo "== commit-messages"
	@"$(CHECKS)" commit-messages

# The tree of the reusable signing workflow, copied to the repository Secruna/release-workflows.
SIGNING_TREE := tools/release-workflows

workflows: repo-checks reproduce-tool ## G13: workflow hardening rules, actionlint, zizmor
	@$(PINS) verify actionlint zizmor
	@echo "== workflows: hardening rules"
	@"$(CHECKS)" workflows
	@echo "== workflows: hardening rules of the reusable signing workflow ($(SIGNING_TREE))"
	@$(GO) run ./tools/repo-checks/workflows/cmd/reusable -root $(SIGNING_TREE)
	@echo "== workflows: rebuild gate of release.yml and of the signing workflow (sdl.md §5.3)"
	@"$(REPRODUCE)" workflow -file .github/workflows/release.yml
	@"$(REPRODUCE)" workflow -file $(SIGNING_TREE)/.github/workflows/build-sign.yml
	@echo "== workflows: actionlint"
	@"$(BIN)/actionlint"
	@"$(BIN)/actionlint" $(SIGNING_TREE)/.github/workflows/build-sign.yml
	@echo "== workflows: zizmor (offline audits)"
	@"$(BIN)/zizmor" --offline --no-progress .github/workflows $(SIGNING_TREE)/.github/workflows

# Exits 2 unless the osv-scanner report (argument 1) lists every package named after it.
OSV_LISTS = const r = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); \
	const names = new Set(r.results.flatMap((s) => s.packages.map((p) => p.package.name))); \
	for (const n of process.argv.slice(2)) if (!names.has(n)) { \
	console.log("vuln: osv-scanner did not scan " + n + " from $(AZURE)/pnpm-lock.yaml"); process.exit(2); }

vuln: repo-checks ## G8: govulncheck, osv-scanner and pnpm audit; needs the network
	@$(PINS) verify govulncheck osv-scanner
	@echo "== vuln: govulncheck: a reachable vulnerability of any severity fails"
	@"$(BIN)/govulncheck" ./...
	@echo "== vuln: osv-scanner (Azure extension lock): critical, high or unknown severity fails"
	@mkdir -p .cache && rm -f .cache/osv-azure.json
	@code=0; "$(BIN)/osv-scanner" scan source --format json --all-packages --output-file .cache/osv-azure.json \
			--lockfile $(AZURE)/pnpm-lock.yaml >.cache/osv-azure.log 2>&1 || code=$$?; \
		if [ "$$code" -ne 0 ] && [ "$$code" -ne 1 ]; then \
			cat .cache/osv-azure.log; echo "vuln: osv-scanner could not run (exit code $$code)"; exit 2; \
		fi
	@# The lock holds two YAML documents (pnpm itself, then the extension's graph); an empty or partial
	@# report passes the evaluator, so the report must list packages of the second document. Node, not
	@# jq: pnpm audit below needs it, and the vuln job installs no jq. An unreadable report throws.
	@node -e '$(OSV_LISTS)' .cache/osv-azure.json azure-pipelines-task-lib tfx-cli
	@"$(CHECKS)" vulns -report .cache/osv-azure.json
	@echo "== vuln: pnpm audit --prod (Azure extension: any severity fails)"
	@$(PNPM) --dir $(AZURE) audit --prod

sast: ## G9 while the repository is private: gosec and staticcheck only
	@$(PINS) verify golangci-lint
	@echo "== sast: gosec, staticcheck"
	@"$(BIN)/golangci-lint" run --enable-only gosec,staticcheck ./...

licences: repo-checks ## G11: licence allow-list for the Go module and the Azure DevOps extension
	@$(PINS) verify go-licenses
	@echo "== licences: go-licenses"
	@allowed=$$("$(CHECKS)" licences -print -scope shipped) || exit 2; \
		GOROOT=$$($(GO) env GOROOT) "$(BIN)/go-licenses" check ./... \
			--ignore github.com/secruna/secruna --allowed_licenses="$$allowed"
	@echo "== licences: deps licence gate over the go-licenses report (SEC-128)"
	@mkdir -p .cache
	@GOROOT=$$($(GO) env GOROOT) "$(BIN)/go-licenses" report ./... \
		--ignore github.com/secruna/secruna >.cache/licences-go.csv 2>.cache/licences-go.log \
		|| { cat .cache/licences-go.log; exit 2; }
	@"$(CHECKS)" deps licences -go .cache/licences-go.csv
	@echo "licences: third-party Go modules checked: $$(GOWORK=off $(GO) list -m all | grep -cv '^github.com/secruna/secruna')"
	@echo "== licences: Azure DevOps extension, production dependencies (scope shipped)"
	@$(PNPM) --dir $(AZURE) install --frozen-lockfile
	@$(PNPM) --dir $(AZURE) licenses list --prod --json >.cache/licences-azure-prod.json
	@"$(CHECKS)" licences -scope shipped -report .cache/licences-azure-prod.json
	@echo "== licences: Azure DevOps extension, all dependencies (scope tools)"
	@$(PNPM) --dir $(AZURE) licenses list --json >.cache/licences-azure-all.json
	@"$(CHECKS)" licences -scope tools -report .cache/licences-azure-all.json

secrets: ## G10: gitleaks over the history and over uncommitted changes
	@$(PINS) verify gitleaks
	@echo "== secrets: gitleaks (history)"
	@"$(BIN)/gitleaks" git --no-banner --redact --exit-code 1 .
	@echo "== secrets: gitleaks (staged changes)"
	@"$(BIN)/gitleaks" git --no-banner --redact --exit-code 1 --pre-commit --staged .
	@echo "== secrets: gitleaks (unstaged changes)"
	@"$(BIN)/gitleaks" git --no-banner --redact --exit-code 1 --pre-commit .

check: lint type test test-azure scan-core scan-conformance build generated deps negative-controls required-tests claims names names-self-test ownerids ownerids-self-test commit-messages workflows vuln licences secrets ## all gates
	@echo "check: all gates passed"

# The measurement of the CI job bench-scan (.github/workflows/bench.yml) with the M1 budgets of
# the scan engine (design notes, private); it fails without bench/scan-GOOS-GOARCH.txt (bench/README.md).
# Empty: run.sh uses $TMPDIR/secruna-bench, outside the work tree (it refuses a directory inside it).
BENCH_DIR ?=
bench: ## scan benchmark: bench-10k, bench-user, --version, per-stage times (M1 budgets); BENCH_DIR, BENCH_BASELINE
	@tools/repo-checks/bench/run.sh m1 "$(BENCH_DIR)" $(BENCH_BASELINE)

# The negative control of that gate on this machine's measurement: a 2 s sleep in the walk fails stage
# walk, a baseline 25 % faster than the run fails every stage.
bench-negctl: ## negative control of the scan benchmark gate (slept walk, 25 % regression); BENCH_DIR
	@tools/repo-checks/bench/run.sh negctl "$(BENCH_DIR)"

clean: ## remove build output and caches (keeps ./bin)
	@if [ -d .cache ]; then chmod -R u+w .cache; fi
	@rm -rf "$(DIST)" .cache
