// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/schema"
)

// RepoConfigPath is the unit-relative path of the repository configuration.
const RepoConfigPath = ".secruna/scan.yaml"

// maxConfigBytes is the largest configuration file read, in bytes.
const maxConfigBytes = 256 << 10

// Config holds the keys of secruna.scan-config/v1. Decoding a key does not
// apply it: that is the caller's part. suppress is validated here but not
// kept; internal/scan/baseline reads it.
type Config struct {
	Rules               Rules    `json:"rules"`
	FailOn              string   `json:"fail_on"` // "" when absent
	Walk                Walk     `json:"walk"`
	TrustedHosts        []string `json:"trusted_hosts"`
	TrustedMarketplaces []string `json:"trusted_marketplaces"`
	ReadonlyServers     []string `json:"readonly_servers"`
	TrustedHelpers      []string `json:"trusted_helpers"`
	AcceptTagPinningFor []string `json:"accept_tag_pinning_for"`
	GHA                 GHA      `json:"gha"`
	Baseline            string   `json:"baseline"` // unit-relative; "" when absent
	Lock                Lock     `json:"lock"`
}

// Rules is the rule selection of the configuration (scan-engine §4.12).
// MinSeverity is "" when the file does not set it, so that the default of
// the flag (low) applies.
type Rules struct {
	Include     []string `json:"include"`
	Exclude     []string `json:"exclude"`
	MinSeverity string   `json:"min_severity"`
	// CustomDir and Custom are rules.custom_dir ("" when absent: the
	// default .secruna/rules) and rules.custom (nil when absent: true) of
	// scan-engine §4.13.
	CustomDir string `json:"custom_dir"`
	Custom    *bool  `json:"custom"`
}

// RuleFiles returns the base copies below .secruna/rules by path: the custom
// rules of a pull-request scan (scan-engine §4.13). A file that is absent at
// the base is left out.
func (b *PRBase) RuleFiles() map[string][]byte {
	out := map[string][]byte{}
	for name, data := range b.files {
		if data != nil && strings.HasPrefix(name, prRulesPath+"/") {
			out[name] = data
		}
	}
	return out
}

// Walk holds the repository walk settings; MaxFileBytes 0 is the parser
// default and MaxDepth 0 the default depth of the walk.
type Walk struct {
	ExcludePaths []string `json:"exclude_paths"`
	MaxFileBytes int64    `json:"max_file_bytes"`
	MaxDepth     int      `json:"max_depth"`
}

// Lock holds the settings of the MCP lock file; Path is unit-relative.
type Lock struct {
	Path   string `json:"path"`
	Verify bool   `json:"verify"`
}

// GHA holds the GitHub Actions settings; the two strings are "unknown" when
// absent.
type GHA struct {
	DefaultWorkflowPermissions string   `json:"default_workflow_permissions"`
	RepositoryVisibility       string   `json:"repository_visibility"`
	ExpectedWriteScopes        []string `json:"expected_write_scopes"`
}

// Default returns the configuration of a unit without a scan.yaml.
func Default() *Config {
	return &Config{
		GHA:  GHA{DefaultWorkflowPermissions: "unknown", RepositoryVisibility: "unknown"},
		Lock: Lock{Path: "secruna.lock"},
	}
}

// InvalidError is a configuration rejected at load: diagnostic
// config_invalid, exit code 2. Its text holds JSON pointers, schema keywords
// and fixed reasons only, never a value of the file (SEC-4). A pointer holds
// key names of the file; they are written with every non-graphic character
// escaped, so that no control or format character reaches a terminal or a
// log (S11).
type InvalidError struct {
	Reason   string           // fixed text; "" when Problems says it
	Problems []schema.Problem // schema faults with their pointers
	// Diagnostic and Limit are the parser's code and limit when the YAML
	// parser rejected the file; "" otherwise.
	Diagnostic parse.Code
	Limit      parse.Limit
}

// Code returns the diagnostic code, config_invalid.
func (e *InvalidError) Code() string { return string(parse.CodeConfigInvalid) }

// ExitCode returns the exit code of an invalid configuration, 2.
func (e *InvalidError) ExitCode() int { return 2 }

// Error lists the reason or the faults as "pointer (keyword)".
func (e *InvalidError) Error() string {
	var sb strings.Builder

	sb.WriteString("config_invalid: ")

	if e.Reason != "" {
		sb.WriteString(e.Reason)
	}

	for i, p := range e.Problems {
		if i > 0 {
			sb.WriteString(", ")
		}

		ptr := p.Pointer
		if ptr == "" {
			ptr = "/"
		}

		_, _ = fmt.Fprintf(&sb, "%s (%s)", escape(ptr), p.Keyword)
	}

	return sb.String()
}

// escape writes s with its non-graphic characters, invalid bytes, quotes and
// backslashes escaped as in a Go string literal.
func escape(s string) string {
	q := strconv.QuoteToGraphic(s)

	return q[1 : len(q)-1]
}

func invalid(reason string) *InvalidError { return &InvalidError{Reason: reason} }

// Source says where the configuration of one unit comes from.
type Source struct {
	UnitDir          string // the unit's root directory
	ConfigFile       string // --config FILE; replaces the repository file
	IgnoreRepoConfig bool   // --ignore-repo-config
}

// Load returns the configuration of a unit: the --config file when given,
// otherwise <unit>/.secruna/scan.yaml unless --ignore-repo-config is set,
// otherwise the defaults. An absent repository file is the defaults; an
// absent --config file, an unreadable file or a repository file that links
// outside the unit is config_invalid.
func Load(ctx context.Context, src Source) (*Config, error) {
	var (
		data []byte
		err  error
	)

	switch {
	case src.ConfigFile != "":
		data, err = readFile(os.Stat, os.Open, src.ConfigFile)
	case src.IgnoreRepoConfig:
		return Default(), nil
	default:
		data, err = readRepoFile(src.UnitDir)
		if errors.Is(err, fs.ErrNotExist) {
			return Default(), nil
		}
	}

	if err != nil {
		return nil, invalid("the configuration file cannot be read")
	}

	return Parse(ctx, data)
}

// readRepoFile reads <unit>/.secruna/scan.yaml without leaving the unit.
func readRepoFile(unitDir string) ([]byte, error) {
	root, err := os.OpenRoot(unitDir)
	if err != nil {
		return nil, err
	}

	defer func() { _ = root.Close() }()

	return readFile(root.Stat, root.Open, RepoConfigPath)
}

// readFile reads at most maxConfigBytes+1 bytes of a regular file. The type
// is checked before the open, because opening a FIFO blocks until a writer
// appears, and again on the open file.
func readFile(stat func(string) (fs.FileInfo, error), open func(string) (*os.File, error), name string) ([]byte, error) {
	info, err := stat(name)
	if err != nil {
		return nil, err
	}

	if !info.Mode().IsRegular() {
		return nil, errors.New("config: not a regular file")
	}

	f, err := open(name)
	if err != nil {
		return nil, err
	}

	defer func() { _ = f.Close() }()

	info, err = f.Stat()
	if err != nil {
		return nil, err
	}

	if !info.Mode().IsRegular() {
		return nil, errors.New("config: not a regular file")
	}

	return io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
}

// Parse parses one configuration file under the YAML limits, validates it
// against secruna.scan-config/v1 and returns the keys Scan uses. Any
// diagnostic of the parser, warnings included (duplicate key, second
// document), makes the file invalid: a configuration is never half-read.
func Parse(ctx context.Context, data []byte) (*Config, error) {
	if len(data) > maxConfigBytes {
		return nil, invalid("the configuration file is too large")
	}

	ctx, cancel := parse.WithParseBudget(ctx)
	defer cancel()

	doc, diags := parse.YAML(ctx, parse.Input{Path: RepoConfigPath, Data: data, Syntax: parse.SyntaxYAML, MaxFileBytes: maxConfigBytes})
	if len(diags) > 0 {
		reason := "the configuration file is not valid YAML (" + string(diags[0].Code)
		if diags[0].Limit != "" {
			reason += ", limit " + string(diags[0].Limit)
		}

		return nil, &InvalidError{Reason: reason + ")", Diagnostic: diags[0].Code, Limit: diags[0].Limit}
	}

	if doc == nil || doc.Root == nil || doc.Root.Kind != parse.YAMLMap {
		return nil, invalid("the configuration file is not a YAML mapping")
	}

	value, err := toJSONValue(doc.Root)
	if err != nil {
		return nil, invalid("the configuration file holds a value or a tag JSON cannot represent")
	}

	raw, err := json.Marshal(value)
	if err != nil {
		return nil, invalid("the configuration file holds a value JSON cannot represent")
	}

	if err := schema.Validate(schema.ScanConfigV1, raw); err != nil {
		var verr *schema.ValidationError
		if errors.As(err, &verr) {
			return nil, &InvalidError{Problems: verr.Problems}
		}

		return nil, invalid("the configuration file does not match secruna.scan-config/v1")
	}

	cfg := Default()
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, invalid("the configuration file does not decode")
	}

	if cfg.Baseline != "" && !unitRelative(cfg.Baseline) {
		return nil, invalid("/baseline is not a relative path inside the unit")
	}

	if !unitRelative(cfg.Lock.Path) {
		return nil, invalid("/lock/path is not a relative path inside the unit")
	}

	return cfg, nil
}

// unitRelative reports whether p names a file inside the unit: a relative
// slash path that does not leave it. "./" and a repeated slash are allowed.
// The check is lexical; a reader must still open the path through os.Root,
// because a link can lead outside.
func unitRelative(p string) bool { return p != "" && prRelative(path.Clean(p)) }

var errNotJSON = errors.New("config: value has no JSON form")

// toJSONValue converts a YAML tree into the values encoding/json writes. A
// timestamp becomes its text, because an unquoted date is one. Any other tag
// without a JSON form (!!binary, !!set, a local tag) is an error, and so is a
// !!bool that is neither true nor false: dropping the tag would change what
// the file says.
func toJSONValue(v *parse.YAMLValue) (any, error) {
	switch v.Kind {
	case parse.YAMLMap:
		if v.Tag != "!!map" {
			return nil, errNotJSON
		}

		out := make(map[string]any, len(v.Members))
		for _, m := range v.Members {
			val, err := toJSONValue(m.Value)
			if err != nil {
				return nil, err
			}

			out[m.Name] = val
		}

		return out, nil
	case parse.YAMLSeq:
		if v.Tag != "!!seq" {
			return nil, errNotJSON
		}

		out := make([]any, 0, len(v.Elems))
		for _, e := range v.Elems {
			val, err := toJSONValue(e)
			if err != nil {
				return nil, err
			}

			out = append(out, val)
		}

		return out, nil
	case parse.YAMLInt:
		n, err := strconv.ParseInt(strings.ReplaceAll(v.Text, "_", ""), 0, 64)
		if err != nil {
			return nil, errNotJSON
		}

		return n, nil
	case parse.YAMLFloat:
		f, err := strconv.ParseFloat(v.Text, 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, errNotJSON
		}

		return f, nil
	case parse.YAMLBool:
		switch strings.ToLower(v.Text) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		default:
			return nil, errNotJSON
		}
	case parse.YAMLNull:
		return nil, nil
	case parse.YAMLString:
		return v.Text, nil
	case parse.YAMLOther:
		if v.Tag != "!!timestamp" {
			return nil, errNotJSON
		}

		return v.Text, nil
	default:
		return nil, errNotJSON
	}
}
