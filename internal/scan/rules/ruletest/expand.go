// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/secruna/secruna/pkg/secrets"
)

// Template is one name of {{secret:<name>:<n>}}: the pkg/secrets pattern its
// value matches, the context in which Detect finds it (key name, text before
// and after the value), and the shape of the value.
type Template struct {
	Name    string
	Pattern string
	Key     string
	Before  string
	After   string
	parts   []part
}

// part is one piece of a synthetic value: a literal, or n characters drawn
// from alphabet.
type part struct {
	lit      string
	alphabet string
	n        int
}

const (
	alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	upnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b64   = alnum + "+/"
)

func lit(s string) part            { return part{lit: s} }
func rnd(alpha string, n int) part { return part{alphabet: alpha, n: n} }

// pem is split so that no source line looks like a key.
const pem = "PRIVATE " + "KEY-----"

// Templates returns the templates in name order; the literals are the public
// prefixes of pkg/secrets.
func Templates() []Template {
	return []Template{
		{Name: "anthropic_key", Pattern: "anthropic_key", parts: []part{lit("sk-ant-"), rnd(alnum, 40)}},
		{Name: "aws_access_key_id", Pattern: "aws_access_key_id", parts: []part{lit("AKIA"), rnd(upnum, 16)}},
		{Name: "azure_client_secret", Pattern: "azure_client_secret", parts: []part{rnd(alnum, 3), rnd("0123456789", 1), lit("Q~"), rnd(alnum, 32)}},
		{Name: "basic_auth_url", Pattern: "basic_auth_url", Before: "https://alice:", After: "@mcp.example.com/", parts: []part{rnd(alnum, 24)}},
		{Name: "bearer_literal", Pattern: "bearer_literal", Before: "Bearer ", parts: []part{rnd(alnum, 40)}},
		{Name: "github_pat", Pattern: "github_token", parts: []part{lit("github_pat_"), rnd(alnum, 22), lit("_"), rnd(alnum, 59)}},
		{Name: "github_token", Pattern: "github_token", parts: []part{lit("ghp_"), rnd(alnum, 36)}},
		{Name: "gitlab_token", Pattern: "gitlab_token", parts: []part{lit("glpat-"), rnd(alnum, 20)}},
		{Name: "google_api_key", Pattern: "google_api_key", parts: []part{lit("AIza"), rnd(alnum, 35)}},
		{Name: "high_entropy", Pattern: "high_entropy", Key: "signing_key", parts: []part{rnd(alnum, 40)}},
		{Name: "jwt", Pattern: "jwt", parts: []part{lit("eyJhbGciOiJIUzI1NiJ9."), rnd(alnum, 24), lit("."), rnd(alnum, 43)}},
		{Name: "npm_token", Pattern: "npm_token", parts: []part{lit("npm_"), rnd(alnum, 36)}},
		{Name: "openai_key", Pattern: "openai_key", parts: []part{lit("sk-proj-"), rnd(alnum, 40)}},
		{Name: "password_pair", Pattern: "password_pair", Key: "password", parts: []part{rnd(alnum, 20)}},
		{Name: "private_key_pem", Pattern: "private_key_pem", parts: []part{lit("-----BEGIN " + pem), rnd(b64, 64), lit("-----END " + pem)}},
		{Name: "secruna_token", Pattern: "secruna_token", parts: []part{lit("sct_"), rnd(alnum, 32)}},
		{Name: "slack_token", Pattern: "slack_token", parts: []part{lit("xoxb-"), rnd(alnum, 40)}},
		{Name: "slack_webhook", Pattern: "slack_webhook", parts: []part{
			lit("https://hooks.slack.com/services/T"), rnd(upnum, 8), lit("/B"), rnd(upnum, 8), lit("/"), rnd(alnum, 24),
		}},
	}
}

// maxN bounds n of a template.
const maxN = 1000

var (
	errTemplate = errors.New("ruletest: malformed {{secret:<pattern>:<n>}} template")
	// templateExpr matches a well-formed template; anything else that starts
	// with the marker is malformed. It compiles on first use, not at
	// initialisation (guard-runtime §2.1 rule 3).
	templateExpr = sync.OnceValues(func() (*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
		return regexp.Compile(`\{\{secret:([a-z0-9_]+):([0-9]{1,4})\}\}`)
	})
)

const templateMarker = "{{secret:"

// Synthetic returns the value of {{secret:<name>:<n>}} in the case with the
// given seed (the case path relative to the rules directory). The value
// depends only on name, seed and n: its random characters are drawn from
// SHA-256 of (seed, name, n, block), never from a clock or a random source.
func Synthetic(name, seed string, n int) (string, error) {
	tpls := Templates()
	i := slices.IndexFunc(tpls, func(t Template) bool { return t.Name == name })
	if i < 0 {
		return "", fmt.Errorf("%w: unknown pattern name", errTemplate)
	}
	if n < 1 || n > maxN {
		return "", fmt.Errorf("%w: n must be 1 to %d", errTemplate, maxN)
	}
	var stream []byte
	for block := uint32(0); len(stream) < 512; block++ {
		h := sha256.New()
		for _, s := range []string{seed, name, strconv.Itoa(n)} {
			// The length as four big-endian bytes, so that the parts cannot run
			// into each other.
			h.Write(big.NewInt(int64(len(s))).FillBytes(make([]byte, 4)))
			h.Write([]byte(s))
		}
		_ = binary.Write(h, binary.BigEndian, block)
		stream = h.Sum(stream)
	}
	var b strings.Builder
	for _, p := range tpls[i].parts {
		b.WriteString(p.lit)
		for range p.n {
			b.WriteByte(p.alphabet[int(stream[0])%len(p.alphabet)])
			stream = stream[1:]
		}
	}
	return b.String(), nil
}

// checkDetected fails unless pkg/secrets detects v, in the context of the
// template, as the template's pattern over the whole value. A drawn value may
// look like a placeholder; a true_negative case with it would then pass for
// the wrong reason. The error never carries the value.
func checkDetected(tp Template, v string) error {
	start, end := len(tp.Before), len(tp.Before)+len(v)
	if v != "" && slices.ContainsFunc(secrets.Detect(tp.Before+v+tp.After, tp.Key), func(m secrets.Match) bool {
		return m.Pattern == tp.Pattern && m.Start <= start && m.End >= end
	}) {
		return nil
	}
	return fmt.Errorf("ruletest: the synthetic value is not detected as %s; use another n", tp.Pattern)
}

// Expand replaces every {{secret:<name>:<n>}} of data and returns the result
// and the distinct values. A bad template, or a value that pkg/secrets does
// not detect, is an error that omits the input.
func Expand(data []byte, seed string) ([]byte, []string, error) {
	var (
		values []string
		err    error
	)
	re, err := templateExpr()
	if err != nil {
		return nil, nil, err
	}
	tpls := Templates()
	out := re.ReplaceAllFunc(data, func(m []byte) []byte {
		sub := re.FindSubmatch(m)
		n, convErr := strconv.Atoi(string(sub[2]))
		name := string(sub[1])
		v, synErr := Synthetic(name, seed, n)
		if i := slices.IndexFunc(tpls, func(t Template) bool { return t.Name == name }); synErr == nil && i >= 0 {
			synErr = checkDetected(tpls[i], v)
		}
		if e := errors.Join(convErr, synErr); e != nil {
			err = errors.Join(err, e)
			return nil
		}
		if !slices.Contains(values, v) {
			values = append(values, v)
		}
		return []byte(v)
	})
	if err != nil {
		return nil, nil, err
	}
	if bytes.Contains(out, []byte(templateMarker)) {
		return nil, nil, errTemplate
	}
	return out, values, nil
}
