// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

// The payload types and the file names of an audit export (control-plane §11.6).
const (
	auditExportType     = "application/vnd.secruna.audit-export.v1+json"
	auditCheckpointType = "application/vnd.secruna.checkpoint.v1+json"
	auditManifestFile   = "manifest.dsse.json"
	maxAuditFiles       = 64
)

// The statuses of a verification (audit_ref.py, verify_export).
const (
	auditOK             = "ok"
	auditSelfConsistent = "self_consistent"
	auditFailed         = "failed"
)

// auditVerifyFlags are the flags of audit verify (control-plane §11.5, CLI row).
type auditVerifyFlags struct {
	anchor, keySet, format string
	trustEmbedded          bool
}

// auditInputError is a usage or input error (exit 2). Its texts are fixed and never carry the input.
type auditInputError string

func (e auditInputError) Error() string { return string(e) }

const errAuditFile = auditInputError("a file of the export cannot be read or is not a regular file")

// auditSummary is what a verification that walked the whole export reports.
type auditSummary struct {
	ErasedPayloads int    `json:"erased_payloads"`
	FirstSeq       int64  `json:"first_seq"`
	LastSeq        int64  `json:"last_seq"`
	FromTS         string `json:"from_ts,omitempty"`
	ToTS           string `json:"to_ts,omitempty"`
	HeadHash       string `json:"head_hash"`
	CheckpointSeq  int64  `json:"checkpoint_seq"`
	Anchor         string `json:"anchor"`
	KeyID          string `json:"key_id"`
	KeySet         string `json:"keyset"` // supplied, embedded_trusted or embedded
	KeySetSHA256   string `json:"keyset_sha256"`
	// ManifestKeySetSHA256 is the fingerprint of the key set in the manifest, when another one was supplied.
	ManifestKeySetSHA256 string `json:"manifest_keyset_sha256,omitempty"`
}

// auditResult is the outcome of audit verify: ok, self_consistent (signer not verified) or failed with the
// reason and, for a record, its line and seq.
type auditResult struct {
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	Detail      string `json:"detail,omitempty"`
	File        string `json:"file,omitempty"`
	Line        int    `json:"line,omitempty"`
	Seq         *int64 `json:"seq,omitempty"`
	ExpectedSeq *int64 `json:"expected_seq,omitempty"`
	Records     *int   `json:"records,omitempty"`  // walked records, for a result and a count mismatch
	Expected    *int   `json:"expected,omitempty"` // the manifest's record count, for a count mismatch
	*auditSummary
}

func auditFail(reason string) auditResult { return auditResult{Status: auditFailed, Reason: reason} }

// auditManifest is the part of secruna.audit-export/v1 that verification reads.
type auditManifest struct {
	Schema string `json:"schema"`
	OrgID  string `json:"org_id"`
	Range  struct {
		FromSeq int64  `json:"from_seq"`
		ToSeq   int64  `json:"to_seq"`
		FromTS  string `json:"from_ts"`
		ToTS    string `json:"to_ts"`
	} `json:"range"`
	FirstPrevHash string          `json:"first_prev_hash"`
	LastHash      string          `json:"last_hash"`
	RecordCount   int             `json:"record_count"`
	Files         []auditFile     `json:"files"`
	Checkpoint    json.RawMessage `json:"checkpoint"`
	KeySet        json.RawMessage `json:"keyset"`
	KeySetSHA256  *string         `json:"keyset_sha256"` // optional in the schema
}

type auditFile struct {
	Name      string `json:"name"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

// auditCheckpoint is the part of secruna.checkpoint/v1 that verification reads.
type auditCheckpoint struct {
	Schema    string `json:"schema"`
	OrgID     string `json:"org_id"`
	Seq       *int64 `json:"seq"`
	HeadHash  string `json:"head_hash"`
	CreatedAt string `json:"created_at"`
}

// newAudit returns the audit command with its verify subcommand.
func newAudit(stdout, stderr io.Writer, code *int) *cobra.Command {
	a := &cobra.Command{
		Use: "audit", Short: "Verify Control audit exports offline", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return errUsage },
	}

	var f auditVerifyFlags

	v := &cobra.Command{
		Use:   "verify <export dir or .jsonl> [--anchor FILE] [--keyset FILE | --trust-embedded-keys] [--format text|md|json]",
		Short: "Verify an audit export offline",
		Long: "Verifies an audit export offline: the manifest signature, each file's hash and size, the record chain (seq,\n" +
			"prev_hash, hash, payload digest; an absent payload is reported as erased), the count and last hash, the\n" +
			"embedded checkpoint and, with --anchor, a checkpoint you kept. The command makes no network call.\n" +
			"The fingerprint of the key set is printed, and also that of the key set in the export when it is another one.\n" +
			"Exit 0 only when the signer is verified against a key set you supplied with --keyset, or with\n" +
			"--trust-embedded-keys. With only the key set embedded in the export the result is \"self-consistent;\n" +
			"signer not verified\" and the exit code is 1; with --trust-embedded-keys a warning that the signer is not\n" +
			"verified goes to stderr. Exit 1 when verification fails (the first failing line and\n" +
			"seq are printed), 2 for a usage error or unreadable input. No colour is used.",
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) != 1 || !slices.Contains([]string{"text", "table", "md", "json"}, f.format) ||
				(f.keySet != "" && f.trustEmbedded) {
				return errUsage
			}

			res, err := auditVerify(args[0], f)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "secruna audit verify: %v\n", err)
				*code = ExitUsage

				return nil
			}

			out, err := renderAudit(res, f.format)
			if err != nil {
				*code = internalError(stderr, "the result cannot be rendered")
				return nil
			}

			_, _ = io.WriteString(stdout, out)

			// The embedded key set came with the export, so trusting it does not verify who signed it.
			if res.auditSummary != nil && res.KeySet == "embedded_trusted" {
				_, _ = io.WriteString(stderr, "secruna audit verify: warning: signer not verified; the key set embedded in "+
					"the export is trusted only because --trust-embedded-keys was given\n")
			}

			if res.Status != auditOK {
				*code = ExitVerifyFailed
			}

			return nil
		},
	}
	v.Flags().StringVar(&f.anchor, "anchor", "", "a checkpoint envelope you kept (anchor) to compare with the export")
	v.Flags().StringVar(&f.keySet, "keyset", "", "the audit key set to verify the signer with (secruna.keyset/v1)")
	v.Flags().BoolVar(&f.trustEmbedded, "trust-embedded-keys", false, "trust the key set embedded in the export")
	v.Flags().StringVar(&f.format, "format", "text", "output format: text, md or json")
	a.AddCommand(v)

	return a
}

// auditVerify runs the steps of control-plane §11.5 (CLI row) in the order of audit_ref.py, verify_export.
// An error is a usage or input error; every verification outcome is a result.
func auditVerify(target string, f auditVerifyFlags) (auditResult, error) {
	dir, jsonlArg, err := auditTarget(target)
	if err != nil {
		return auditResult{}, err
	}

	rawManifest, err := readExportFile(dir, auditManifestFile, sign.MaxEnvelopeBytes)
	if err != nil {
		return auditResult{}, auditInputError("the export has no " + auditManifestFile + " that is a readable regular file")
	}

	trust, keySetText, keySetSource := (*sign.KeySet)(nil), []byte(nil), "supplied"

	if f.keySet != "" {
		if keySetText, err = readBounded(f.keySet, sign.MaxKeySetBytes); err == nil {
			trust, err = sign.LoadKeySet(keySetText)
		}

		if err != nil {
			return auditResult{}, auditInputError("the --keyset file is not a readable key set")
		}
	}

	var rawAnchor []byte
	if f.anchor != "" {
		if rawAnchor, err = readBounded(f.anchor, sign.MaxEnvelopeBytes); err != nil {
			return auditResult{}, auditInputError("the --anchor file cannot be read")
		}
	}

	if trust == nil {
		keySetSource = "embedded"
		if f.trustEmbedded {
			keySetSource = "embedded_trusted"
		}

		if trust, keySetText, err = embeddedKeySet(rawManifest); err != nil {
			return auditResult{Status: auditFailed, Reason: "manifest_signature", Detail: "schema_invalid"}, nil
		}
	}

	// (1) the manifest signature.
	payload, keyID, err := acceptAs(rawManifest, auditExportType, trust)
	if err != nil {
		return auditResult{Status: auditFailed, Reason: "manifest_signature", Detail: auditDetail(err)}, nil
	}

	var m auditManifest
	if schema.Validate("audit-export-v1", payload) != nil || json.Unmarshal(payload, &m) != nil || !m.valid() {
		return auditFail("manifest_schema"), nil
	}

	jsonl := m.jsonl().Name
	if jsonlArg != "" && jsonlArg != jsonl {
		return auditResult{}, auditInputError("the file is not the JSON Lines file that the manifest in its directory lists")
	}

	// The manifest's own statement about the key set it carries.
	manifestKeySet, err := fingerprint(m.KeySet)

	switch {
	case err != nil:
		return auditFail("keyset_fingerprint"), nil
	case m.KeySetSHA256 != nil && *m.KeySetSHA256 != manifestKeySet:
		return auditFail("keyset_sha256_mismatch"), nil
	}

	// (2) each file's hash and size.
	for _, file := range m.Files {
		ok, err := fileMatches(dir, file)
		if err != nil {
			return auditResult{}, errAuditFile
		}

		if !ok {
			return auditResult{Status: auditFailed, Reason: "file_hash_mismatch", File: file.Name}, nil
		}
	}

	// The anchor is opened before the walk, so that the walk can keep the hash at its seq; its outcome is
	// reported in the script's order, after the checkpoint.
	var anchor *auditCheckpoint

	anchorErr := error(nil)
	if rawAnchor != nil {
		anchor, anchorErr = openCheckpoint(rawAnchor, trust)
	}

	anchorSeq := int64(-1)
	if anchor != nil {
		anchorSeq = *anchor.Seq
	}

	// (3) the records, and (4) the count and last hash.
	walked, anchorHash, failure, err := walkRecords(dir, m, anchorSeq)

	switch {
	case err != nil:
		return auditResult{}, err
	case failure != nil:
		return *failure, nil
	case walked.Records != m.RecordCount || walked.Head.Seq != m.Range.ToSeq || walked.Head.Hash != m.LastHash:
		return truncated(walked.Records, m, jsonl), nil
	}

	// (5) the embedded checkpoint covers the export.
	cp, err := openCheckpoint(m.Checkpoint, trust)

	switch {
	case err != nil:
		return auditResult{Status: auditFailed, Reason: "checkpoint_signature", Detail: auditDetail(err)}, nil
	case cp.OrgID != m.OrgID || *cp.Seq < m.Range.ToSeq:
		return auditFail("checkpoint_does_not_cover_export"), nil
	case *cp.Seq == m.Range.ToSeq && cp.HeadHash != m.LastHash:
		return auditFail("checkpoint_head_mismatch"), nil
	}

	sum := &auditSummary{
		ErasedPayloads: walked.Erased, FirstSeq: m.Range.FromSeq, LastSeq: walked.Head.Seq, HeadHash: walked.Head.Hash,
		CheckpointSeq: *cp.Seq, Anchor: "not supplied", KeyID: keyID, KeySet: keySetSource,
	}

	if isAuditTime(m.Range.FromTS) && isAuditTime(m.Range.ToTS) {
		sum.FromTS, sum.ToTS = m.Range.FromTS, m.Range.ToTS
	}

	// (6) the anchor.
	if rawAnchor != nil {
		if res, ok := compareAnchor(anchor, anchorErr, anchorHash, m, sum); !ok {
			return res, nil
		}
	}

	if sum.KeySetSHA256, err = fingerprint(keySetText); err != nil {
		return auditFail("keyset_fingerprint"), nil
	}

	if sum.KeySetSHA256 != manifestKeySet {
		sum.ManifestKeySetSHA256 = manifestKeySet
	}

	status := auditOK
	if keySetSource == "embedded" {
		status = auditSelfConsistent
	}

	return auditResult{Status: status, Records: &walked.Records, auditSummary: sum}, nil
}

// truncated reports a file whose walked records depart from the manifest's count, last seq or last hash, with
// both counts (audit_ref.py) and the position: the first line after the shorter of the two (a missing record,
// with the seq it should have, or an extra record, with its seq), or the last line when the counts agree.
func truncated(walked int, m auditManifest, jsonl string) auditResult {
	res := auditFail("truncated_or_extended")
	res.File, res.Records, res.Expected = jsonl, &walked, &m.RecordCount

	res.Line = min(walked, m.RecordCount) + 1
	if walked == m.RecordCount {
		res.Line = walked
	}

	seq := m.Range.FromSeq + int64(res.Line) - 1

	switch {
	case res.Line == 0: // no record in the file and none in the manifest
	case walked < m.RecordCount:
		res.ExpectedSeq = &seq
	default:
		res.Seq = &seq
	}

	return res
}

// compareAnchor checks the anchor against the walked export (audit_ref.py). It returns the failure and false, or
// sets the anchor text of the summary and returns true.
func compareAnchor(anchor *auditCheckpoint, anchorErr error, anchorHash string, m auditManifest, sum *auditSummary) (auditResult, bool) {
	switch {
	case anchorErr != nil:
		return auditResult{Status: auditFailed, Reason: "anchor_signature", Detail: auditDetail(anchorErr)}, false
	case anchor.OrgID != m.OrgID:
		return auditFail("anchor_other_organisation"), false
	}

	seq := *anchor.Seq
	mismatch := auditResult{Status: auditFailed, Reason: "anchor_mismatch", Seq: &seq}

	matches := "matches the head recorded at seq " + strconv.FormatInt(seq, 10)
	if isAuditTime(anchor.CreatedAt) {
		matches += " on " + anchor.CreatedAt
	}

	switch {
	case seq >= m.Range.FromSeq && seq <= m.Range.ToSeq:
		if anchorHash != anchor.HeadHash {
			return mismatch, false
		}

		sum.Anchor = matches
	case seq == m.Range.FromSeq-1:
		if anchor.HeadHash != m.FirstPrevHash {
			return mismatch, false
		}

		sum.Anchor = matches + " (the record before the export)"
	default:
		sum.Anchor = "outside the exported range (not comparable)"
	}

	return auditResult{}, true
}

// auditTarget returns the export directory and, when the argument is a file, its base name.
func auditTarget(target string) (dir, file string, err error) {
	info, err := os.Stat(target)

	switch {
	case err != nil:
		return "", "", auditInputError("the export cannot be read")
	case info.IsDir():
		return target, "", nil
	case info.Mode().IsRegular():
		return filepath.Dir(target), filepath.Base(target), nil
	}

	return "", "", auditInputError("the export is neither a directory nor a regular file")
}

// readBounded reads a file of at most limit bytes.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the path is the user's own argument
	if err != nil {
		return nil, fmt.Errorf("cli: open: %w", err)
	}
	defer func() { _ = f.Close() }()

	return readAtMost(f, limit)
}

// readExportFile reads the file name of an export or pack directory, of at most limit bytes, with openExportFile.
func readExportFile(dir, name string, limit int64) ([]byte, error) {
	f, err := openExportFile(dir, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	return readAtMost(f, limit)
}

// openExportFile opens the file name of an export or pack directory, which must be a regular file: a link is not
// followed. The opened file must be the one that lstat names.
func openExportFile(dir, name string) (*os.File, error) {
	path := filepath.Join(dir, name)

	before, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("cli: open: %w", err)
	}

	if !before.Mode().IsRegular() {
		return nil, errAuditFile
	}

	f, err := os.Open(path) //nolint:gosec // G304: a plain file name in the directory that the user names
	if err != nil {
		return nil, fmt.Errorf("cli: open: %w", err)
	}

	if after, err := f.Stat(); err != nil || !os.SameFile(before, after) {
		_ = f.Close()
		return nil, errAuditFile
	}

	return f, nil
}

func readAtMost(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("cli: read: %w", err)
	}

	if int64(len(data)) > limit {
		return nil, errors.New("cli: file too large")
	}

	return data, nil
}

// embeddedKeySet returns the key set that the unverified manifest carries, and its text.
func embeddedKeySet(rawManifest []byte) (*sign.KeySet, []byte, error) {
	var env struct {
		Payload string `json:"payload"`
	}

	if err := json.Unmarshal(rawManifest, &env); err != nil {
		return nil, nil, fmt.Errorf("cli: manifest: %w", err)
	}

	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("cli: manifest: %w", err)
	}

	var doc struct {
		KeySet json.RawMessage `json:"keyset"`
	}

	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, nil, fmt.Errorf("cli: manifest: %w", err)
	}

	ks, err := sign.LoadKeySet(doc.KeySet)
	if err != nil {
		return nil, nil, fmt.Errorf("cli: embedded key set: %w", err)
	}

	return ks, doc.KeySet, nil
}

// acceptAs returns the payload and key id of an envelope of the payload type that sign.Accept accepts under ks.
func acceptAs(raw []byte, payloadType string, ks *sign.KeySet) ([]byte, string, error) {
	env, err := sign.ParseEnvelope(raw)
	if err != nil {
		return nil, "", fmt.Errorf("cli: envelope: %w", err)
	}

	if env.PayloadType() != payloadType {
		return nil, "", sign.ErrPayloadType
	}

	payload, keyID, err := sign.Accept(env, ks)
	if err != nil {
		return nil, "", fmt.Errorf("cli: envelope: %w", err)
	}

	return payload, keyID, nil
}

// openCheckpoint accepts a checkpoint envelope and returns the checkpoint, which must name an org and a seq.
func openCheckpoint(raw []byte, ks *sign.KeySet) (*auditCheckpoint, error) {
	payload, _, err := acceptAs(raw, auditCheckpointType, ks)
	if err != nil {
		return nil, err
	}

	var cp auditCheckpoint
	if json.Unmarshal(payload, &cp) != nil || cp.Schema != "secruna.checkpoint/v1" || cp.OrgID == "" || cp.Seq == nil ||
		*cp.Seq < 0 || !isAuditHash(cp.HeadHash) {
		return nil, sign.ErrMalformed
	}

	return &cp, nil
}

// auditDetail names why an envelope was refused: test_key_refused, or the rejection value of sign.Rejection.
func auditDetail(err error) string {
	if errors.Is(err, sign.ErrTestKey) {
		return "test_key_refused"
	}

	return sign.Rejection(err)
}

// valid checks the members that verification relies on, also where the schema audit-export-v1 leaves them open:
// the number of files, their names and the order of the range.
func (m *auditManifest) valid() bool {
	if m.Schema != "secruna.audit-export/v1" || m.OrgID == "" || m.Range.FromSeq < 1 || m.Range.ToSeq < m.Range.FromSeq ||
		!isAuditHash(m.FirstPrevHash) || !isAuditHash(m.LastHash) || m.RecordCount < 0 || len(m.Checkpoint) == 0 ||
		len(m.Files) == 0 || len(m.Files) > maxAuditFiles || m.jsonl().Name == "" {
		return false
	}

	seen := map[string]bool{}

	for _, f := range m.Files {
		if !isAuditFileName(f.Name) || seen[f.Name] || !isAuditHash(f.SHA256) || f.SizeBytes < 0 {
			return false
		}

		seen[f.Name] = true
	}

	return true
}

// jsonl returns the first JSON Lines file of the manifest, or the zero value.
func (m *auditManifest) jsonl() auditFile {
	for _, f := range m.Files {
		if strings.HasSuffix(f.Name, ".jsonl") {
			return f
		}
	}

	return auditFile{}
}

// isAuditFileName accepts a plain file name in the export directory: letters, digits, '.', '_' and '-', not
// starting with '.', at most 128 bytes. A path or a name with other characters is refused.
func isAuditFileName(name string) bool {
	if name == "" || len(name) > 128 || name[0] == '.' {
		return false
	}

	return strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == ""
}

// isAuditTime accepts the characters of an RFC 3339 time of at most 35 bytes, so that a time from the export
// is printed only when it cannot carry a line break, an escape sequence or Markdown.
func isAuditTime(s string) bool {
	return s != "" && len(s) <= 35 && strings.Trim(s, "0123456789TZ:.+-") == ""
}

func isAuditHash(s string) bool {
	h, ok := strings.CutPrefix(s, "sha256:")
	return ok && len(h) == 64 && strings.Trim(h, "0123456789abcdef") == ""
}

// fileMatches reports whether the file of dir has the manifest's size and hash. An absent file does not match; any
// other read error, and a file that is not a regular file, is returned.
func fileMatches(dir string, want auditFile) (bool, error) {
	f, err := openExportFile(dir, want.Name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()

	n, err := io.Copy(h, io.LimitReader(f, want.SizeBytes+1))
	if err != nil {
		return false, fmt.Errorf("cli: read: %w", err)
	}

	return n == want.SizeBytes && "sha256:"+hex.EncodeToString(h.Sum(nil)) == want.SHA256, nil
}

// walkRecords verifies the JSON Lines file of the manifest with verifyRecords. It hashes the bytes it walks: when
// the file changed after fileMatches read it, the result is file_hash_mismatch whatever the walk found, so that
// every other result is about the file that the manifest lists.
func walkRecords(dir string, m auditManifest, anchorSeq int64) (chain.Result, string, *auditResult, error) {
	want := m.jsonl()

	f, err := openExportFile(dir, want.Name)
	if err != nil {
		return chain.Result{}, "", nil, errAuditFile
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	r := io.TeeReader(io.LimitReader(f, want.SizeBytes+1), h)

	res, anchorHash, failure, err := verifyRecords(r, m, anchorSeq)
	if err != nil {
		return chain.Result{}, "", nil, err
	}

	// A failure stops the walk before the end of the file.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return chain.Result{}, "", nil, errAuditFile
	}

	if "sha256:"+hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
		changed := auditFail("file_hash_mismatch")
		failure = &changed
	}

	if failure != nil {
		failure.File = want.Name
		return chain.Result{}, "", failure, nil
	}

	return res, anchorHash, nil, nil
}

// verifyRecords verifies JSON Lines records with pkg/chain from the manifest's first_prev_hash and from_seq. It
// returns the result and the hash of the record at anchorSeq, or the failure with the line, the record's own
// seq and, for a gap or a reorder, the expected seq.
func verifyRecords(r io.Reader, m auditManifest, anchorSeq int64) (chain.Result, string, *auditResult, error) {
	v, err := chain.NewVerifier(chain.AuditLog(), chain.Link{Seq: m.Range.FromSeq - 1, Hash: m.FirstPrevHash})
	if err != nil {
		res := auditFail("manifest_schema")
		return chain.Result{}, "", &res, nil
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), chain.MaxRecordBytes+1)

	anchorHash, line := "", 0

	for sc.Scan() {
		line++

		rec, err := v.Verify(sc.Bytes())
		if err != nil {
			failure := &chain.Failure{Reason: chain.ReasonParseError} // fail closed on an error of another kind
			_ = errors.As(err, &failure)

			return chain.Result{}, "", recordFailure(line, sc.Bytes(), failure), nil
		}

		if !recordSourceValid(sc.Bytes()) {
			return chain.Result{}, "", recordFailure(line, sc.Bytes(), &chain.Failure{Reason: chain.ReasonParseError}), nil
		}

		if rec.Seq == anchorSeq {
			anchorHash = rec.Hash
		}
	}

	switch err := sc.Err(); {
	case errors.Is(err, bufio.ErrTooLong):
		res := auditResult{Status: auditFailed, Reason: "not_json", Line: line + 1}
		return chain.Result{}, "", &res, nil
	case err != nil:
		return chain.Result{}, "", nil, errAuditFile
	}

	res, err := v.Finish()
	if err != nil && !errors.Is(err, chain.ErrNoRecords) {
		return chain.Result{}, "", nil, fmt.Errorf("cli: chain: %w", err)
	}

	return res, anchorHash, nil, nil
}

// recordSourceValid reports whether a record states its source as the audit-v1 schema requires: "server" or
// "device", and "device" for every guard.* type (SEC-99). An absent or unknown source fails closed.
func recordSourceValid(raw []byte) bool {
	var rec struct {
		Type   string `json:"type"`
		Source any    `json:"source"`
	}

	if json.Unmarshal(raw, &rec) != nil {
		return false
	}

	switch rec.Source {
	case "device":
		return true
	case "server":
		return !strings.HasPrefix(rec.Type, "guard.")
	default:
		return false
	}
}

// recordFailure maps a chain failure to the reasons of audit_ref.py, with the record's own seq.
func recordFailure(line int, raw []byte, f *chain.Failure) *auditResult {
	res := &auditResult{Status: auditFailed, Line: line}

	var rec struct {
		Seq *int64 `json:"seq"`
	}

	if json.Unmarshal(raw, &rec) == nil {
		res.Seq = rec.Seq
	}

	switch f.Reason {
	case chain.ReasonSeqGap, chain.ReasonSeqRepeat:
		expected := f.Seq
		res.Reason, res.ExpectedSeq = "seq_gap_or_reorder", &expected
	case chain.ReasonPrevHashMismatch, chain.ReasonHashMismatch, chain.ReasonPayloadMismatch:
		res.Reason = string(f.Reason)
	case chain.ReasonParseError:
		res.Reason = "record_malformed"
		if !json.Valid(raw) {
			res.Reason, res.Seq = "not_json", nil
		}
	default: // a reason that pkg/chain adds later still fails
		res.Reason = "record_malformed"
	}

	return res
}

// fingerprint is the sha256 of the JCS of a key set (keyset_sha256, SEC-98).
func fingerprint(keySetText []byte) (string, error) {
	c, err := canon.Transform(keySetText)
	if err != nil {
		return "", fmt.Errorf("cli: key set: %w", err)
	}

	sum := sha256.Sum256(c)

	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// renderAudit renders the result as text (the default; table is a synonym), Markdown or JSON (ux §2.9,
// NFR-0.13). No format uses colour, so NO_COLOR holds in every case.
func renderAudit(r auditResult, format string) (string, error) {
	if format == "json" {
		b, err := json.Marshal(r)
		if err != nil {
			return "", fmt.Errorf("cli: audit result: %w", err)
		}

		return string(b) + "\n", nil
	}

	headline, rows := r.rows()

	var b strings.Builder

	if format == "md" {
		b.WriteString("# secruna audit verify\n\n**" + headline + "**\n\n| Item | Value |\n|---|---|\n")

		for _, row := range rows {
			b.WriteString("| " + row[0] + " | " + strings.ReplaceAll(row[1], "|", `\|`) + " |\n")
		}

		return b.String(), nil
	}

	b.WriteString(headline + "\n")

	for _, row := range rows {
		_, _ = fmt.Fprintf(&b, "%-10s %s\n", row[0], row[1])
	}

	return b.String(), nil
}

// rows returns the headline and the label-value rows of the result.
func (r auditResult) rows() (string, [][2]string) {
	rows := [][2]string{{"status", r.Status}}

	if r.auditSummary == nil {
		add := func(label, value string) {
			if value != "" {
				rows = append(rows, [2]string{label, value})
			}
		}
		add("reason", r.Reason)
		add("detail", r.Detail)
		add("file", r.File)

		if r.Line > 0 {
			add("line", strconv.Itoa(r.Line))
		}

		if r.Seq != nil {
			add("seq", strconv.FormatInt(*r.Seq, 10))
		}

		if r.ExpectedSeq != nil {
			add("expected", "seq "+strconv.FormatInt(*r.ExpectedSeq, 10))
		}

		if r.Records != nil && r.Expected != nil {
			add("records", fmt.Sprintf("%d in the file, %d in the manifest", *r.Records, *r.Expected))
		}

		return "verification failed", rows
	}

	s := r.auditSummary
	signature := "valid (key " + s.KeyID + ", key set from --keyset)"

	switch s.KeySet {
	case "embedded_trusted":
		signature = "valid (key " + s.KeyID + ", embedded key set trusted with --trust-embedded-keys)"
	case "embedded":
		signature = "valid only under the key set embedded in the export (key " + s.KeyID + "); signer not verified"
	}

	records := fmt.Sprintf("%d (erased payloads %d), seq %d to %d", *r.Records, s.ErasedPayloads, s.FirstSeq, s.LastSeq)
	if s.FromTS != "" {
		records += ", period " + s.FromTS + " to " + s.ToTS
	}

	rows = append(rows,
		[2]string{"records", records},
		[2]string{"head", s.HeadHash},
		[2]string{"checkpoint", fmt.Sprintf("seq %d covers the export", s.CheckpointSeq)},
		[2]string{"anchor", s.Anchor},
		[2]string{"signature", signature},
		[2]string{"key set", s.KeySetSHA256},
	)

	if s.ManifestKeySetSHA256 != "" {
		rows = append(rows, [2]string{"in export", s.ManifestKeySetSHA256 + " (another key set)"})
	}

	if r.Status == auditOK {
		return "chain intact", rows
	}

	return "self-consistent; signer not verified", rows
}
