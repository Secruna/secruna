// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

const (
	// evidenceManifestType is the payload type of a signed evidence pack manifest.
	evidenceManifestType = "application/vnd.secruna.evidence-manifest.v1+json"
	// evidenceKeySetURL is the documented key-set location that --fetch-keyset reads: the hosted service.
	evidenceKeySetURL = hostedControl + controlclient.KeySetPath
	// evidenceUnverifiable is the status of a pack that verifies while its anchor is for another position.
	evidenceUnverifiable = "unverifiable"
	// evidenceNoAnchor is the anchor result of a run without --anchor.
	evidenceNoAnchor = "not supplied"
	// maxEvidenceBytes limits the sum of the sizes that a manifest declares, and so the time spent on hashing.
	maxEvidenceBytes = 1 << 30
)

// evidenceVerifyFlags are the flags of evidence verify.
type evidenceVerifyFlags struct {
	anchor, keySet, format     string
	fetchKeySet, trustEmbedded bool
}

// evidenceManifest is the part of secruna.evidence-manifest/v1 that verification reads.
type evidenceManifest struct {
	OrgID string `json:"org_id"`
	State string `json:"state"`
	Chain struct {
		HeadSeq    int64           `json:"head_seq"`
		HeadHash   string          `json:"head_hash"`
		Checkpoint json.RawMessage `json:"checkpoint"`
	} `json:"chain"`
	Files []auditFile `json:"files"`
}

// evidenceSummary is what a verification that reached the end reports: it is set only when the manifest signature,
// the manifest schema, every file and the embedded checkpoint verified.
type evidenceSummary struct {
	Files         []string `json:"files"`
	Unlisted      []string `json:"unlisted,omitempty"` // at most maxAuditFiles entries that the manifest does not list
	UnlistedCount int      `json:"unlisted_count,omitempty"`
	State         string   `json:"state"`
	HeadSeq       int64    `json:"head_seq"`
	HeadHash      string   `json:"head_hash"`
	Anchor        string   `json:"anchor"`
	KeyID         string   `json:"key_id"`
	KeySet        string   `json:"keyset"` // supplied, fetched, embedded_trusted or embedded
	KeySetSHA256  string   `json:"keyset_sha256"`
}

// evidenceResult is the outcome of evidence verify: ok, unverifiable, self_consistent (signer not verified) or
// failed with the step, the reason and, for a file, the file.
type evidenceResult struct {
	Status string `json:"status"`
	Step   string `json:"step,omitempty"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
	File   string `json:"file,omitempty"`
	*evidenceSummary
}

func evidenceFail(step, reason, detail string) evidenceResult {
	return evidenceResult{Status: auditFailed, Step: step, Reason: reason, Detail: detail}
}

// newEvidence returns the evidence command with its verify subcommand.
func newEvidence(ctx context.Context, stdout, stderr io.Writer, code *int) *cobra.Command {
	e := &cobra.Command{
		Use: "evidence", Short: "Verify evidence packs offline", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return errUsage },
	}

	var f evidenceVerifyFlags

	v := &cobra.Command{
		Use:   "verify PACK_DIR [--anchor FILE] [--keyset FILE | --fetch-keyset] [--trust-embedded-keys] [--format text|md|json]",
		Short: "Verify an evidence pack offline",
		Long: "Verifies an evidence pack: the signature of manifest.dsse.json, the manifest against its schema, the\n" +
			"SHA-256 and size of every file the manifest lists, the embedded checkpoint against the manifest's chain\n" +
			"head and, with --anchor, a checkpoint you kept, whose signature is checked with the same key set as the\n" +
			"pack. The command needs no account. It makes no network call, except with --fetch-keyset: then it\n" +
			"downloads the key set once from\n" + evidenceKeySetURL + "\n" +
			"(for a self-hosted installation, download the key set from your own host and pass it with --keyset).\n" +
			"Exit 0 only when the signer is verified against a key set you supplied with --keyset or fetched with\n" +
			"--fetch-keyset, or with --trust-embedded-keys, which the output states. With only the key set embedded in\n" +
			"the pack the result is \"self-consistent; signer not verified\" and the exit code is 1. Exit 1 when\n" +
			"verification fails (the failing step and file are printed), 2 for a usage error or unreadable input, 3 when\n" +
			"the pack verifies but the anchor is for another position and cannot be compared\n" +
			"(the result then has the status \"unverifiable\"). An internal error also exits 3, but prints no result: a\n" +
			"script that accepts 3 must check for that status. A file in the pack directory that the manifest does not\n" +
			"list is not verified: it is reported as \"unlisted\" and does not change the exit code. A manifest whose files\n" +
			"add up to more than 1 GiB is refused. No colour is used.",
		RunE: func(_ *cobra.Command, args []string) error {
			if exclusive := btoi(f.keySet != "") + btoi(f.fetchKeySet) + btoi(f.trustEmbedded); len(args) != 1 || exclusive > 1 ||
				!slices.Contains([]string{"text", "table", "md", "json"}, f.format) {
				return errUsage
			}

			res, err := evidenceVerify(ctx, args[0], f)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "secruna evidence verify: %v\n", err)
				*code = ExitUsage

				return nil
			}

			out, err := res.render(f.format)
			if err != nil {
				*code = internalError(stderr, "the result cannot be rendered")
				return nil
			}

			_, _ = io.WriteString(stdout, out)

			// The embedded key set came with the pack, so trusting it does not verify who signed it.
			if res.evidenceSummary != nil && res.KeySet == "embedded_trusted" {
				_, _ = io.WriteString(stderr, "secruna evidence verify: warning: signer not verified; the key set embedded in "+
					"the pack is trusted only because --trust-embedded-keys was given\n")
			}

			switch res.Status {
			case auditOK:
			case evidenceUnverifiable:
				*code = ExitInternal // exit code 3: the anchor could not be compared
			default: // failed, self-consistent and every status added later
				*code = ExitVerifyFailed
			}

			return nil
		},
	}
	v.Flags().StringVar(&f.anchor, "anchor", "", "a checkpoint envelope you kept (anchor) to compare with the pack")
	v.Flags().StringVar(&f.keySet, "keyset", "", "the audit key set to verify the signer with (secruna.keyset/v1)")
	v.Flags().BoolVar(&f.fetchKeySet, "fetch-keyset", false, "download the key set from "+evidenceKeySetURL)
	v.Flags().BoolVar(&f.trustEmbedded, "trust-embedded-keys", false, "trust the key set embedded in the pack")
	v.Flags().StringVar(&f.format, "format", "text", "output format: text, md or json")
	e.AddCommand(v)

	return e
}

func btoi(b bool) int {
	if b {
		return 1
	}

	return 0
}

// evidenceVerify runs the five steps of the offline verification of an evidence pack. An error is a usage or
// input error; every verification outcome is a result. Nothing of the manifest is used before its signature
// verifies, and nothing of it is reported before its schema validates.
func evidenceVerify(ctx context.Context, dir string, f evidenceVerifyFlags) (evidenceResult, error) {
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return evidenceResult{}, auditInputError("the pack directory cannot be read")
	}

	rawManifest, err := readExportFile(dir, auditManifestFile, sign.MaxEnvelopeBytes)
	if err != nil {
		return evidenceResult{}, auditInputError("the pack has no " + auditManifestFile + " that is a readable regular file")
	}

	var rawAnchor []byte
	if f.anchor != "" {
		if rawAnchor, err = readBounded(f.anchor, sign.MaxEnvelopeBytes); err != nil {
			return evidenceResult{}, auditInputError("the --anchor file cannot be read")
		}
	}

	trust, keySetText, source, err := evidenceKeySet(ctx, rawManifest, f)
	if err != nil {
		return evidenceResult{}, err
	}

	if trust == nil {
		return evidenceFail("manifest signature", "manifest_signature", "schema_invalid"), nil
	}

	// (1) the manifest signature.
	payload, keyID, err := acceptAs(rawManifest, evidenceManifestType, trust)
	if err != nil {
		return evidenceFail("manifest signature", "manifest_signature", auditDetail(err)), nil
	}

	// (2) the manifest schema, and file names that stay in the pack directory.
	var m evidenceManifest
	if schema.Validate("evidence-manifest-v1", payload) != nil || json.Unmarshal(payload, &m) != nil || !m.filesValid() {
		return evidenceFail("manifest schema", "manifest_schema", ""), nil
	}

	if !m.sizeAllowed() {
		return evidenceFail("manifest schema", "manifest_schema", "declared_size_over_limit"), nil
	}

	// (3) each file's hash and size.
	sum := &evidenceSummary{State: m.State, HeadSeq: m.Chain.HeadSeq, HeadHash: m.Chain.HeadHash, KeyID: keyID, KeySet: source}
	res := evidenceResult{Status: auditOK, evidenceSummary: sum}

	for _, file := range m.Files {
		ok, err := fileMatches(dir, file)
		if err != nil {
			return evidenceResult{}, auditInputError("a file of the pack cannot be read or is not a regular file")
		}

		if !ok {
			fail := evidenceFail("files", "file_hash_mismatch", "")
			fail.File = file.Name

			return fail, nil
		}

		sum.Files = append(sum.Files, file.Name)
	}

	if err := sum.addUnlisted(dir, f); err != nil {
		return evidenceResult{}, err
	}

	// (4) the embedded checkpoint is signed and is the manifest's chain head. openCheckpoint refuses a checkpoint
	// without seq, so Seq is never nil here or in step 5.
	cp, err := openCheckpoint(m.Chain.Checkpoint, trust)

	switch {
	case err != nil:
		return evidenceFail("checkpoint", "checkpoint_signature", auditDetail(err)), nil
	case cp.OrgID != m.OrgID || *cp.Seq != m.Chain.HeadSeq || cp.HeadHash != m.Chain.HeadHash:
		return evidenceFail("checkpoint", "checkpoint_mismatch", ""), nil
	}

	// (5) the anchor.
	sum.Anchor = evidenceNoAnchor

	if f.anchor != "" {
		anchor, err := openCheckpoint(rawAnchor, trust)

		switch {
		case err != nil:
			return evidenceFail("anchor", "anchor_signature", auditDetail(err)), nil
		case anchor.OrgID != m.OrgID:
			return evidenceFail("anchor", "anchor_other_organisation", ""), nil
		case *anchor.Seq != *cp.Seq:
			res.Status = evidenceUnverifiable
			sum.Anchor = fmt.Sprintf("anchor is for another position (anchor seq %d, pack seq %d)", *anchor.Seq, *cp.Seq)
		case anchor.HeadHash != cp.HeadHash:
			return evidenceFail("anchor", "anchor_mismatch", ""), nil
		default:
			sum.Anchor = "anchor matches"
		}
	}

	if sum.KeySetSHA256, err = fingerprint(keySetText); err != nil {
		return evidenceFail("key set", "keyset_fingerprint", ""), nil
	}

	// The embedded key set alone never verifies the signer, whatever else holds.
	if source == "embedded" {
		res.Status = auditSelfConsistent
	}

	return res, nil
}

// evidenceKeySet returns the key set that decides, its text and its source: supplied (--keyset), fetched
// (--fetch-keyset), or the one embedded in the unverified manifest (embedded, or embedded_trusted with
// --trust-embedded-keys). A nil key set without an error means that the manifest carries no usable key set.
func evidenceKeySet(ctx context.Context, rawManifest []byte, f evidenceVerifyFlags) (*sign.KeySet, []byte, string, error) {
	switch {
	case f.keySet != "":
		text, err := readBounded(f.keySet, sign.MaxKeySetBytes)
		if err != nil {
			return nil, nil, "", auditInputError("the --keyset file is not a readable key set")
		}

		ks, err := sign.LoadKeySet(text)
		if err != nil {
			return nil, nil, "", auditInputError("the --keyset file is not a readable key set")
		}

		return ks, text, "supplied", nil
	case f.fetchKeySet:
		// The one network use of the command: one request, no redirect, bounded in size and time.
		text, err := controlclient.FetchKeySet(ctx, nil, hostedControl)
		if err != nil {
			return nil, nil, "", auditInputError("the key set cannot be fetched from " + evidenceKeySetURL)
		}

		ks, err := sign.LoadKeySet(text)
		if err != nil {
			return nil, nil, "", auditInputError("the answer of " + evidenceKeySetURL + " is not a key set")
		}

		return ks, text, "fetched", nil
	}

	source := "embedded"
	if f.trustEmbedded {
		source = "embedded_trusted"
	}

	// A manifest without a usable key set is not an input error: the caller reports manifest_signature.
	ks, text, _ := embeddedKeySet(rawManifest)

	return ks, text, source, nil
}

// filesValid checks what the schema leaves open: at most maxAuditFiles files, each a plain file name in the pack
// directory (no path), none twice.
func (m *evidenceManifest) filesValid() bool {
	if len(m.Files) == 0 || len(m.Files) > maxAuditFiles {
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

// sizeAllowed reports whether the declared sizes add up to at most maxEvidenceBytes. filesValid has refused a
// negative size.
func (m *evidenceManifest) sizeAllowed() bool {
	left := int64(maxEvidenceBytes)

	for _, f := range m.Files {
		if f.SizeBytes > left {
			return false
		}

		left -= f.SizeBytes
	}

	return true
}

// addUnlisted records the entries of the pack directory that nothing verified: all but the manifest, the files it
// lists and the --anchor and --keyset files. They do not fail the pack, but a reader must not take them for a part
// of it.
func (s *evidenceSummary) addUnlisted(dir string, f evidenceVerifyFlags) error {
	entries, err := os.ReadDir(dir) // sorted by name
	if err != nil {
		return auditInputError("the pack directory cannot be read")
	}

	var named []os.FileInfo

	for _, path := range []string{f.anchor, f.keySet} {
		if info, err := os.Stat(path); path != "" && err == nil {
			named = append(named, info)
		}
	}

	for _, e := range entries {
		if e.Name() == auditManifestFile || slices.Contains(s.Files, e.Name()) {
			continue
		}

		info, err := os.Stat(filepath.Join(dir, e.Name()))
		if err == nil && slices.ContainsFunc(named, func(n os.FileInfo) bool { return os.SameFile(n, info) }) {
			continue
		}

		s.UnlistedCount++

		if len(s.Unlisted) < maxAuditFiles {
			s.Unlisted = append(s.Unlisted, printableEntry(e))
		}
	}

	return nil
}

// printableEntry returns the name of a directory entry, which nobody signed, for the output: every character that
// a listed file name cannot have is a "?", so that a name carries no markup and no control character. A directory
// ends in "/".
func printableEntry(e os.DirEntry) string {
	name := strings.Map(func(r rune) rune {
		if r != '.' && !isAuditFileName(string(r)) {
			return '?'
		}

		return r
	}, e.Name())

	if e.IsDir() {
		name += "/"
	}

	return name
}

// render returns the result as text (the default; table is a synonym), Markdown or JSON. No format uses colour.
func (r evidenceResult) render(format string) (string, error) {
	if format == "json" {
		b, err := json.Marshal(r)
		if err != nil {
			return "", fmt.Errorf("cli: evidence result: %w", err)
		}

		return string(b) + "\n", nil
	}

	headline, rows := r.rows()

	var b strings.Builder

	if format == "md" {
		b.WriteString("# secruna evidence verify\n\n**" + headline + "**\n\n| Item | Value |\n|---|---|\n")
	} else {
		b.WriteString(headline + "\n")
	}

	for _, row := range rows {
		switch {
		case row[1] == "":
		case format == "md":
			b.WriteString("| " + row[0] + " | " + strings.ReplaceAll(row[1], "|", `\|`) + " |\n")
		default:
			_, _ = fmt.Fprintf(&b, "%-10s %s\n", row[0], row[1])
		}
	}

	return b.String(), nil
}

// rows returns the headline and the label-value rows; a row without a value is not printed. A failure has the
// failing step, the reason and, for a file, the file; every other result has the files, the entries that the
// manifest does not list, the state, the chain head, the anchor result, how the signer was checked and the key-set
// fingerprint.
func (r evidenceResult) rows() (string, [][2]string) {
	rows := [][2]string{{"status", r.Status}}

	if r.evidenceSummary == nil {
		return "verification failed", append(rows, [2]string{"step", r.Step}, [2]string{"reason", r.Reason}, [2]string{"detail", r.Detail}, [2]string{"file", r.File})
	}

	headline := "self-consistent; signer not verified"

	switch r.Status {
	case auditOK:
		headline = "pack verified"
	case evidenceUnverifiable:
		headline = "anchor not compared"
	}

	how := map[string]string{
		"supplied":         "key set from --keyset",
		"fetched":          "key set fetched from " + strings.TrimPrefix(hostedControl, "https://"),
		"embedded_trusted": "embedded key set trusted with --trust-embedded-keys",
	}[r.KeySet]
	if how == "" {
		how = "embedded key set only; signer not verified"
	}

	// An embedded key set came with the pack: a signature that only it verifies does not verify the anchor's signer.
	anchor := r.Anchor
	if anchor != evidenceNoAnchor && r.KeySet != "supplied" && r.KeySet != "fetched" {
		anchor += "; anchor signature checked with the embedded key set only"
	}

	unlisted := ""

	if r.UnlistedCount > 0 {
		unlisted = strconv.Itoa(r.UnlistedCount) + " not covered by the manifest (" + strings.Join(r.Unlisted, ", ")
		if more := r.UnlistedCount - len(r.Unlisted); more > 0 {
			unlisted += ", and " + strconv.Itoa(more) + " more"
		}

		unlisted += ")"
	}

	return headline, append(rows,
		[2]string{"files", strconv.Itoa(len(r.Files)) + " verified (" + strings.Join(r.Files, ", ") + ")"},
		[2]string{"unlisted", unlisted},
		[2]string{"state", r.State},
		[2]string{"head", "seq " + strconv.FormatInt(r.HeadSeq, 10) + ", " + r.HeadHash},
		[2]string{"anchor", anchor},
		[2]string{"signature", "valid (key " + r.KeyID + ", " + how + ")"},
		[2]string{"key set", r.KeySetSHA256},
	)
}
